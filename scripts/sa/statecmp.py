"""Compare what a full interactive login zsh ends up with under two rc files, without a terminal (as an app starts it)
and on a pseudo-terminal (as a terminal window starts it).

Compared, section by section: PATH, exported names, a digest of each exported value, aliases, functions, options, key
bindings, line-editor widgets, hook functions, prompts, fpath, completions, and the state a start-up file can change
without exporting anything: umask and the working directory, `ulimit -a`, `zstyle -L`, `trap`, and every other
parameter (name and a digest of the value). NOT_COMPARED lists what is left out, and the exit-0 conclusion says so.

What leaves the shell: names only (exported variables, options, widgets) and directories (PATH, fpath). Everything
that is content (variable values, alias and function definitions, what a key is bound to, the hook lists, the
prompts, which completion function a command uses, ulimit lines, zstyle and trap code) is digested inside the shell by
perl and only "name<TAB>sha256" reaches this process. A key binding's name is its keymap and key sequence (e.g. main "^R").
Differences are reported as names (added / removed / changed); PATH as directories added / removed / reordered.

The probe output reaches us through a pipe inherited as an extra fd (a high one, shellstart.TRACE_FD_MIN and up, so
that no start-up file's own fd 3-9 is it), never through a file, so nothing of it is ever written to disk.

compare() exit codes: 0 everything matches; 1 only the no-terminal start differs; 2 the terminal start differs;
4 the comparison is incomplete (a start did not finish in time, or the shell exited before the probe ran).
"""
import fcntl
import os
import re
import subprocess
import threading
import time

from . import catalog, shellstart, tilde, tilde_text
from .shellstart import MODES, TRACE_FD_MIN, ZSH, Wrapper, clean_env, finish, kill_session, spawn

START_SECS = 90.0


def _shown(path):
    return tilde(path, shellstart.HOME)  # read at call time, so a patched shellstart.HOME applies here too


def _shown_text(text):
    return tilde_text(text, shellstart.HOME)


END = "@@END"
# Printed first by the probe, only if the wrapper's .zshrc ran (it is what reads the file being compared): a start that
# never got there, say because ~/.zshenv has `setopt no_rcs`, did not read that file at all.
REACHED = "@@rc-reached"

# Parameters left out of the comparison. This is the only list of exclusions: it applies to exported variables
# ("values") and to every other parameter ("params"), and each name is here for the reason next to it. The test for the
# list is that a file compared with itself is identical, in both ways of starting. TERM and PWD are not in it: both
# sides are started with the same terminal type and directory, so a difference can only come from the configuration.
EXCLUDED = {
    # zsh gives them a new value on every start or every read
    "_": "last argument of the previous command",
    "SHLVL": "shell nesting level",
    "OLDPWD": "set by whatever cd happened to run during the start",
    "RANDOM": "random number",
    "SRANDOM": "random number",
    "SECONDS": "seconds since the shell started",
    "EPOCHSECONDS": "the time",
    "EPOCHREALTIME": "the time",
    "epochtime": "the time",
    "TTYIDLE": "seconds since the terminal was last used",
    "sysparams": "holds the pid of the shell",
    "zsh_scheduled_events": "absolute time at which each `sched` event runs",
    # set by compinit only when it loads an existing dump instead of rebuilding it: of two starts one after the other
    # (no dump yet, or one made stale by a new completion file) one rebuilds and the other loads
    "_comp_assocs": "completion helper compinit sets only when it loads the dump instead of rebuilding it",
    # tools that give every shell their own random name or directory
    "STARSHIP_SESSION_KEY": "random key starship picks for every shell",
    "FNM_MULTISHELL_PATH": "per-shell directory fnm creates, named with the pid and a timestamp",
    # tables filled by whatever the start happened to run, or by when a background job finished
    "commands": "command hash: a command is added when something looks it up",
    "userdirs": "~user directories, added when something expands one",
    "jobstates": "background jobs of this shell, and whether they have finished yet",
    "jobtexts": "background jobs of this shell",
    "jobdirs": "background jobs of this shell",
    # the file the configuration was read from is the one thing that is meant to differ between the two sides
    "functions_source": "the file each function was defined in",
    "dis_functions_source": "the file each disabled function was defined in",
    # compared in a section of their own (or the same information as another parameter)
    "PATH": "compared entry by entry in its own section",
    "path": "the array form of PATH",
    "fpath": "compared in its own section",
    "parameters": "names of all parameters, which this section lists itself",
    "aliases": "compared in its own section",
    "galiases": "compared in its own section",
    "saliases": "compared in its own section",
    "functions": "compared in its own section",
    "options": "compared in its own section",
    "widgets": "compared in its own section",
    "keymaps": "compared in the key bindings section",
}
NORMALISE = r"s{/dev/ttys\d+}{/dev/ttys*}g; s{fnm_multishells/\d+_\d+}{fnm_multishells/*}g;"
# One perl for all content. Input lines from the probe:
#   S<TAB>section            start of a section: printed as "@@section"
#   R<TAB>name<TAB>value     one item; name and value were escaped in the shell (\ newline tab NUL) so neither holds a
#                            raw tab or newline and a value can never spill into the next record
#   K<TAB>keymap             the lines that follow are `bindkey -M keymap` output: "key" binding, or "a"-"b" binding
#   Z<TAB>line               one line of `zstyle -L`: named by the style (with -e if it is an -e style) and a short
#                            digest of the pattern
# Output: "name<TAB>sha256 of the normalised value". A binding or zstyle line that does not parse is named by keymap
# (or "zstyle") and a short digest of the line, so nothing of it is printed either way. In the raw string below
# \x27 is the single quote: the whole program sits inside a single-quoted shell word.
DIGEST = ("/usr/bin/perl -MDigest::SHA=sha256_hex -ne '"
          "chomp; if (/^S\\t(.*)/s) { print \"\\@\\@$1\\n\"; undef $m; next } if (/^K\\t(.*)/s) { $m = $1; next } "
          "if (/^R\\t([^\\t]*)\\t(.*)/s) { ($k, $v) = ($1, $2) } "
          r'''elsif (/^Z\t(.*)/s) { $v = $1; if ($v =~ /^zstyle\s+(?:(-e)\s+)?(\x27(?:[^\x27]|\x27\\\x27\x27)*\x27|\S+)\s+(\S+)/) '''
          r'''{ $k = "zstyle " . ($1 ? "-e " : "") . "$3 #" . substr(sha256_hex($2), 0, 6) } else { $k = "zstyle ?" . substr(sha256_hex($v), 0, 8) } } '''
          "elsif (defined $m && /^(\"(?:[^\"\\\\]|\\\\.)*\"(?:-\"(?:[^\"\\\\]|\\\\.)*\")?) (.*)/s) { ($k, $v) = (\"$m $1\", $2) } "
          "else { ($k, $v) = (($m // \"?\") . \" ?\" . substr(sha256_hex($_), 0, 8), $_) } "
          "$_ = $v; " + NORMALISE + " print \"$k\\t\", sha256_hex($_), \"\\n\"'")
# The traps: `trap` prints one line per signal, `trap -- 'code' SIG`, newlines inside the code quoted. Named "trap SIG".
TRAP_DIGEST = ("/usr/bin/perl -MDigest::SHA=sha256_hex -ne '"
               "BEGIN { print \"\\@\\@traps\\n\" } chomp; $s = /(\\S+)$/ ? $1 : \"?\"; "
               "print \"trap $s\\t\", sha256_hex($_), \"\\n\"'")
PROMPTS = ("PROMPT", "PROMPT2", "PROMPT3", "PROMPT4", "RPROMPT", "RPROMPT2", "SPROMPT")
HOOKS = ("precmd", "preexec", "chpwd", "periodic", "zshaddhistory", "zshexit")

SECTIONS = [
    ("terminal", "有没有终端"),
    ("path", "PATH"),
    ("exported", "导出的变量名"),
    ("values", "导出变量的值（只比摘要）"),
    ("aliases", "别名"),
    ("functions", "函数"),
    ("options", "选项"),
    ("bindkeys", "按键绑定"),
    ("widgets", "行编辑器部件"),
    ("hooks", "钩子函数"),
    ("prompts", "提示符"),
    ("fpath", "fpath（函数搜索路径）"),
    ("completions", "补全"),
    ("process", "umask 和当前目录"),
    ("limits", "资源限制（ulimit -a）"),
    ("zstyle", "zstyle 设置"),
    ("traps", "trap"),
    ("params", "其余参数（没导出的变量，只比摘要）"),
]
TITLES = dict(SECTIONS)
DIGESTED = ("values", "aliases", "functions", "bindkeys", "hooks", "prompts", "completions", "process", "limits",
            "zstyle", "traps", "params")  # "name<TAB>digest"


def probe_script(fd):
    """The -c command run after all start-up files. Writes only to fd (a pipe to us).

    Names and directories are printed as they are. All content goes through one subshell (the left side of the pipe)
    into one perl (DIGEST), so the probe starts a fixed number of processes however many sections there are. The
    subshell defines its helper only after taking the list of the user's functions, and the definition never reaches
    the real shell. The traps are read in the real shell (a subshell has none of its own to show) and go through
    their own perl; zsh waits for that process before it goes on, so the sections come out in order."""
    return r"""
{
(( ${+__sa_rc_reached} )) && print -r -- "%(reached)s"
print -r -- "@@terminal"; [[ -n $TTY ]] && print -r -- yes || print -r -- no
print -r -- "@@path"; print -r -- "$PATH"
print -r -- "@@exported"; print -rl -- ${(ok)parameters[(R)*export*]}
print -r -- "@@options"; setopt
print -r -- "@@widgets"; zle -la
print -r -- "@@fpath"; print -rl -- $fpath
{ trap } > >(%(trap_digest)s)
() {
  local __sa_n __sa_k __sa_t __sa_v __sa_l; local -a __sa_fns __sa_skip
  __sa_fns=(${(ok)functions})
  __sa_skip=(%(excluded)s)
  __sa_rec() {
    print -r -- "R"$'\t'"${${${${1//\\/\\\\}//$'\n'/\\n}//$'\t'/\\t}//$'\0'/\\0}"$'\t'"${${${${2//\\/\\\\}//$'\n'/\\n}//$'\t'/\\t}//$'\0'/\\0}"
  }
  print -r -- "S"$'\t'"values"
  for __sa_n in ${(ok)parameters[(R)*export*]}; do
    (( ${__sa_skip[(Ie)$__sa_n]} )) || __sa_rec "$__sa_n" "${(P)__sa_n}"
  done
  print -r -- "S"$'\t'"aliases"
  for __sa_n in ${(ok)aliases}; do __sa_rec "$__sa_n" "$aliases[$__sa_n]"; done
  for __sa_n in ${(ok)galiases}; do __sa_rec "-g $__sa_n" "$galiases[$__sa_n]"; done
  for __sa_n in ${(ok)saliases}; do __sa_rec "-s $__sa_n" "$saliases[$__sa_n]"; done
  print -r -- "S"$'\t'"functions"
  for __sa_n in $__sa_fns; do __sa_rec "$__sa_n" "$functions[$__sa_n]"; done
  print -r -- "S"$'\t'"hooks"
  for __sa_n in %(hooks)s; do __sa_k=${__sa_n}_functions; __sa_rec "$__sa_n" "${(Pj: :)__sa_k}"; done
  print -r -- "S"$'\t'"prompts"
  for __sa_n in %(prompts)s; do __sa_rec "$__sa_n" "${(P)__sa_n}"; done
  print -r -- "S"$'\t'"completions"
  __sa_rec compdef "${+functions[compdef]}"
  for __sa_n in ${(ok)_comps}; do __sa_rec "$__sa_n" "$_comps[$__sa_n]"; done
  print -r -- "S"$'\t'"bindkeys"
  zmodload zsh/zleparameter
  for __sa_k in ${(o)keymaps}; do print -r -- "K"$'\t'"$__sa_k"; bindkey -M "$__sa_k"; done
  print -r -- "S"$'\t'"process"
  __sa_rec umask "$(umask)"
  __sa_rec cwd "$PWD"
  print -r -- "S"$'\t'"limits"
  for __sa_l in "${(@f)$(ulimit -a)}"; do [[ -n $__sa_l ]] && __sa_rec "ulimit ${${(s.:.)__sa_l}[1]}" "$__sa_l"; done
  print -r -- "S"$'\t'"zstyle"
  for __sa_l in "${(@f)$(zstyle -L)}"; do [[ -n $__sa_l ]] && print -r -- "Z"$'\t'"$__sa_l"; done
  print -r -- "S"$'\t'"params"
  for __sa_n in ${(ok)parameters}; do
    [[ $__sa_n == [[:alpha:]_]* && $__sa_n != *[^[:alnum:]_]* && $__sa_n != __sa_* ]] || continue
    __sa_t=$parameters[$__sa_n]
    [[ $__sa_t == *export* || $__sa_t == *local* ]] && continue  # exported: "values"; local: this function's own
    (( ${__sa_skip[(Ie)$__sa_n]} )) && continue
    case $__sa_t in
      association*) __sa_v=; for __sa_k in ${(ok)${(Pk)__sa_n}}; do __sa_v+="${(q)__sa_k} ${(q)${${(P)__sa_n}[$__sa_k]}} "; done ;;
      array*) __sa_v="${(j: :)${(@q)${(@P)__sa_n}}}" ;;
      *) __sa_v="${(P)__sa_n}" ;;
    esac
    __sa_rec "$__sa_n" "$__sa_v"
  done
} | %(digest)s
} >&%(fd)d 2>/dev/null
print -r -- "%(end)s" >&%(fd)d
""" % {"excluded": " ".join(EXCLUDED), "hooks": " ".join(HOOKS), "prompts": " ".join(PROMPTS), "digest": DIGEST,
       "trap_digest": TRAP_DIGEST, "fd": fd, "end": END, "reached": REACHED}


def parse_probe(text):
    """Probe output -> {section: [lines]}."""
    sections, name = {}, None
    for line in text.split("\n"):
        if line.startswith("@@") and line[2:] in TITLES:
            name = line[2:]
            sections[name] = []
        elif line == END:
            break
        elif name:
            sections[name].append(line)
    return sections


def items(section, lines):
    """Lines of a section -> {name: content to compare}. The content never leaves this module."""
    out = {}
    if section in DIGESTED:
        for line in lines:
            if line:
                key, _, digest = line.rpartition("\t")  # the digest is last and has no tab
                out[key] = digest
    else:
        for line in lines:
            if line:
                out[line] = line
    return out


def _normalise_path(text):
    return re.sub(r"fnm_multishells/\d+_\d+", "fnm_multishells/*", text)


def state(rc, tty):
    """Start zsh with rc read as ~/.zshrc and run the probe.
    -> ({section: [lines]}, None), or (None, why): why is "timeout" (still running after START_SECS), "exited" (the
    shell ended and no probe output came back, e.g. the rc called exit before the probe ran) or "unreached" (the probe
    ran but the wrapper never got to read the file: a start-up file such as `setopt no_rcs` stopped zsh before it). On a timeout or an interruption (Ctrl-C) the
    shell's whole session is killed."""
    r, w0 = os.pipe()
    # Not the pipe's own number: it is a low fd (3-9 are what start-up files use for their own logs and sockets), and
    # a start-up file that opens the same number would swallow the probe's output, or have it written into its file.
    w = fcntl.fcntl(w0, fcntl.F_DUPFD, TRACE_FD_MIN)
    os.close(w0)
    chunks, done = [], threading.Event()

    def reader():
        buf = b""
        try:
            while True:
                data = os.read(r, 65536)
                if not data:
                    break
                buf += data
                if (END + "\n").encode() in buf:
                    break
        except OSError:
            pass
        chunks.append(buf)
        done.set()

    th = threading.Thread(target=reader, daemon=True)
    timed_out = False
    try:
        with Wrapper(rc) as zd:
            env = dict(clean_env(tty), ZDOTDIR=zd)
            p, drain = spawn([ZSH, "-l", "-i", "-c", probe_script(w)], env, tty, pass_fds=(w,))
            try:
                os.close(w)
                w = None
                th.start()
                try:
                    p.wait(timeout=START_SECS)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    kill_session(p.pid)
                finish(p, drain, timeout=0.1)
                # A background program started by the rc may still hold the pipe open; the end marker is enough.
                done.wait(timeout=5.0)
            except BaseException:  # Ctrl-C included: leave nothing of the measured shell running
                kill_session(p.pid)
                raise
    finally:
        if w is not None:
            os.close(w)
    why = "timeout" if timed_out else "exited"
    if not done.is_set() or not chunks:
        return None, why  # the reader is a daemon thread and owns r; it ends when the last writer goes away
    os.close(r)
    text = chunks[0].decode("utf-8", "replace")
    if END not in text:
        return None, why
    if REACHED not in text.split("\n"):
        return None, "unreached"
    return parse_probe(text), None


def diff_path(old_lines, new_lines):
    """PATH is compared entry by entry: which directories were added (and where), which were removed, and whether
    the ones both sides have kept their order. Two long strings side by side hide a directory added at the end."""
    old = [d for d in _normalise_path(":".join(old_lines)).split(":") if d]
    new = [d for d in _normalise_path(":".join(new_lines)).split(":") if d]
    removed = [d for d in old if d not in new]
    added = [f"{_shown_text(d)}（排第 {i + 1} 位）" for i, d in enumerate(new) if d not in old]
    return {"key": "path", "title": TITLES["path"], "same": old == new, "old_n": len(old), "new_n": len(new),
            "removed": [_shown_text(d) for d in removed], "added": added, "changed": [],
            "reordered": [d for d in old if d in new] != [d for d in new if d in old]}


def diff_section(key, old_lines, new_lines, volatile=()):
    """volatile: names of items that change on every start, set aside: a difference in them is not counted."""
    if key == "path":
        return diff_path(old_lines, new_lines)
    a, b = items(key, old_lines), items(key, new_lines)
    if key == "values":
        # A variable present on one side only is already reported under "exported"; here only changed values count.
        a = {k: v for k, v in a.items() if k in b}
        b = {k: v for k, v in b.items() if k in a}
    removed = sorted(set(a) - set(b))
    added = sorted(set(b) - set(a))
    changed = sorted(k for k in set(a) & set(b) if a[k] != b[k] and k not in volatile)
    row = {"key": key, "title": TITLES[key], "same": not (removed or added or changed), "old_n": len(a), "new_n": len(b),
           "removed": [_shown_text(n) for n in removed], "added": [_shown_text(n) for n in added],
           "changed": [_shown_text(n) for n in changed]}
    if key == "terminal":
        shown = {"yes": "有", "no": "无"}
        row["old_text"] = shown.get((old_lines or [""])[0], "?")
        row["new_text"] = shown.get((new_lines or [""])[0], "?")
    return row


def compare_states(old, new, volatile=None):
    volatile = volatile or {}
    return [diff_section(key, old.get(key, []), new.get(key, []), volatile.get(key, ())) for key, _ in SECTIONS]


def volatile_names(old, again):
    """Items both starts of the same (old) file have, with a different digest: they change on every start. -> {section:
    [names]} over the sections compared by digest."""
    out = {}
    for key, _ in SECTIONS:
        if key in DIGESTED:
            a, b = items(key, old.get(key, [])), items(key, again.get(key, []))
            names = sorted(k for k in a if k in b and a[k] != b[k])
            if names:
                out[key] = names
    return out


def lost_sections(*states):
    return [title for key, title in SECTIONS if any(key not in st for st in states)]


# Why a start gave no state, by state()'s "why".
FAILURE = {
    "timeout": "用{side}配置启动的 shell 在 {secs} 秒内没有结束，已结束它。可以再跑一次；一直这样就说明这份配置启动时卡住了",
    "unreached": "用{side}配置启动的 shell：" + catalog.NOT_REACHED_WHY + "：要比较的那个文件根本没被读到，所以不输出任何差异",
    "exited": "用{side}配置启动的 shell，探针的输出没送回来：shell 已经退出，不是卡住。最常见的原因是它没等探针运行就退出了"
              "（这份配置或它 source 的文件里有 exit 或 exec，或者某条命令让 shell 退出了）；探针的输出被别处拿走了也会这样",
}


AGAIN = "为了确认差异是不是每次启动都会变的值，把旧配置再启动一次，没有成功：{why}"


def compare(old_rc, new_rc=None):
    """Compare the final state under old_rc and new_rc (default: ~/.zshrc), both ways of starting.

    The default is ~/.zshrc, not "whatever .zshrc zsh reads": a ZDOTDIR set in ~/.zshenv is only known inside a
    started shell, and shellstart has no function that returns it. When ~/.zshrc is missing the message says so."""
    old_abs = os.path.abspath(os.path.expanduser(old_rc))
    new_abs = os.path.abspath(os.path.expanduser(new_rc)) if new_rc else os.path.join(shellstart.HOME, ".zshrc")
    if not new_rc and not os.path.isfile(new_abs):
        raise FileNotFoundError("没有给第二个参数时默认比较 ~/.zshrc，这台机器上没有这个文件（zsh 配置可能放在 ZDOTDIR "
                                "指定的目录里）。请把要比较的文件写成第二个参数：compare 旧文件 新文件")
    for path in (old_abs, new_abs):
        if not os.path.isfile(path):
            raise FileNotFoundError("找不到要比较的配置文件：" + _shown(path))
    result = {"old": _shown(old_abs), "new": _shown(new_abs), "modes": []}
    for mode in MODES:
        tty = mode == "tty"
        t0 = time.monotonic()
        (old, old_why), (new, new_why) = state(old_abs, tty), state(new_abs, tty)
        entry = {"mode": mode, "secs": round(time.monotonic() - t0, 1)}
        if old is None or new is None:
            if old_why and old_why == new_why:  # the same reason on both sides: said once
                sides = [("旧、新", old_why)]
            else:
                sides = [(side, w) for side, w in (("旧", old_why), ("新", new_why)) if w]
            why = [FAILURE[w].format(side=side, secs=int(START_SECS)) for side, w in sides]
            entry.update(same=False, error="；".join(why), sections=[])
        elif lost_sections(old, new):
            # A section the probe never printed would read as "nothing on either side": a silent "same".
            entry.update(same=False, error="探针的输出不完整，这几项没取到：" + "、".join(lost_sections(old, new)),
                         sections=[])
        else:
            entry["sections"] = compare_states(old, new)
            entry["error"], entry["volatile"] = None, []
            if any(r["changed"] for r in entry["sections"]):
                # Both sides have an item and its value differs: a change, or something that is different on every
                # start (a time, a random number kept in a variable). Start the old file once more to tell.
                again, again_why = state(old_abs, tty)
                if again is None:
                    entry.update(same=False, sections=[], error=AGAIN.format(
                        why=FAILURE[again_why].format(side="旧", secs=int(START_SECS))))
                elif lost_sections(again):
                    entry.update(same=False, sections=[], error=AGAIN.format(
                        why="探针的输出不完整，这几项没取到：" + "、".join(lost_sections(again))))
                else:
                    seen = {r["key"]: r["changed"] for r in entry["sections"]}
                    vol = {k: [n for n in names if _shown_text(n) in seen[k]]
                           for k, names in volatile_names(old, again).items()}
                    vol = {k: names for k, names in vol.items() if names}
                    entry["sections"] = compare_states(old, new, vol)
                    entry["volatile"] = [{"key": k, "title": TITLES[k], "names": [_shown_text(n) for n in vol[k]]}
                                         for k, _ in SECTIONS if k in vol]
            if entry["error"] is None:
                entry["same"] = all(r["same"] for r in entry["sections"])
            entry["secs"] = round(time.monotonic() - t0, 1)
        result["modes"].append(entry)
    result["exit_code"] = exit_code(result)
    return result


def exit_code(result):
    by_mode = {m["mode"]: m for m in result["modes"]}
    if any(m.get("error") for m in result["modes"]):
        return 4
    if not by_mode.get("tty", {}).get("same", True):
        return 2
    if not by_mode.get("notty", {}).get("same", True):
        return 1
    return 0


# What a compare does not look at. The exit-0 conclusion lists it: "the same" means "the same in what was compared".
NOT_COMPARED = ("启动耗时和起了多少进程（用 shell 子命令量）、配置写到磁盘上的文件和起的后台进程、已经打开的文件描述符、"
                "ulimit 的硬限制、位置参数和名字带符号的特殊参数（如 $-）、整张命令哈希表（配置里显式写的 hash 名字=路径 看不到）、"
                "整张定时事件表（配置里的 sched 看不到），以及 zsh 自己每次启动都会变的参数"
                "（随机数、时间、进程号等；清单见 statecmp.EXCLUDED），以及配置存进普通变量、每次启动都会变的值"
                "（compare 自己识别，按名字单独列在输出里，不计入结论）")

MEANING = {
    0: "结论：比较的这些项在两种方式下都一致（退出码 0）。这只说明比较过的项一致，没比较的不在内：" + NOT_COMPARED + "。",
    1: "结论：终端窗口里比较的这些项一致，只有应用起的 shell（没有终端）不同（退出码 1）。终端里比较过的项不会有变化；"
       "如果上面列出的差异都是有意只在终端里加载的东西（提示符、语法高亮、按键绑定），这就是预期结果。",
    2: "结论：终端窗口里的 shell 变了（退出码 2）。你在终端里会感觉到不同，请逐项核对上面列出的差异，不对就恢复备份。"
       "如果只有 PATH 一项不同、而且只多了你刚加的那个目录（比如快速入口），这是预期结果。",
    4: "结论：比较没做完（退出码 4），原因见上面「没比完」后面的说明。",
}


def _names(label, names, limit=14):
    if not names:
        return None
    shown = "，".join(n[:60] for n in names[:limit])
    more = f" 等 {len(names)} 个" if len(names) > limit else ""
    return f"        {label} {len(names)} 个：{shown}{more}"


def render_text(result):
    out = [f"比较两份配置启动后的最终状态：旧 {result['old']}  →  新 {result['new']}",
           "（逐项比较变量、别名、函数、选项、按键、提示符、补全、umask 和当前目录、资源限制、zstyle、trap、没导出的参数等；"
           "只列名字（PATH 和 fpath 列目录），不显示变量值、函数内容、按键绑定的内容、trap 的内容和提示符原文）"]
    for m in result["modes"]:
        out.append("")
        title = catalog.MODES.get(m["mode"], m["mode"])
        if m.get("error"):
            out.append(f"【{title}】没比完：{m['error']}")
            continue
        diffs = [r for r in m["sections"] if not r["same"]]
        out.append(f"【{title}】" + ("全部一致" if not diffs else f"有 {len(diffs)} 项不同") + f"（{m['secs']} 秒）")
        for r in m["sections"]:
            if r["same"]:
                extra = f"（{r['old_text']}）" if r["key"] == "terminal" else f"（{r['new_n']} 项）"
                out.append(f"    一致  {r['title']}{extra}")
                continue
            out.append(f"    不同  {r['title']}：旧 {r['old_n']} 项，新 {r['new_n']} 项")
            if "old_text" in r:
                out.append(f"        旧：{r['old_text'][:300]}")
                out.append(f"        新：{r['new_text'][:300]}")
            for line in (_names("少了", r["removed"]), _names("多了", r["added"]), _names("内容变了", r["changed"])):
                if line:
                    out.append(line)
            if r.get("reordered"):
                out.append("        两边都有的目录先后顺序变了")
        if m.get("volatile"):
            out.append("    没法比较（每次启动都会变，把旧配置再启动一次，两次就不一样；没有计入结论，它们的改动这里看不出来）："
                       + "；".join(f"{v['title']}：{'、'.join(v['names'])}" for v in m["volatile"]))
    out.append("")
    out.append(MEANING.get(result.get("exit_code"), ""))
    return "\n".join(out)
