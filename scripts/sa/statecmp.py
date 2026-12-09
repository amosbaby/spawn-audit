"""Compare what a full interactive login zsh ends up with under two rc files, without a terminal (as an app starts it)
and on a pseudo-terminal (as a terminal window starts it).

Compared, section by section: PATH, exported names, a digest of each exported value, aliases, functions, options, key
bindings, line-editor widgets, hook functions, prompts, fpath and completions.

What leaves the shell: names only (exported variables, options, widgets) and directories (PATH, fpath). Everything
that is content (variable values, alias and function definitions, what a key is bound to, the hook lists, the
prompts, which completion function a command uses) is digested inside the shell by a single perl process and only
"name<TAB>sha256" reaches this process. A key binding's name is its keymap and key sequence (e.g. main "^R").
Differences are reported as names (added / removed / changed); PATH as directories added / removed / reordered.

The probe output reaches us through a pipe inherited as an extra fd, never through a file, so nothing of it is ever
written to disk.

compare() exit codes: 0 everything matches; 1 only the no-terminal start differs; 2 the terminal start differs;
4 the comparison is incomplete (a start did not finish in time, or the shell exited before the probe ran).
"""
import os
import re
import signal
import subprocess
import threading
import time

from . import catalog, proctrack
from .shellstart import HOME, MODES, ZSH, Wrapper, clean_env, finish, home_short, home_text, spawn

START_SECS = 90.0
END = "@@END"

# Values that differ between any two starts of the same file (random session keys, per-shell directories, the
# terminal device) are normalised or left out so that comparing a file with itself always reports no difference.
VOLATILE = ("_", "SHLVL", "PWD", "OLDPWD", "TERM", "ZDOTDIR", "STARSHIP_SESSION_KEY", "FNM_MULTISHELL_PATH", "PATH")
NORMALISE = r"s{/dev/ttys\d+}{/dev/ttys*}g; s{fnm_multishells/\d+_\d+}{fnm_multishells/*}g;"
# One perl for all content. Input lines from the probe:
#   S<TAB>section            start of a section: printed as "@@section"
#   R<TAB>name<TAB>value     one item; name and value were escaped in the shell (\ newline tab NUL) so neither holds a
#                            raw tab or newline and a value can never spill into the next record
#   K<TAB>keymap             the lines that follow are `bindkey -M keymap` output: "key" binding, or "a"-"b" binding
# Output: "name<TAB>sha256 of the normalised value". A binding line that does not parse is named by keymap and a
# short digest of the line, so nothing of it is printed either way.
DIGEST = ("/usr/bin/perl -MDigest::SHA=sha256_hex -ne '"
          "chomp; if (/^S\\t(.*)/s) { print \"\\@\\@$1\\n\"; undef $m; next } if (/^K\\t(.*)/s) { $m = $1; next } "
          "if (/^R\\t([^\\t]*)\\t(.*)/s) { ($k, $v) = ($1, $2) } "
          "elsif (defined $m && /^(\"(?:[^\"\\\\]|\\\\.)*\"(?:-\"(?:[^\"\\\\]|\\\\.)*\")?) (.*)/s) { ($k, $v) = (\"$m $1\", $2) } "
          "else { ($k, $v) = (($m // \"?\") . \" ?\" . substr(sha256_hex($_), 0, 8), $_) } "
          "$_ = $v; " + NORMALISE + " print \"$k\\t\", sha256_hex($_), \"\\n\"'")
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
]
TITLES = dict(SECTIONS)
DIGESTED = ("values", "aliases", "functions", "bindkeys", "hooks", "prompts", "completions")  # "name<TAB>digest"


def probe_script(fd):
    """The -c command run after all start-up files. Writes only to fd (a pipe to us).

    Names and directories are printed as they are. All content goes through one subshell (the left side of the pipe)
    into one perl (DIGEST), so the probe starts two processes however many sections there are. The subshell defines
    its helper only after taking the list of the user's functions, and the definition never reaches the real shell."""
    return r'''
{
print -r -- "@@terminal"; [[ -n $TTY ]] && print -r -- yes || print -r -- no
print -r -- "@@path"; print -r -- "$PATH"
print -r -- "@@exported"; print -rl -- ${(ok)parameters[(R)*export*]}
print -r -- "@@options"; setopt
print -r -- "@@widgets"; zle -la
print -r -- "@@fpath"; print -rl -- $fpath
() {
  local n k; local -a fns skip
  fns=(${(ok)functions})
  skip=(%(volatile)s)
  __sa_rec() {
    print -r -- "R"$'\t'"${${${${1//\\/\\\\}//$'\n'/\\n}//$'\t'/\\t}//$'\0'/\\0}"$'\t'"${${${${2//\\/\\\\}//$'\n'/\\n}//$'\t'/\\t}//$'\0'/\\0}"
  }
  print -r -- "S"$'\t'"values"
  for n in ${(ok)parameters[(R)*export*]}; do
    (( ${skip[(Ie)$n]} )) || __sa_rec "$n" "${(P)n}"
  done
  print -r -- "S"$'\t'"aliases"
  for n in ${(ok)aliases}; do __sa_rec "$n" "$aliases[$n]"; done
  for n in ${(ok)galiases}; do __sa_rec "-g $n" "$galiases[$n]"; done
  for n in ${(ok)saliases}; do __sa_rec "-s $n" "$saliases[$n]"; done
  print -r -- "S"$'\t'"functions"
  for n in $fns; do __sa_rec "$n" "$functions[$n]"; done
  print -r -- "S"$'\t'"hooks"
  for n in %(hooks)s; do k=${n}_functions; __sa_rec "$n" "${(Pj: :)k}"; done
  print -r -- "S"$'\t'"prompts"
  for n in %(prompts)s; do __sa_rec "$n" "${(P)n}"; done
  print -r -- "S"$'\t'"completions"
  __sa_rec compdef "${+functions[compdef]}"
  for n in ${(ok)_comps}; do __sa_rec "$n" "$_comps[$n]"; done
  print -r -- "S"$'\t'"bindkeys"
  zmodload zsh/zleparameter
  for k in ${(o)keymaps}; do print -r -- "K"$'\t'"$k"; bindkey -M "$k"; done
} | %(digest)s
} >&%(fd)d 2>/dev/null
print -r -- "%(end)s" >&%(fd)d
''' % {"volatile": " ".join(VOLATILE), "hooks": " ".join(HOOKS), "prompts": " ".join(PROMPTS), "digest": DIGEST,
       "fd": fd, "end": END}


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
    elif section == "path":
        out = {"PATH": "\n".join(lines)}
    else:
        for line in lines:
            if line:
                out[line] = line
    return out


def _normalise_path(text):
    return re.sub(r"fnm_multishells/\d+_\d+", "fnm_multishells/*", text)


def _kill_session(sid):
    """SIGKILL what is left of a shell we started: spawn() puts it in a new session, so its pid is the session id and
    the process group id. A job-controlled rc moves its commands to other process groups of the same session, so the
    group alone is not enough. Only processes in that session are touched; nothing is looked up by name."""
    try:
        os.killpg(sid, signal.SIGKILL)
    except OSError:
        pass
    for pid in proctrack.pids():
        try:
            if pid != os.getpid() and os.getsid(pid) == sid:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def state(rc, tty):
    """Start zsh with rc read as ~/.zshrc and run the probe.
    -> ({section: [lines]}, None), or (None, why): why is "timeout" (still running after START_SECS) or "exited" (the
    shell ended without running the probe, e.g. the rc called exit). On a timeout or an interruption (Ctrl-C) the
    shell's whole session is killed."""
    r, w = os.pipe()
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
                    _kill_session(p.pid)
                finish(p, drain, timeout=0.1)
                # A background program started by the rc may still hold the pipe open; the end marker is enough.
                done.wait(timeout=5.0)
            except BaseException:  # Ctrl-C included: leave nothing of the measured shell running
                _kill_session(p.pid)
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
    return parse_probe(text), None


def diff_path(old_lines, new_lines):
    """PATH is compared entry by entry: which directories were added (and where), which were removed, and whether
    the ones both sides have kept their order. Two long strings side by side hide a directory added at the end."""
    old = [d for d in _normalise_path(":".join(old_lines)).split(":") if d]
    new = [d for d in _normalise_path(":".join(new_lines)).split(":") if d]
    removed = [d for d in old if d not in new]
    added = [f"{home_text(d)}（排第 {i + 1} 位）" for i, d in enumerate(new) if d not in old]
    return {"key": "path", "title": TITLES["path"], "same": old == new, "old_n": len(old), "new_n": len(new),
            "removed": [home_text(d) for d in removed], "added": added, "changed": [],
            "reordered": [d for d in old if d in new] != [d for d in new if d in old]}


def diff_section(key, old_lines, new_lines):
    if key == "path":
        return diff_path(old_lines, new_lines)
    a, b = items(key, old_lines), items(key, new_lines)
    if key == "values":
        # A variable present on one side only is already reported under "exported"; here only changed values count.
        a = {k: v for k, v in a.items() if k in b}
        b = {k: v for k, v in b.items() if k in a}
    removed = sorted(set(a) - set(b))
    added = sorted(set(b) - set(a))
    changed = sorted(k for k in set(a) & set(b) if a[k] != b[k])
    row = {"key": key, "title": TITLES[key], "same": not (removed or added or changed), "old_n": len(a), "new_n": len(b),
           "removed": [home_text(n) for n in removed], "added": [home_text(n) for n in added],
           "changed": [home_text(n) for n in changed]}
    if key == "terminal":
        shown = {"yes": "有", "no": "无"}
        row["old_text"] = shown.get((old_lines or [""])[0], "?")
        row["new_text"] = shown.get((new_lines or [""])[0], "?")
    return row


def compare_states(old, new):
    rows = [diff_section(key, old.get(key, []), new.get(key, [])) for key, _ in SECTIONS]
    return rows


# Why a start gave no state, by state()'s "why".
FAILURE = {
    "timeout": "用{side}配置启动的 shell 在 {secs} 秒内没有结束，已结束它。可以再跑一次；一直这样就说明这份配置启动时卡住了",
    "exited": "用{side}配置启动的 shell 没等比较用的探针运行就退出了，不是卡住。常见原因是这份配置（或它 source 的文件）"
              "里有 exit 或 exec，或者某条命令让 shell 退出了",
}


def compare(old_rc, new_rc=None):
    """Compare the final state under old_rc and new_rc (default: ~/.zshrc), both ways of starting.

    The default is ~/.zshrc, not "whatever .zshrc zsh reads": a ZDOTDIR set in ~/.zshenv is only known inside a
    started shell, and shellstart has no function that returns it. When ~/.zshrc is missing the message says so."""
    old_abs = os.path.abspath(os.path.expanduser(old_rc))
    new_abs = os.path.abspath(os.path.expanduser(new_rc)) if new_rc else os.path.join(HOME, ".zshrc")
    if not new_rc and not os.path.isfile(new_abs):
        raise FileNotFoundError("没有给第二个参数时默认比较 ~/.zshrc，这台机器上没有这个文件（zsh 配置可能放在 ZDOTDIR "
                                "指定的目录里）。请把要比较的文件写成第二个参数：compare 旧文件 新文件")
    for path in (old_abs, new_abs):
        if not os.path.isfile(path):
            raise FileNotFoundError("找不到要比较的配置文件：" + home_short(path))
    result = {"old": home_short(old_abs), "new": home_short(new_abs), "modes": []}
    for mode in MODES:
        tty = mode == "tty"
        t0 = time.monotonic()
        (old, old_why), (new, new_why) = state(old_abs, tty), state(new_abs, tty)
        entry = {"mode": mode, "secs": round(time.monotonic() - t0, 1)}
        if old is None or new is None:
            why = [FAILURE[w].format(side=side, secs=int(START_SECS))
                   for side, w in (("旧", old_why), ("新", new_why)) if w]
            entry.update(same=False, error="；".join(why), sections=[])
        else:
            entry["sections"] = compare_states(old, new)
            entry["same"] = all(r["same"] for r in entry["sections"])
            entry["error"] = None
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


MEANING = {
    0: "结论：两种方式下最终状态都一致，改动没有改变 shell 的行为（退出码 0）。",
    1: "结论：终端窗口里的 shell 完全一致，只有应用起的 shell（没有终端）不同（退出码 1）。终端里用起来不会有变化；"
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
           "（逐项比较变量、别名、函数、选项、按键、提示符等；只列名字（PATH 和 fpath 列目录），"
           "不显示变量值、函数内容、按键绑定的内容和提示符原文）"]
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
    out.append("")
    out.append(MEANING.get(result.get("exit_code"), ""))
    return "\n".join(out)
