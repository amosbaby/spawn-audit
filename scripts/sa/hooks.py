"""Static scan of Claude Code hooks: which interpreter each command hook starts, and whether that name goes
through a version manager's shim on the login shell's PATH. Hooks are never run; their command text never leaves
this module (it may hold secrets) -- only the script's file name and the interpreter's name do.

Sources: ~/.claude/settings.json, ./.claude/settings.json, ./.claude/settings.local.json (only the `hooks` and
`enabledPlugins` keys are kept), and hooks/hooks.json of every enabled plugin.

The inference reads the hook command, and the scripts it runs, as shell code: it follows `sh -c '...'`, `env`,
`exec`, wrapper scripts (a few levels deep), variables set in the script (`py=...; [ -x "$py" ] || py=python3`),
and `for cmd in python3.13 python3.12 ...` lists. Arguments of echo/printf and comments are never taken for
programs. When it cannot tell, the interpreter is None rather than a guess.

Measuring an interpreter means running it, so only files in trusted directories are measured (shims.is_trusted):
a path that comes from a hook, a repository or a plugin is never executed.
"""
import hashlib
import json
import os
import re
import shlex

from . import secretfiles, shims

# names we know how to start with a no-op call; versioned forms (python3.12, node22) are matched by family()
INTERP_RE = re.compile(r"^(?:python(?:\d+(?:\.\d+)?)?|node|nodejs|ruby|perl|bun|deno|bash|sh|zsh|dash|ksh)$")
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
SIMPLE_WORD = re.compile(r"^[A-Za-z0-9_.+-]{1,40}$")
NAME_EQ = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
# First words that mean "this hook is shell code written inline", not the name of a program or script.
SHELL_WORDS = {"if", "for", "while", "until", "case", "test", "cd", "export", "echo", "printf", "true", "set",
               "source", ".", "eval", "read", "trap", "local", "unset", "[", "[[", "{", "(", "!", "exec", "command"}
UNKNOWN_CMD = "（未知命令）"
MAX_SCRIPT_BYTES = 512 * 1024
MAX_DEPTH = 4

PUNCT = "();<>|&\n"
OPS = ("&&", "||", ";;", ";&", "|&", ">>", "<<", "&>", ">&", "<&", ";", "|", "&", "(", ")", "\n", "<", ">")
SEPARATORS = {";", "\n", "&&", "||", "|", "&", ";;", ";&", "|&", "(", ")"}
NOT_EXEC = {"echo", "printf", ":", "true", "false", "cd", "export", "local", "unset", "set", "shift", "read", "trap",
            "wait", "break", "continue", "declare", "typeset", "readonly", "shopt", "umask", "ulimit", "alias",
            "getopts", "let", "return", "pushd", "popd", "dirs", "history", "jobs", "fg", "bg", "kill"}
LOOKUPS = {"type", "which", "hash", "whence"}
PREFIXES = {"exec", "nohup", "time", "nice", "builtin", "noglob", "nocorrect"}
OPEN_WORDS = {"if": "fi", "while": "done", "until": "done", "for": "done", "case": "esac", "{": "}"}


def _inline_name(base):
    return base if SIMPLE_WORD.match(base) and base not in SHELL_WORDS else "sh"


def _secret(path):
    return secretfiles.is_secret_file(path)


def _load_keys(path, keys=("hooks", "enabledPlugins")):
    """Only `keys` of a JSON settings file; everything else is dropped as soon as it is parsed."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    kept = {k: data[k] for k in keys if k in data}
    data.clear()
    return kept


def _enabled_merge(*dicts):
    out = {}
    for d in dicts:
        if isinstance(d, dict):
            out.update(d)
    return out


def _plugin_dirs(home_dir, cwd, enabled):
    """[(name, dir)] of enabled plugins that have hooks/hooks.json."""
    root = os.path.join(home_dir, ".claude", "plugins")
    found = []
    # installed from a marketplace: installed_plugins.json, key "name@marketplace", on when enabledPlugins says so
    try:
        with open(os.path.join(root, "installed_plugins.json"), encoding="utf-8") as fh:
            installed = json.load(fh).get("plugins", {})
    except (OSError, ValueError, AttributeError):
        installed = {}
    for key, entries in (installed.items() if isinstance(installed, dict) else []):
        if enabled.get(key) is not True:
            continue
        for e in entries if isinstance(entries, list) else [entries]:
            if not isinstance(e, dict) or not isinstance(e.get("installPath"), str):
                continue
            if e.get("scope") in ("project", "local") and e.get("projectPath") and \
                    os.path.realpath(e["projectPath"]) != os.path.realpath(cwd):
                continue
            found.append((key.split("@")[0], e["installPath"]))
    # pushed by an organisation: synced/<org>/manifest.json; `required` ones cannot be turned off,
    # others follow enabledPlugins["name@synced"], defaulting to on unless offered as merely `available`
    sync = os.path.join(root, "synced")
    for org in sorted(os.listdir(sync)) if os.path.isdir(sync) else []:
        try:
            with open(os.path.join(sync, org, "manifest.json"), encoding="utf-8") as fh:
                plugins = json.load(fh).get("plugins", [])
        except (OSError, ValueError, AttributeError):
            continue
        for p in plugins if isinstance(plugins, list) else []:
            if not isinstance(p, dict) or not isinstance(p.get("name"), str):
                continue
            pref = p.get("installationPreference")
            on = enabled.get(p["name"] + "@synced")
            if pref != "required" and not (on if on is not None else pref != "available"):
                continue
            gen = p.get("generation")
            sub = p["name"] + (f"~g{gen}" if isinstance(gen, int) and gen > 1 else "")
            found.append((p["name"], os.path.join(sync, org, sub)))
    return [(n, d) for n, d in found if os.path.isfile(os.path.join(d, "hooks", "hooks.json"))]


def _iter_hooks(hooks):
    """(event, matcher, command) for every `type: command` hook in a `hooks` object."""
    if not isinstance(hooks, dict):
        return
    for event, groups in hooks.items():
        for g in groups if isinstance(groups, list) else []:
            if not isinstance(g, dict):
                continue
            matcher = g.get("matcher") if isinstance(g.get("matcher"), str) and g.get("matcher") else None
            for h in g.get("hooks", []) if isinstance(g.get("hooks"), list) else []:
                if isinstance(h, dict) and h.get("type") == "command" and isinstance(h.get("command"), str):
                    yield str(event), matcher, h["command"]


# ---------------------------------------------------------------- reading shell code

class Op(str):
    """An operator token (`;`, `&&`, `|`, `(`, a redirection ...), as opposed to a word."""


def _split_ops(run):
    out, i = [], 0
    while i < len(run):
        for op in OPS:
            if run.startswith(op, i):
                out.append(Op(op))
                i += len(op)
                break
        else:
            i += 1
    return out


HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def _strip_heredocs(text):
    """Drop here-document bodies: they are data (often another language's code), not shell commands."""
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        out.append(lines[i])
        m = HEREDOC.search(lines[i])
        i += 1
        if m:
            while i < len(lines) and lines[i].strip() != m.group(2):
                i += 1
            i += 1  # the closing delimiter
    return "\n".join(out)


def _strip_comments(text):
    """Drop shell comments: a `#` that starts a word, outside quotes, up to the end of the line. Done before
    tokenizing because a comment may hold a lone quote (`# don't ...`), and because `#` inside a word
    (`${#list}`, `a#b`) is not a comment."""
    out, i, n, quote = [], 0, len(text), None
    while i < n:
        c = text[i]
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
        elif quote == "$'":  # ANSI-C quoting: backslash escapes apply
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == "'":
                quote = None
        elif quote == '"':
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                quote = None
        elif c == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 1
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|()"):
            while i < n and text[i] != "\n":
                i += 1
            continue
        else:
            if c == "$" and i + 1 < n and text[i + 1] == "'":
                quote = "$'"
                out.append("$'")
                i += 2
                continue
            if c in "'\"":
                quote = c
            out.append(c)
        i += 1
    return "".join(out)


def _tokens(text):
    """Words (str) and operators (Op), comments dropped. None when the text is not readable shell."""
    lex = shlex.shlex(_strip_comments(_strip_heredocs(text)), posix=True, punctuation_chars=PUNCT)
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        raw = list(lex)
    except ValueError:
        return None
    out = []
    for t in raw:
        if t and all(c in PUNCT for c in t):
            out.extend(_split_ops(t))
        else:
            out.append(t)
    return out


SCRIPT_DIR_RE = [
    re.compile(r'\$\(\s*cd\s+"?\$\(\s*dirname\s+"?\$(?:\{?0\}?|\{BASH_SOURCE(?:\[0\])?\}|BASH_SOURCE)"?\s*\)"?\s*'
               r'(?:&&|;)\s*pwd(?:\s+-P)?\s*\)'),
    re.compile(r'\$\(\s*dirname\s+"?\$(?:\{?0\}?|\{BASH_SOURCE(?:\[0\])?\}|BASH_SOURCE)"?\s*\)'),
    re.compile(r'\$\{0%/\*\}'),
]


class Found:
    """What a piece of shell code ends up running: an interpreter, a shell, some other program, or an exit."""

    def __init__(self, kind, name=None, path=None):
        self.kind, self.name, self.path = kind, name, path


class Reader:
    """Walks shell code in order and reports the first interpreter it would start.
    Nothing is executed: files are read (never secret ones), `[ -x FILE ]` style tests are answered with stat()."""

    def __init__(self, home_dir, plugin_root, cwd, path_list):
        self.home, self.plugin_root, self.cwd, self.path_list = home_dir, plugin_root, cwd, path_list
        self.script = None        # the first script file met (its base name is all that is reported)
        self.uncertain = False    # some command could not be read (unknown variable, `$(...)`, `eval`)
        self.first_word = None

    # -- words
    def expand(self, word, vars_):
        """-> list of candidate values, or None when it holds something we cannot know."""
        if word.startswith("~/") or word == "~":
            word = self.home + word[1:]
        m = re.match(r"^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$", word)
        if m:  # a whole word that is one variable may carry several candidates (a for-loop list)
            name = m.group(1) or m.group(2)
            vals = self._var(name, vars_)
            return list(vals) if vals else None

        def sub(mm):
            name, op, default = mm.group(1) or mm.group(4), mm.group(2), mm.group(3)
            vals = self._var(name, vars_)
            if vals and len(vals) == 1 and (vals[0] or not op or op == "-"):
                return vals[0]
            if op is not None:
                return default
            return "\0"
        out = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?-)?([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", sub, word)
        if "\0" in out or "$" in out or "`" in out:
            return None
        if out.startswith("~/"):
            out = self.home + out[1:]
        return [out]

    def _var(self, name, vars_):
        if name in vars_:
            return vars_[name]
        fixed = {"HOME": self.home, "CLAUDE_PLUGIN_ROOT": self.plugin_root, "CLAUDE_PROJECT_DIR": self.cwd}
        return [fixed[name]] if fixed.get(name) else None

    def one(self, word, vars_):
        vals = self.expand(word, vars_)
        return vals[0] if vals and len(vals) == 1 else None

    def file_of(self, value):
        if not value:
            return None
        p = value if os.path.isabs(value) else os.path.join(self.cwd, value)
        return p if os.path.isfile(p) else None

    # -- files
    def read_file(self, path, depth, default_shell="sh", named=True):
        """What running this file starts. named: the file was written as a path (in the hook or a script it runs),
        so it is the hook's script; a program found by name on PATH is only looked into."""
        if _secret(path) or depth > MAX_DEPTH:
            self.uncertain = True
            return None
        try:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_SCRIPT_BYTES)
        except OSError:
            self.uncertain = True
            return None
        binary = not raw.startswith(b"#!") and (
            b"\0" in raw[:1024] or raw[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"))
        if binary:
            return Found("program", os.path.basename(path), path)
        if named and self.script is None:
            self.script = path
        if raw.startswith(b"#!"):
            first, _, body = raw.partition(b"\n")
            words = first[2:].decode("utf-8", "replace").split()
            if words and os.path.basename(words[0]) == "env":
                rest = words[1:]
                if rest and rest[0] in ("-S", "--split-string"):
                    rest = rest[1:]
                rest = [w for w in rest if not w.startswith("-") and not NAME_EQ.match(w)]
                prog = rest[0] if rest else None
            else:
                prog = words[0] if words else None
            if not prog:
                return None
            name = os.path.basename(prog)
            where = prog if os.path.isabs(prog) else shims.which(prog, self.path_list)
            if name in SHELLS:
                return self.read_code(body.decode("utf-8", "replace"), depth + 1, (name, where), script=path)
            if INTERP_RE.match(name):
                return Found("interp", name, where) if where else None
            return Found("program", name, where)
        return self.read_code(raw.decode("utf-8", "replace"), depth + 1, (default_shell, "/bin/sh"), script=path)

    def read_body(self, path, depth, shell):
        """A file run as `bash FILE`: read with that shell whatever its #! line says."""
        if _secret(path) or depth > MAX_DEPTH:
            self.uncertain = True
            return None
        try:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_SCRIPT_BYTES)
        except OSError:
            self.uncertain = True
            return None
        if self.script is None:
            self.script = path
        return self.read_code(raw.decode("utf-8", "replace"), depth, shell, script=path)

    def read_code(self, text, depth, shell=None, script=None):
        """First interpreter started by this shell code; else `shell` (the one running it) when every command was
        understood; else None."""
        if depth > MAX_DEPTH:
            self.uncertain = True
            return None
        if script:
            d = os.path.dirname(script)
            for rx in SCRIPT_DIR_RE:
                text = rx.sub(lambda _m: d, text)
        toks = _tokens(text)
        if toks is None:
            self.uncertain = True
            return None
        vars_ = {"0": [script]} if script else {}
        before = self.uncertain
        self.uncertain = False
        found = self._walk(toks, vars_, depth)
        unsure = self.uncertain
        self.uncertain = before or unsure
        if found and found.kind == "interp":
            return found
        if found and found.kind == "shell":
            return found
        if shell and not unsure and shell[1]:
            return Found("shell", shell[0], shell[1])
        return None

    # -- walking
    @staticmethod
    def _is_op(t, value=None):
        return isinstance(t, Op) and (value is None or t == value)

    def _skip_group(self, toks, i):
        """Index just past the command or group starting at i (`{ ...; }`, `( ... )`, an if/for/while/case
        compound, or one simple command)."""
        n = len(toks)
        if i < n and not isinstance(toks[i], Op) and toks[i] in OPEN_WORDS:
            stack, j = [], i
            while j < n:
                t = toks[j]
                if not isinstance(t, Op):
                    if t in OPEN_WORDS:
                        stack.append(OPEN_WORDS[t])
                    elif stack and t == stack[-1]:
                        stack.pop()
                        if not stack:
                            return j + 1
                j += 1
            return n
        if i < n and self._is_op(toks[i], "("):
            level, j = 0, i
            while j < n:
                if self._is_op(toks[j], "("):
                    level += 1
                elif self._is_op(toks[j], ")"):
                    level -= 1
                    if level == 0:
                        return j + 1
                j += 1
            return n
        j = i
        while j < n and not (isinstance(toks[j], Op) and toks[j] in SEPARATORS):
            j += 1
        return j

    def _next_branch(self, toks, i, targets):
        """Index of the next word in targets that belongs to the same if (nested ifs skipped), or len(toks)."""
        level, j, n = 0, i, len(toks)
        while j < n:
            t = toks[j]
            if not isinstance(t, Op):
                if t == "if":
                    level += 1
                elif t == "fi" and level:
                    level -= 1
                elif level == 0 and t in targets:
                    return j
            j += 1
        return n

    def _walk(self, toks, vars_, depth):
        n, i, last, nest, case_pat = len(toks), 0, None, 0, False
        ifs = []  # per open `if`: the result of the condition whose branch is being read (True/False/None)
        fallback = None
        while i < n:
            t = toks[i]
            if isinstance(t, Op):
                if t in ("&&", "||"):
                    if (t == "||" and last is True) or (t == "&&" and last is False):
                        i = self._skip_group(toks, i + 1)
                        continue
                elif t in (";;", ";&"):
                    case_pat, last = True, None
                elif t in ("|", "|&"):
                    last = None
                elif t == "(":
                    nest, last = nest + 1, None
                elif t == ")":
                    nest, last = max(nest - 1, 0), None
                i += 1
                continue
            if case_pat:  # a case pattern: skip up to its `)`
                if t == "esac":
                    case_pat, nest, i = False, max(nest - 1, 0), i + 1
                    continue
                while i < n and not self._is_op(toks[i], ")"):
                    i += 1
                case_pat, i = False, i + 1
                continue
            if t == "if":
                ifs.append(None)
                nest, i, last = nest + 1, i + 1, None
                continue
            if t == "then" and ifs:
                ifs[-1] = last
                if last is False:  # read the else / elif branch instead
                    i = self._next_branch(toks, i + 1, ("else", "elif", "fi"))
                    continue
                i += 1
                continue
            if t in ("else", "elif") and ifs:
                if ifs[-1] is True:  # the then-branch was the one taken
                    i = self._next_branch(toks, i + 1, ("fi",))
                    continue
                i, last = i + 1, None
                continue
            if t == "fi":
                if ifs:
                    ifs.pop()
                nest, i = max(nest - 1, 0), i + 1
                continue
            if t in ("while", "until", "{"):
                nest, i = nest + 1, i + 1
                continue
            if t in ("then", "do", "else", "elif", "!", "time"):
                i += 1
                continue
            if t in ("done", "}"):
                nest, i = max(nest - 1, 0), i + 1
                continue
            if t == "case":
                while i < n and toks[i] != "in":
                    i += 1
                nest, case_pat, i = nest + 1, True, i + 1
                continue
            if t == "for":
                name = toks[i + 1] if i + 1 < n and not isinstance(toks[i + 1], Op) else None
                j, values = i + 2, []
                if j < n and toks[j] == "in":
                    j += 1
                    while j < n and not isinstance(toks[j], Op):
                        vals = self.expand(toks[j], vars_)
                        values.extend(vals or [])
                        j += 1
                if name:
                    vars_[name] = [v for v in values if v] or None
                while j < n and toks[j] != "do":
                    j += 1
                nest, i = nest + 1, j + 1
                continue
            # a function definition: name ( ) { ... } -- its body runs only when called; not followed
            if i + 2 < n and self._is_op(toks[i + 1], "(") and self._is_op(toks[i + 2], ")"):
                j = i + 3
                while j < n and self._is_op(toks[j], "\n"):
                    j += 1
                if j < n and toks[j] == "{":
                    i = self._skip_group(toks, j)
                    continue
            if t == "function":
                j = i + 2
                while j < n and isinstance(toks[j], Op) and toks[j] in ("\n", "(", ")"):
                    j += 1
                i = self._skip_group(toks, j) if j < n and toks[j] == "{" else i + 1
                continue
            # a simple command: words up to the next separator; redirections and their targets dropped
            words, j = [], i
            while j < n and not (isinstance(toks[j], Op) and toks[j] in SEPARATORS):
                if isinstance(toks[j], Op):
                    j += 2
                    continue
                words.append(toks[j])
                j += 1
            i = j
            found, last = self.simple(words, vars_, depth)
            if found is None:
                continue
            if found.kind == "interp":
                return found
            if found.kind == "exit" and nest == 0:
                return fallback
            if found.kind == "shell" and fallback is None:
                fallback = found
        return fallback

    def test(self, args, vars_):
        """[ -x FILE ] and friends, answered without running anything. None when unknown."""
        args = [a for a in args if a not in ("]", "]]")]
        if len(args) == 2 and args[0] in ("-x", "-f", "-e", "-d", "-n", "-z", "-s"):
            v = self.one(args[1], vars_)
            if v is None:
                return None
            if args[0] == "-n":
                return bool(v)
            if args[0] == "-z":
                return not v
            if not v:
                return False
            p = v if os.path.isabs(v) else os.path.join(self.cwd, v)
            return {"-x": os.path.isfile(p) and os.access(p, os.X_OK), "-f": os.path.isfile(p),
                    "-e": os.path.exists(p), "-d": os.path.isdir(p),
                    "-s": os.path.isfile(p) and os.path.getsize(p) > 0}[args[0]]
        return None

    def simple(self, words, vars_, depth):
        """-> (Found or None, exit status as True/False/None)."""
        k = 0
        while k < len(words) and NAME_EQ.match(words[k]):
            k += 1
        if k == len(words):  # only assignments: they set shell variables
            for w in words:
                name, value = NAME_EQ.match(w).groups()
                vars_[name] = self.expand(value, vars_) if value else [""]
            return None, True
        words = words[k:]
        while words:
            cmd = words[0]
            if self.first_word is None:
                self.first_word = cmd
            if cmd in PREFIXES:
                words = words[1:]
                while words and words[0].startswith("-") and cmd != "exec":
                    words = words[1:]
                continue
            if cmd == "command":
                if len(words) > 1 and words[1] in ("-v", "-V"):
                    return None, self._resolvable(words[2:], vars_)
                words = [w for w in words[1:] if w != "-p"]
                continue
            if os.path.basename(cmd) == "env":
                rest = words[1:]
                out = []
                while rest:
                    w = rest.pop(0)
                    if w in ("-S", "--split-string") and rest:
                        out = rest.pop(0).split() + rest
                        break
                    if w in ("-u", "-P", "-C") and rest:
                        rest.pop(0)
                        continue
                    if w.startswith("-") or NAME_EQ.match(w):
                        continue
                    out = [w] + rest
                    break
                words = out
                continue
            break
        if not words:
            return None, None
        cmd, args = words[0], words[1:]
        if cmd in ("[", "[[", "test"):
            return None, self.test(args, vars_)
        if cmd == "exit":
            return Found("exit"), None
        if cmd in NOT_EXEC:
            return None, None
        if cmd in LOOKUPS:
            return None, self._resolvable([a for a in args if not a.startswith("-")], vars_)
        if cmd in ("eval", "source", "."):
            self.uncertain = True
            return None, None
        cands = self.expand(cmd, vars_)
        if not cands:
            self.uncertain = True
            return None, None
        for c in cands:
            if not c:
                continue
            found = self.program(c, args, vars_, depth)
            if found == "missing":
                continue
            return found, None
        if any(cands):
            # nothing of that name on PATH: a function of the script, or a program the hook's own PATH may have.
            # Whatever it runs is unknown, so the script's own shell is no longer a safe answer.
            self.uncertain = True
        return None, None

    def _resolvable(self, names, vars_):
        if not names:
            return None
        v = self.one(names[0], vars_)
        if v is None:
            return None
        return bool(shims.which(v, self.path_list)) if "/" not in v else os.access(v, os.X_OK)

    def program(self, c, args, vars_, depth):
        """What running `c args` starts. "missing" when c does not exist (the next candidate is tried)."""
        name = os.path.basename(c)
        if "/" in c:
            path = c if os.path.isabs(c) else os.path.join(self.cwd, c)
            if not (os.path.isfile(path) and os.access(path, os.X_OK)):
                return "missing"
        else:
            path = shims.which(c, self.path_list)
            if not path:
                return "missing"
        if INTERP_RE.match(name):
            if name in SHELLS:
                code, i = None, 0
                while i < len(args) and args[i].startswith(("-", "+")) and args[i] not in ("-", "--"):
                    a = args[i]
                    if not a.startswith("--") and "c" in a[1:]:
                        code = args[i + 1] if i + 1 < len(args) else ""
                        break
                    i += 2 if a in ("-o", "+o") else 1
                if code is not None:
                    return self.read_code(code, depth + 1, (name, path))
                f = self.file_of(self.one(args[i], vars_)) if i < len(args) else None
                if f:
                    return self.read_body(f, depth + 1, (name, path))
                self.uncertain = True  # commands come from stdin or elsewhere
                return None
            for a in args:  # the script an interpreter is given, for the report's `script` column
                if a in ("-c", "-e", "-m"):
                    break
                if not a.startswith("-"):
                    f = self.file_of(self.one(a, vars_))
                    if f and not _secret(f) and self.script is None:
                        self.script = f
                    break
            return Found("interp", name, path)
        return self.read_file(path, depth + 1, named="/" in c) or Found("program", name, path)


def parse_command(command, home_dir, plugin_root, cwd, path_list):
    """-> (script, interpreter, resolves_to). `script` is a file name or a bare word, never the command text.
    interpreter is None when it cannot be told."""
    r = Reader(home_dir, plugin_root, cwd, path_list)
    found = r.read_code(command, 0)
    if r.script:
        script = os.path.basename(r.script)
    else:
        w = r.first_word or ""
        base = os.path.basename(w)
        if "/" in w and os.path.isfile(w) and SIMPLE_WORD.match(base):
            script = base  # a program given by its path, e.g. /usr/bin/true
        elif base in SHELL_WORDS or not base:
            script = "sh"
        elif shims.which(base, path_list) or INTERP_RE.match(base):
            script = _inline_name(base)
        else:
            script = UNKNOWN_CMD  # not a program on PATH: may be anything, so its name is not shown
    if found and found.kind in ("interp", "shell") and found.path:
        return script, found.name, found.path
    return script, None, None


def collect(home_dir=None, cwd=None, path_list=None, roots=None):
    """The `hooks` section of a snapshot: one row per distinct command hook.
    path_list / roots default to the login shell's (shims.LoginPathError if it cannot be read)."""
    h = home_dir or shims.home()
    cwd = cwd or os.getcwd()
    if path_list is None:
        info = shims.login_info()
        path_list = info["path"]
        roots = info["roots"] if roots is None else roots
    plist = path_list
    user = _load_keys(os.path.join(h, ".claude", "settings.json"))
    rcwd, rh = os.path.realpath(cwd), os.path.realpath(h)
    project = not (rcwd == rh or rh.startswith(rcwd.rstrip("/") + "/"))  # cwd is ~ or above it: no project
    proj = _load_keys(os.path.join(cwd, ".claude", "settings.json")) if project else {}
    local = _load_keys(os.path.join(cwd, ".claude", "settings.local.json")) if project else {}
    enabled = _enabled_merge(user.get("enabledPlugins"), proj.get("enabledPlugins"), local.get("enabledPlugins"))

    sources = [("settings", user.get("hooks"), None), ("project", proj.get("hooks"), None),
               ("project", local.get("hooks"), None)]
    for name, d in _plugin_dirs(h, cwd, enabled):
        sources.append(("plugin:" + name, _load_keys(os.path.join(d, "hooks", "hooks.json"), ("hooks",)).get("hooks"), d))

    env = shims.clean_env(":".join(plist))
    env["HOME"] = h
    trusted = shims.trusted_dirs(h, plist, roots)
    untrusted = [os.path.join(h, ".claude", "plugins")] + [d for _, _, d in sources if d]
    if project:
        untrusted.append(cwd)
    rows, keys, cost = [], set(), {}
    for source, hooks, plugin_root in sources:
        for event, matcher, command in _iter_hooks(hooks):
            script, interp, where = parse_command(command, h, plugin_root, cwd, plist)
            digest = hashlib.sha256(command.encode("utf-8", "replace")).hexdigest()[:16]
            key = (event, matcher, source, digest)
            if key in keys:  # the same command listed twice (e.g. one per `if` condition): one row
                continue
            keys.add(key)
            via = bool(where) and shims.in_shim_dir(where, h, roots)
            note = None
            if where and not shims.is_trusted(where, trusted, untrusted):
                note = "没量（路径来自钩子，不执行）"
            elif where:
                if where not in cost:
                    cost[where] = shims.measure_interpreter(where, env=env)
                m = cost[where]
                if not m or m.get("error"):
                    note = (m or {}).get("error") or "没量成"
            est = cost[where]["procs"] if where and note is None else None
            if not via:
                recipe = None
            elif source == "settings":  # the user's own ~/.claude/settings.json
                recipe = "hook-absolute-interpreter"
            else:  # a plugin's or a repository's shared settings: someone else's file stays as it is; the fast path
                   # fixes the name it uses
                recipe = "pyenv-fast" if shims.manager_of(where, h, roots) == "pyenv" else None
            row = {"event": event, "matcher": matcher, "source": source, "script": script,
                   "interpreter": interp, "resolves_to": shims.tilde(where, h), "via_shim": via,
                   "est_procs": est, "recipe": recipe}
            if note:
                row["note"] = note
            rows.append(row)
    return rows


def render_text(section):
    lines = ["Claude Code 的钩子（每次工具调用、提交提示词等时刻自动运行的命令）会不会经过",
             "垫片（版本管理器放在 PATH 里、用来挑选版本的小脚本）：", ""]
    if not section:
        lines.append("没找到命令型钩子。")
    for r in section:
        where = r["resolves_to"] or "（PATH 上找不到）"
        m = f"[{r['matcher']}]" if r.get("matcher") else ""
        if r.get("est_procs") is not None:
            est = f"调一次约 {r['est_procs']} 个进程"
        else:
            est = r.get("note") or "开销量不出"
        lines.append(f"{r['event']}{m}  来源 {r['source']}  {r['script']}")
        if r["interpreter"]:
            flag = "经过垫片" if r["via_shim"] else "不经过垫片"
            lines.append(f"    推断用的解释器 {r['interpreter']} → {where}，{flag}，{est}")
        else:
            lines.append("    没认出用的是哪个解释器（命令或脚本里有读不懂的部分，或者它不调解释器），不下结论")
        if r.get("recipe"):
            lines.append(f"    可选改法：{r['recipe']}（见 references/recipes.md）")
    lines += ["",
              "说明：解释器是从钩子命令和它调用的脚本里静态推断的，钩子本身没有被执行；只量了可信目录（登录 shell",
              "的 PATH、版本管理器目录）里的解释器，项目和插件目录里的文件一律不运行。按登录 shell 的 PATH 解析；",
              "Claude Code 应用里钩子实际用的 PATH 可能和登录 shell 不同。改了钩子或 PATH 后要重启应用才生效。"]
    return "\n".join(lines)
