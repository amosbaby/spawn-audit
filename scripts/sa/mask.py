"""Hide everything in one line of a shell start-up file that is not plainly structure, before the line is shown
anywhere (terminal, JSON snapshot, HTML report, the `lines` command).

mask_line(text) is an allow-list: a piece of the line is copied to the output only when it belongs to one of the
classes below; every other piece becomes "…" (U+2026, the only character ever used for hiding, so "…" in the result
means "something was hidden here" and a result without "…" is the input unchanged).

What is shown
- shell structure: reserved words, `[[ ]]`, `[ ]`, `{ }`, `( )`, `&& || ; | & !`, redirections (`2>/dev/null`, `>&2`),
  white space, a lone trailing `\\`;
- the command name of each simple command: lower-case letters with `_ . + -`, no piece longer than 16 letters; a
  few well-known names that contain digits (python3, p10k, ...); or a path that starts with `/ ~ ./ ../ $`;
- options: `-` and `--`, up to four letters after one dash (`-Uz`), `--long-option`; `--name=value` is shown as
  `--name=…`, anything else that starts with a dash as `-…`;
- plain arguments: at most 16 lower-case letters, `_` and `-` (`init`, `zsh`, `compinit`);
- references and paths, bare or as one quoted string: `$NAME`, `${NAME}`, `${NAME:-…}` (default hidden), `$(…)`,
  backticks and `<(…)` (their content is masked by these same rules), and `/`-separated paths. A reference has to be
  a whole path segment (`$HOME/bin`, never `$HOME-x`); a path without a leading `/ ~ . $` has to be all lower-case;
- assignments (`NAME=value`, `NAME+=`, `NAME[key]=`, alone, before a command, or as an argument of export / typeset /
  alias / env / any command): the name is shown, the value is hidden (`NAME=…`, `NAME="…"`, `NAME=(…)`) unless it is
  a `:`-separated list of paths that each start with `/ ~ $`, or one command substitution. A name that sounds like a
  secret (KEY, TOKEN, SECRET, PASS, PWD, PAT, DSN, AUTH, CRED, URL, WEBHOOK, ...) never shows a literal value, and of
  a command substitution only the command name: `export FOO_API_KEY="$(security …)"`;
- the scheme of a URL (`https://…`), a simple heredoc delimiter;
- a comment as `# …`.

What is hidden even when it would fit a class above
- the argument after an option that asks for a credential (its name contains pass / pw / token / secret / key /
  auth / user / login / cred / header / bearer / cookie / webhook / jwt / dsn, or it is a short option ending in
  u, p, H, k, P or w); every argument that is not an option after a bare word that contains one of those words
  or `setenv`, after echo / print / printf, and after `NAME=value` with a name that sounds like a secret; the
  word after `== != = =~` in a test;
- anything that looks generated: upper-case, lower-case and digits together; 16 or more characters with letters and
  digits (except a lower-case name with one short number, like `powerlevel10k.zsh-theme`); 20 or more characters
  that are not short words joined by `- _ .`; and, as before this rewrite, any run of 24 or more `[A-Za-z0-9_-]`;
- a path that contains token / secret / passw / credential;
- everything after `<<<`, and after a heredoc delimiter;
- the whole simple command when its first word is not a command name, and the whole line (indentation kept) when
  that is the first word of the line: `-----BEGIN ...`, `password: x`, `key = value`, a line of base64, JSON, text
  with full-width or other non-ASCII characters.

What this does NOT promise
- It is a heuristic that sees one line at a time. It does not know whether a line is the middle of a heredoc, of a
  quoted string or of a command continued with `\\`; such a line is judged as if it were a command.
- A secret that looks exactly like something on the allow-list is shown: a short lower-case word used as a bare
  argument or alone on a line (`mytool connect tiger`), a short lower-case `a/b` pair, a value that is a path
  (`FOO=/tiger`), a word after `$`, a four-letter "option", a word after `--`. Names (of variables, aliases,
  functions, commands, files) are shown by design, so a secret must not be used as a name.
- The list of options and words that ask for a credential is a guess; the argument of an option it does not know
  (`--pin tiger`) is judged as a plain argument.
- It does not hide host names or user names that are written as plain lower-case words.
So the output is safe to paste only in the sense that values, quoted text, URLs, and everything unrecognised are
gone; it is not a proof that no secret is left. Any input returns a string; no input raises.
"""
import re

ELLIPSIS = "…"

# ---- The allow-list. Every pattern is ASCII-only on purpose: full-width and other look-alikes never match. --------
LONG_RUN = re.compile(r"[A-Za-z0-9_\-]{24,}")
SECRET_NAME = re.compile(
    r"KEY|TOKEN|SECRET|PASS|PWD|DSN|AUTH|CRED|URL|URI|WEBHOOK|COOKIE|SESSION|PRIVATE|SALT|JWT|BEARER|(?:^|_)PAT(?:_|$)",
    re.IGNORECASE)
_CRED_WORD = re.compile(r"pass|pw|token|secret|key|auth|user|login|cred|header|bearer|cookie|webhook|jwt|dsn|setenv",
                        re.IGNORECASE)
_CRED_SHORT = re.compile(r"-[A-Za-z]*[upHkPw]")
_PRIVATE_PATH = re.compile(r"token|secret|passw|credential", re.IGNORECASE)
_TEXT_COMMANDS = frozenset(("echo", "print", "printf"))
_KNOWN_WITH_DIGITS = frozenset(("python2", "python3", "pip2", "pip3", "p10k", "z4h", "k9s", "base64", "md5", "md5sum",
                                "sha1sum", "sha256sum", "gpg2", "bzip2"))

_WORDISH = re.compile(r"[a-z]{1,16}|[A-Z]{1,16}|[A-Z][a-z]{1,15}")
_NOT_LETTERS = re.compile(r"[^A-Za-z]+")
_DIGITS = re.compile(r"[0-9]+")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_COMMAND = re.compile(r"[a-z_][a-z_.+\-]*")
_PLAIN = re.compile(r"[a-z_][a-z_\-]{0,15}")
_SHORT_OPT = re.compile(r"-[A-Za-z]{1,4}")
_LONG_OPT = re.compile(r"--[a-z0-9][a-z0-9\-]*")
_LONG_OPT_VALUE = re.compile(r"(--[a-z0-9][a-z0-9\-]*)=(.*)", re.DOTALL)
_ASSIGN_HEAD = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?=)")
_VAR = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9?#@*$!\-])")
_PARAM_DEFAULT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(:?[\-=+?])(.*)", re.DOTALL)
_SCHEME = re.compile(r"[a-z]{2,10}(?:\+[a-z]{2,10})?://")
_REDIRECT = re.compile(r"[0-9]{0,2}(?:&>>|&>|>>|>\||>&|<&|<>|>|<)")
_FD = re.compile(r"[0-9]{1,2}|-")
_HEREDOC_WORD = re.compile(r"[A-Za-z_]{1,16}|'[A-Za-z_]{1,16}'|\"[A-Za-z_]{1,16}\"")

# A word that may be shown as a path is first reduced to a skeleton: its literal text, with one _REF character in
# place of each $NAME / ${...} / $(...) / `...` / <(...). The skeleton has to match one of the three shapes below.
_REF = "\x00"
_PATH_TEXT = re.compile(r"[A-Za-z0-9_.~/:\-]+")
_SEGMENT = r"(?:\x00|[A-Za-z0-9_.\-]+)"
_ANCHORED = r"(?:(?:~|\x00|\.\.?)(?:/" + _SEGMENT + r"?)*|(?:/" + _SEGMENT + r"?)+)"
_COMMAND_PATH = re.compile(_ANCHORED)
_ARG_PATH = re.compile(_ANCHORED + r"|[a-z0-9_.\-]+(?:/(?:\x00|[a-z0-9_.\-]+)?)+")
_PATH_LIST = re.compile(_ANCHORED + r"(?::" + _ANCHORED + r")*")
_SEGMENT_SPLIT = re.compile(r"[/:~\x00]")

_BREAK = frozenset(";&|()<>")
_OPERATORS = (";;&", ";;", ";&", ";|", "&&", "||", "|&", "&!", "&|", ";", "|", "&", "(", ")")
_THEN_COMMAND = frozenset(("if", "then", "else", "elif", "do", "while", "until", "time", "!", "{", "coproc", "always",
                           "fi", "done", "esac", "}", "end"))
_THEN_WORDS = frozenset(("for", "select", "foreach", "case", "function", "[["))
_TEST_COMMANDS = frozenset(("[[", "[", "test"))
_TEST_WORDS = frozenset(("==", "!=", "=~", "=", "!"))  # all but "!" are followed by a literal to compare with
_MAX_DEPTH = 6  # nested $( ... ) deeper than this are hidden instead of parsed


def is_secret_name(name):
    """True when a variable name sounds like it holds a secret (the stricter assignment rule applies to it)."""
    return bool(SECRET_NAME.search(name or ""))


def _random(text):
    """True when text (a name, an option, one path segment) looks generated rather than written by a person."""
    if LONG_RUN.search(text):
        return True
    upper, lower = re.search(r"[A-Z]", text), re.search(r"[a-z]", text)
    digits = _DIGITS.findall(text)
    if upper and lower and digits:
        return True
    if len(text) < 16 or (len(text) < 20 and not digits):
        return False
    if digits and (upper or len(digits) > 1 or len(digits[0]) > 3):
        return True
    return not all(_WORDISH.fullmatch(piece) for piece in _NOT_LETTERS.split(text) if piece)


def _command_name(text):
    if text in _KNOWN_WITH_DIGITS:
        return True
    return (bool(_COMMAND.fullmatch(text)) and not _random(text)
            and all(_WORDISH.fullmatch(piece) for piece in _NOT_LETTERS.split(text) if piece))


# ---- Reading one word. A word is a list of parts (kind, raw text, content, closed). ---------------------------------
# kinds: lit, esc (backslash + character), sq '...', dq "..." (content: its parts), ansi $'...', var $NAME,
# param ${...}, cmd $(...), bt `...`, proc <(...) at the start of a word (glued: elsewhere in it), arith $((...)),
# arr (...) right after NAME=.

def _closing_quote(s, i, quote):
    """Index of the next quote character that is not escaped with a backslash; len(s) when there is none."""
    while i < len(s):
        if s[i] == "\\":
            i += 1
        elif s[i] == quote:
            return i
        i += 1
    return len(s)


def _closing(s, i, opener):
    """Index of the character that closes the construct whose body starts at s[i]; len(s) when it is not closed.
    opener: "(" (closed by ")"), "{" (closed by "}") or '"'."""
    stack = [opener]
    while i < len(s):
        c, top = s[i], stack[-1]
        if c == "\\":
            i += 2
            continue
        if c == "`":
            i = _closing_quote(s, i + 1, "`") + 1
            continue
        if c == "$":  # the same reading as _dollar(), or a line would be cut up differently the second time
            nxt = s[i + 1:i + 2]
            if nxt in ("(", "{"):
                stack.append(nxt)
                i += 2
                continue
            if nxt == "$":
                i += 2
                continue
            if nxt == "'" and top != '"':
                i = _closing_quote(s, i + 2, "'") + 1
                continue
        if top == '"':
            if c == '"':
                stack.pop()
        elif c == '"':
            stack.append('"')
        elif c == "'":
            j = s.find("'", i + 1)
            i = len(s) if j < 0 else j + 1
            continue
        elif top == "(" and c == "(":
            stack.append("(")
        elif (top == "(" and c == ")") or (top == "{" and c == "}"):
            stack.pop()
        if not stack:
            return i
        i += 1
    return len(s)


def _enclosed(kind, s, i, body, end):
    """The part of the given kind that starts at s[i], whose body starts at s[body] and is closed at s[end]."""
    return (kind, s[i:end + 1], s[body:end], end < len(s))


def _dollar(s, i, quoted):
    """The part that starts with the "$" at s[i], or None when that "$" is an ordinary character."""
    nxt = s[i + 1:i + 2]
    if nxt == "(":
        kind = "arith" if s[i + 2:i + 3] == "(" else "cmd"
        return _enclosed(kind, s, i, i + 2, _closing(s, i + 2, "("))
    if nxt == "{":
        return _enclosed("param", s, i, i + 2, _closing(s, i + 2, "{"))
    if nxt == "'" and not quoted:
        return _enclosed("ansi", s, i, i + 2, _closing_quote(s, i + 2, "'"))
    if nxt == '"' and not quoted:
        return _enclosed("ansi", s, i, i + 2, _closing(s, i + 2, '"'))
    m = _VAR.match(s, i)
    return ("var", m.group(0), None, True) if m else None


def _quoted_parts(s):
    """The parts of the inside of a double-quoted string."""
    parts, i, lit = [], 0, 0
    while i < len(s):
        c, part = s[i], None
        if c == "\\":
            part = ("esc", s[i:i + 2], None, True)
        elif c == "`":
            part = _enclosed("bt", s, i, i + 1, _closing_quote(s, i + 1, "`"))
        elif c == "$":
            part = _dollar(s, i, True)
        if part is None:
            i += 1
            continue
        if i > lit:
            parts.append(("lit", s[lit:i], None, True))
        parts.append(part)
        i += len(part[1])
        lit = i
    if i > lit:
        parts.append(("lit", s[lit:i], None, True))
    return parts


def _read_word(s, i):
    """(parts, index after the word) for the word that starts at s[i]. The word ends at white space or at one of
    ; & | ( ) < > outside quotes; it is empty when s[i] is one of those."""
    parts, lit = [], i
    while i < len(s):
        c, part = s[i], None
        if c in _BREAK or c.isspace():
            if c in "<>" and s[i + 1:i + 2] == "(":  # shown only when it is the start of the word
                part = _enclosed("proc" if i == lit and not parts else "glued", s, i, i + 2, _closing(s, i + 2, "("))
            elif c == "(" and not parts and _ASSIGN_HEAD.fullmatch(s, lit, i):
                part = _enclosed("arr", s, i, i + 1, _closing(s, i + 1, "("))
            else:
                break
        elif c == "\\":
            part = ("esc", s[i:i + 2], None, True)
        elif c == "'":
            j = s.find("'", i + 1)
            part = _enclosed("sq", s, i, i + 1, len(s) if j < 0 else j)
        elif c == '"':
            j = _closing(s, i + 1, '"')
            part = ("dq", s[i:j + 1], _quoted_parts(s[i + 1:j]), j < len(s))
        elif c == "`":
            part = _enclosed("bt", s, i, i + 1, _closing_quote(s, i + 1, "`"))
        elif c == "$":
            part = _dollar(s, i, False)
        if part is None:
            i += 1
            continue
        if i > lit:
            parts.append(("lit", s[lit:i], None, True))
        parts.append(part)
        i += len(part[1])
        lit = i
    if i > lit:
        parts.append(("lit", s[lit:i], None, True))
    return parts, i


# ---- Deciding what a word may show. ---------------------------------------------------------------------------------

def _hide(raw, parts):
    """A word that is not shown: "…", keeping the quotes of one quoted string and the scheme of a URL."""
    quote, body = "", raw
    if len(parts) == 1 and parts[0][0] in ("sq", "dq") and parts[0][3]:
        quote, body = raw[0], raw[1:-1]
    if not body:
        return raw
    m = _SCHEME.match(body)
    if not m:
        return quote + ELLIPSIS + quote
    return raw if m.end() == len(body) else quote + m.group(0) + ELLIPSIS + quote


def _hide_value(value):
    """The value of an assignment that is not shown."""
    if not value:
        return ""
    if len(value) == 1:
        kind, raw, content, closed = value[0]
        if kind in ("sq", "dq") and closed:
            return raw if len(raw) == 2 else raw[0] + ELLIPSIS + raw[0]
        if kind == "arr":
            return "(" + (ELLIPSIS if content.strip() else content) + (")" if closed else "")
    return ELLIPSIS


def _param(raw, content, closed):
    """${NAME} as it is, ${NAME:-default} without the default, any other ${...} as ${…}; None when not closed."""
    if not closed:
        return None
    if not content or (_NAME.fullmatch(content) and not _random(content)):
        return raw
    m = _PARAM_DEFAULT.fullmatch(content)
    if m and not _random(m.group(1)):
        return "${" + m.group(1) + m.group(2) + (ELLIPSIS if m.group(3) else "") + "}"
    return "${" + ELLIPSIS + "}"


def _substitution(part, strict, depth):
    """$(...), `...` or <(...) with its content masked; strict: only the command name of the content is kept."""
    kind, raw, content, closed = part
    head, tail = ("`", "`") if kind == "bt" else (raw[:2], ")")
    if depth >= _MAX_DEPTH:
        content = ELLIPSIS if content.strip() else content
    elif strict:
        content = _strict(content, depth + 1)
    else:
        content = _list(content, depth + 1)
    return head + content + (tail if closed else "")


def _pathish(parts, shape, depth):
    """The word as it may be shown when it is made of references and path text in the given shape, else None."""
    head, tail, items = "", "", parts
    if len(parts) == 1 and parts[0][0] == "dq":
        items, closed = parts[0][2], parts[0][3]
        if not closed and not (items and items[-1][0] in ("cmd", "bt") and not items[-1][3]):
            return None  # an open quote is only accepted around a command substitution that is itself still open
        head, tail = '"', '"' if closed else ""
    elif len(parts) == 1 and parts[0][0] == "sq" and parts[0][3]:
        head, tail, items = "'", "'", [("lit", parts[0][2], None, True)]
    skeleton = []
    for kind, raw, content, closed in items:
        if kind == "lit" and _PATH_TEXT.fullmatch(raw):
            skeleton.append(raw)
        elif kind in ("var", "param", "cmd", "bt", "proc"):
            skeleton.append(_REF)
        else:
            return None
    skeleton = "".join(skeleton)
    if not shape.fullmatch(skeleton):
        return None
    if any(_random(seg) or _PRIVATE_PATH.search(seg) for seg in _SEGMENT_SPLIT.split(skeleton) if seg):
        return None
    shown = []
    for part in items:
        kind, raw, content, closed = part
        if kind == "var":
            raw = None if _random(raw[1:]) else raw
        elif kind == "param":
            raw = _param(raw, content, closed)
        elif kind != "lit":
            raw = _substitution(part, False, depth)
        if raw is None:
            return None
        shown.append(raw)
    return head + "".join(shown) + tail


def _command(parts, raw, depth):
    """The command word as it may be shown, or None when it does not look like a command name or a path."""
    if raw in (".", ":", "[") or (len(parts) == 1 and parts[0][0] == "lit" and _command_name(raw)):
        return raw
    if parts[0][0] == "esc" and all(p[0] == "lit" for p in parts[1:]) and (raw[1:] == "." or _command_name(raw[1:])):
        return raw  # \. and \ls: a command name written with a backslash to skip aliases
    return _pathish(parts, _COMMAND_PATH, depth)


def _option(raw):
    """(text to show, whether the next argument is a credential) for a word that starts with "-"."""
    if raw in ("-", "--") or _SHORT_OPT.fullmatch(raw):
        return raw, bool(_CRED_SHORT.fullmatch(raw))
    if _LONG_OPT.fullmatch(raw) and not _random(raw):
        return raw, bool(_CRED_WORD.search(raw))
    m = _LONG_OPT_VALUE.fullmatch(raw)
    if m and not _random(m.group(1)):  # "--password= x": the value was meant to follow the "="
        return m.group(1) + "=" + (ELLIPSIS if m.group(2) else ""), not m.group(2) and bool(_CRED_WORD.search(raw))
    return "-" + ELLIPSIS, bool(_CRED_WORD.search(raw) or _CRED_SHORT.fullmatch(raw))


def _secret_fetch(value, depth):
    """The value of a secret-named assignment when it is exactly one command substitution, else None."""
    head, tail, items = "", "", value
    if len(value) == 1 and value[0][0] == "dq":
        head, tail, items = '"', '"' if value[0][3] else "", value[0][2]
    if len(items) != 1 or items[0][0] not in ("cmd", "bt") or (head and not tail and items[0][3]):
        return None
    return head + _substitution(items[0], True, depth) + tail


def _assignment(parts, depth):
    """NAME=value as it may be shown; "" when even the name has to be hidden; None when it is not an assignment."""
    if not parts or parts[0][0] != "lit":
        return None
    m = _ASSIGN_HEAD.match(parts[0][1])
    if not m or parts[0][1].startswith("=", m.end()):
        return None
    name, key, equals = m.groups()
    rest = parts[0][1][m.end():]
    value = ([("lit", rest, None, True)] if rest else []) + parts[1:]
    if _random(name) or (not value and not (name.isupper() or name.islower())):
        return ""  # the second case is what base64 with one "=" of padding looks like
    if is_secret_name(name):
        shown = _secret_fetch(value, depth)
    else:
        shown = _pathish(value, _PATH_LIST, depth)
    if key:
        key = "[" + (ELLIPSIS if len(key) > 2 else "") + "]"
    return name + (key or "") + equals + (_hide_value(value) if shown is None else shown)


def _strict(s, depth):
    """The content of a secret-named $( ... ): the command name (or "<" of $(<file)) and "…" for all the rest."""
    body = s.lstrip()
    start = len(s) - len(body)
    if not body:
        return s
    if body.startswith("<"):
        rest = body[1:].lstrip()
        return s[:len(s) - len(rest)] + ELLIPSIS if rest else s
    parts, end = _read_word(s, start)
    shown = _command(parts, s[start:end], depth) if end > start else None
    rest = s[end:].lstrip()
    if shown is None or (rest and not s[end].isspace()):
        return s[:start] + ELLIPSIS
    return s[:start] + shown + (s[end:len(s) - len(rest)] + ELLIPSIS if rest else s[end:])


def _list(s, depth, top=False):
    """A command list with everything outside the allow-list hidden. Returns None, only when top is set, if the
    first word of the line is not something a shell command starts with: the caller then hides the whole line."""
    out, i = [], 0
    first = top         # nothing but white space has been read so far
    command = True      # the next word is in command position
    name = ""           # the simple command being read: its name without directories ("" in command position)
    began_line = False  # ... and whether it was the first thing on the line
    mark = 0            # ... and where it starts in out
    nargs = 0           # ... and how many of its arguments have been read
    hide_next = hide_rest = swallow = False
    suspect = False     # just read "TOKEN=" with nothing after the "=": the next word is the value, not a command
    held = ""           # white space read while swallowing; it is shown only if something shown follows it
    while i < len(s):
        c = s[i]
        if c.isspace():
            j = i + 1
            while j < len(s) and s[j].isspace():
                j += 1
            if swallow:
                held = s[i:j]
            else:
                out.append(s[i:j])
            i = j
            continue
        if c == "#":
            out.append(held + "# " + ELLIPSIS)
            held = ""
            break
        substitution = c in "<>" and s[i + 1:i + 2] == "("
        if s.startswith("<<", i):  # heredoc or here-string: nothing after it is shown
            if swallow:
                held = ""
                break
            k = i + (3 if s.startswith("<<<", i) or s.startswith("<<-", i) else 2)
            while k < len(s) and s[k].isspace():
                k += 1
            if not s.startswith("<<<", i):
                end = _read_word(s, k)[1]
                if _HEREDOC_WORD.fullmatch(s, k, end) and (end == len(s) or s[end].isspace()):
                    k = end
            rest = s[k:].lstrip()
            out.append(s[i:len(s) - len(rest)] + ELLIPSIS if rest else s[i:])
            break
        m = None if substitution else _REDIRECT.match(s, i)
        if m:
            k = m.end()
            while k < len(s) and s[k].isspace():
                k += 1
            parts, end = _read_word(s, k)
            if not swallow:
                first = False
                target = s[k:end]
                if end == k or (m.group(0)[-1] == "&" and _FD.fullmatch(target)):
                    out.append(s[i:end])
                else:
                    shown = _pathish(parts, _ARG_PATH, depth)
                    out.append(s[i:k] + (_hide(target, parts) if shown is None else shown))
            held, i = "", end
            continue
        operator = None if substitution else next((o for o in _OPERATORS if s.startswith(o, i)), None)
        if operator:
            out.append(held + operator)
            held, i, first = "", i + len(operator), False
            if not (name == "[[" and operator in ("&&", "||", "(", ")")):
                command, name, hide_next, hide_rest, swallow, suspect = True, "", False, False, False, False
            continue
        parts, j = _read_word(s, i)
        if j == i:  # cannot happen (every character that ends a word is handled above); never loop on it
            parts, j = [("esc", s[i], None, True)], i + 1
        raw = s[i:j]
        i = j
        if swallow:
            held = ""
            continue
        was_first, first = first, False
        if command:
            if raw in _THEN_COMMAND and not suspect:
                out.append(raw)
                continue
            shown = None if raw in _THEN_WORDS else _assignment(parts, depth)
            if suspect:
                shown, suspect = "", False
            if shown:
                out.append(shown)
                suspect = shown[-1] == "=" and is_secret_name(_ASSIGN_HEAD.match(raw).group(1))
                continue
            if shown is None:
                shown = raw if raw in _THEN_WORDS else _command(parts, raw, depth)
            if shown:
                mark, began_line, nargs = len(out), was_first, 0
                out.append(shown)
                command, name = False, raw.rsplit("/", 1)[-1].strip("\"'\\")
                hide_rest = name in _TEXT_COMMANDS or bool(_CRED_WORD.search(raw))
                continue
            if s[i:].lstrip()[:1] == ")":  # a case pattern: "*) ...", "darwin*) ..."
                out.append(ELLIPSIS)
                continue
            if was_first and top:
                return None
            out.append(ELLIPSIS)
            swallow = True
            continue
        nargs += 1
        if raw in ("]]", "]") or (raw in _TEST_WORDS and name in _TEST_COMMANDS):
            out.append(raw)
            name, hide_next = "" if raw == "]]" else name, "=" in raw
        elif raw in ("{", "}"):
            out.append(raw)
            command, name, hide_next, hide_rest = True, "", False, False
        elif raw == "\\" and i == len(s):
            out.append(raw)
        elif nargs == 1 and (raw[0] == "=" or raw == ":") and name not in _TEST_COMMANDS:
            del out[mark:]  # "key = value", "key : value": a settings file, not a command
            if began_line and top:
                return None
            out.append(ELLIPSIS)
            swallow = True
        elif hide_next and raw in ("--", "''", '""'):
            out.append(raw)  # the value is still to come
        elif hide_next:
            out.append(_hide(raw, parts))
            hide_next = raw[0] == "-" and _option(raw)[1]
        elif raw[0] == "-":
            shown, hide_next = _option(raw)
            out.append(shown)
        else:
            shown = None if hide_rest else _assignment(parts, depth)
            if shown is not None:
                out.append(shown or ELLIPSIS)
                hide_rest = is_secret_name(_ASSIGN_HEAD.match(raw).group(1))
                continue
            if not hide_rest:
                shown = raw if _PLAIN.fullmatch(raw) or raw in _KNOWN_WITH_DIGITS else _pathish(parts, _ARG_PATH, depth)
            out.append(_hide(raw, parts) if shown is None else shown)
            hide_rest = hide_rest or raw in _TEXT_COMMANDS or bool(_CRED_WORD.search(raw))
    return "".join(out) + held


def _line(line):
    body = line.lstrip()
    if not body:
        return line
    shown = _list(line, 0, top=True)
    if shown is None or LONG_RUN.search(shown):
        return line[:len(line) - len(body)] + ELLIPSIS
    return shown


def mask_line(text):
    """The line as it may be shown: see the module docstring for what is kept and what is not promised."""
    if text is None:
        return ""
    try:
        return "\n".join(_line(line) for line in str(text).rstrip("\n").split("\n"))
    except Exception:  # a bug here must neither show the line nor break the report
        return ELLIPSIS
