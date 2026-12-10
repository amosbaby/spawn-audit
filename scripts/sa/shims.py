"""How many processes one call of an interpreter costs when it goes through a version manager's shim.

A shim is the small script a version manager (pyenv, rbenv, asdf, ...) puts on PATH to pick which installed version
to run. For each interpreter shim found: the cost through the shim, the cost of the interpreter it ends up running
(`direct`), and what the login shell's PATH actually finds first for that name (`active` / `resolved`).

Everything is judged against the login shell's environment (login_info()). If that cannot be had, nothing is
concluded: LoginPathError propagates and the command line reports the step as failed.
"""
import glob
import os
import pwd
import secrets
import select
import shutil
import subprocess
import tempfile
import time

from . import proctrack, shellstart

CLEAN_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
LOGIN_TIMEOUT = 30.0

# manager -> (variable naming its data directory, default under $HOME, shim subdirectory, installed-version bin glob)
MANAGERS = [
    ("pyenv", "PYENV_ROOT", ".pyenv", "shims", "versions/*/bin"),
    ("rbenv", "RBENV_ROOT", ".rbenv", "shims", "versions/*/bin"),
    ("nodenv", "NODENV_ROOT", ".nodenv", "shims", "versions/*/bin"),
    ("asdf", "ASDF_DATA_DIR", ".asdf", "shims", "installs/*/*/bin"),
    ("mise", "MISE_DATA_DIR", ".local/share/mise", "shims", "installs/*/*/bin"),
]
ROOT_VARS = [m[1] for m in MANAGERS] + ["PYENV_FAST_DIR"]
FAST_DEFAULT = ".local/pyenv-fast"
INTERPRETERS = ["python3", "python", "ruby", "node"]

# no-op arguments per interpreter family, and code that prints the interpreter's real path
NOOP = {"python": ["-c", "pass"], "ruby": ["-e", ""], "node": ["-e", "0"], "perl": ["-e", "1"],
        "shell": ["-c", ":"], "bun": ["-e", "0"]}
WHEREAMI = {"python": ["-c", "import sys; print(sys.executable)"],
            "ruby": ["-e", "print RbConfig.ruby"],
            "node": ["-e", "console.log(process.execPath)"]}

_login_cache = None


class LoginPathError(RuntimeError):
    """The login shell's PATH could not be read; nothing that depends on it may be concluded."""


def family(name):
    """'python3.12' -> 'python', 'bash' -> 'shell'; None when we have no no-op call for it."""
    base = os.path.basename(name)
    if base.startswith("python"):
        return "python"
    if base in ("bash", "sh", "zsh", "dash", "ksh"):
        return "shell"
    for fam in ("ruby", "node", "perl", "bun"):
        if base == fam or base.startswith(fam) and base[len(fam):].replace(".", "").isdigit():
            return fam
    return None


def home():
    return os.path.expanduser("~")


def tilde(path, home_dir=None):
    """Home directory written as ~, so no user name ends up in the output."""
    if path is None:
        return None
    h = (home_dir or home()).rstrip("/")
    if path == h:
        return "~"
    if path.startswith(h + "/"):
        return "~" + path[len(h):]
    return path


def clean_env(path=CLEAN_PATH):
    user = os.environ.get("USER") or pwd.getpwuid(os.getuid()).pw_name
    return {"HOME": home(), "USER": user, "LOGNAME": user, "SHELL": "/bin/zsh", "PATH": path}


def _read_until(proc, end_mark, timeout):
    """stdout of proc up to the line end_mark, without waiting for the pipe to close (a start-up file may leave a
    background job holding it). None on timeout or when the output ends first."""
    fd = proc.stdout.fileno()
    buf = b""
    deadline = time.monotonic() + timeout
    mark = end_mark.encode()
    while mark not in buf:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        ready, _, _ = select.select([fd], [], [], left)
        if not ready:
            continue
        chunk = os.read(fd, 65536)
        if not chunk:
            return None
        buf += chunk
    return buf.decode("utf-8", "replace")


def _ask_login_shell(timeout):
    """{"path": [...], "roots": {VAR: dir}} as a login, interactive zsh started from a clean environment sees them.
    The answer is fenced by two random marks, so whatever the start-up files print around it does not matter."""
    tag = secrets.token_hex(8)
    begin, end = f"<<sa-begin-{tag}>>", f"<<sa-end-{tag}>>"
    script = "print -r -- '%s'; print -r -- \"PATH=$PATH\"; %s print -r -- '%s'" % (
        begin, " ".join(f'print -r -- "{v}=${{{v}-}}";' for v in ROOT_VARS), end)
    # A session of its own, so that the shell finds no terminal to take (run from one, it would set $TTY and run the
    # lines that only a terminal start runs), and everything it starts can be killed together. In the home directory,
    # not where the tool was run from: a start-up file that says $PWD/bin must not name a project.
    env = clean_env()
    try:
        proc = subprocess.Popen(["/bin/zsh", "-lic", script], env=env, cwd=env["HOME"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError as e:
        raise LoginPathError(f"没拿到登录 shell 的 PATH：启动 /bin/zsh 失败（{e.strerror}）") from None
    try:
        out = _read_until(proc, end, timeout)
        if out is not None:
            try:
                proc.wait(timeout=5)  # it has answered; give it a moment to leave on its own
            except subprocess.TimeoutExpired:
                pass
    finally:
        # Every path out, a timeout and Ctrl-C included: nothing the shell or its start-up files started stays running.
        proc.stdout.close()
        shellstart.kill_session(proc.pid)
        proc.wait()
    if out is None or begin not in out:
        raise LoginPathError(f"没拿到登录 shell 的 PATH：`zsh -lic` 在 {timeout:g} 秒内没有给出完整结果"
                             "（启动文件可能在等输入或卡住了）。这一步不下结论。")
    body = out.split(begin, 1)[1].split(end, 1)[0]
    values = {}
    for line in body.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            values[k] = v
    path = [p for p in values.get("PATH", "").split(":") if p]
    if not path:
        raise LoginPathError("没拿到登录 shell 的 PATH：结果是空的。这一步不下结论。")
    roots = {k: values[k] for k in ROOT_VARS if os.path.isabs(values.get(k, ""))}
    return {"path": path, "roots": roots}


def login_info(timeout=LOGIN_TIMEOUT):
    """Cached for the run. Raises LoginPathError instead of guessing."""
    global _login_cache
    if _login_cache is None:
        _login_cache = _ask_login_shell(timeout)
    return {"path": list(_login_cache["path"]), "roots": dict(_login_cache["roots"])}


def login_path():
    return login_info()["path"]


def which(name, path_list):
    """First executable called `name` on the absolute entries of path_list (not resolved through links), or None.
    Relative entries (and `.`) are left out: what they find depends on where the caller happens to stand."""
    entries = [p for p in path_list or [] if os.path.isabs(p)]
    return shutil.which(name, path=":".join(entries)) if entries else None


def same_file(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def manager_roots(home_dir=None, roots=None):
    """[(manager, data directory)] using the login shell's PYENV_ROOT, ASDF_DATA_DIR, ... when set."""
    h = home_dir or home()
    roots = roots or {}
    return [(m, roots.get(var) or os.path.join(h, default)) for m, var, default, _, _ in MANAGERS]


def shim_dirs(home_dir=None, roots=None):
    return [(m, os.path.join(r, sub)) for (m, r), (_, _, _, sub, _) in zip(manager_roots(home_dir, roots), MANAGERS)]


def find_shims(home_dir=None, roots=None):
    """[(manager, shim_dir, cmd, shim_path)] for the interpreter names present in existing shim directories."""
    out = []
    for manager, d in shim_dirs(home_dir, roots):
        if not os.path.isdir(d):
            continue
        for cmd in INTERPRETERS:
            p = os.path.join(d, cmd)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                out.append((manager, d, cmd, p))
    return out


def in_shim_dir(path, home_dir=None, roots=None):
    """Whether path sits directly in one of the known shim directories (or any directory called `shims`)."""
    d = os.path.dirname(path)
    if os.path.basename(d) == "shims":
        return True
    return any(os.path.isdir(s) and same_file(d, s) for _, s in shim_dirs(home_dir, roots))


def manager_of(path, home_dir=None, roots=None):
    d = os.path.dirname(path)
    for manager, s in shim_dirs(home_dir, roots):
        if d == s or os.path.isdir(s) and same_file(d, s):
            return manager
    return None


def _real(p):
    return os.path.realpath(os.path.abspath(p))


def trusted_dirs(home_dir, path_list, roots=None):
    """Directories whose programs may be started to measure them: absolute PATH entries of the login shell,
    version managers' shim and installed-version bin directories, and the pyenv fast path."""
    h = home_dir or home()
    dirs = [p for p in path_list or [] if os.path.isabs(p)]
    for (m, r), (_, _, _, sub, vglob) in zip(manager_roots(h, roots), MANAGERS):
        dirs.append(os.path.join(r, sub))
        dirs.extend(glob.glob(os.path.join(r, vglob)))
    dirs.append(os.path.join((roots or {}).get("PYENV_FAST_DIR") or os.path.join(h, FAST_DEFAULT), "bin"))
    out = set()
    for d in dirs:
        out.add(os.path.normpath(d))
        out.add(_real(d))
    return out


def _inside(path, root):
    root = root.rstrip("/") or "/"
    return path == root or path.startswith(root + "/")


def is_project(home_dir, cwd):
    """Whether cwd is a project directory: not the home directory and not a directory above it (a tool started from
    there has no project, and treating all of ~ as one would distrust everything the user installed)."""
    rcwd, rh = os.path.realpath(cwd), os.path.realpath(home_dir)
    return not (rcwd == rh or rh.startswith(rcwd.rstrip("/") + "/"))


def untrusted_roots(home_dir, cwd):
    """Directories nothing is run from, whatever PATH says: the plugin directory, and the current project (whoever
    wrote the repository chose what is in it). The one list `shims` and `hooks` both use."""
    roots = [os.path.join(home_dir, ".claude", "plugins")]
    if is_project(home_dir, cwd):
        roots.append(cwd)
    return roots


def is_trusted(path, trusted, untrusted_roots=()):
    """A file may be run for measurement only when it lies directly in a trusted directory (as written, or after
    resolving links) and neither the path as written nor its real path is inside an untrusted root (the project,
    plugin directories). Anything else may have been put there by whoever wrote the hook."""
    if not path or not os.path.isabs(path):
        return False
    written, real = os.path.normpath(path), _real(path)
    for root in untrusted_roots:
        for r in {os.path.normpath(root), _real(root)}:
            if _inside(written, r) or _inside(real, r):
                return False
    return os.path.dirname(written) in trusted or os.path.dirname(real) in trusted


def _run_once(argv, env, cwd, max_secs):
    known = proctrack.pids()
    t0 = time.perf_counter()
    p = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    try:
        seen, _ = proctrack.track2(p.pid, max_secs, known, is_done=lambda: p.poll() is not None)
        rc = p.wait(timeout=max_secs)
    except subprocess.TimeoutExpired:
        p.kill()  # our own child only
        p.wait()
        return None
    ms = (time.perf_counter() - t0) * 1000
    return 1 + len(seen), ms, rc  # the process we started counts too


def measure(exe, args, env, cwd=None, runs=2, max_secs=30.0):
    """Processes and milliseconds for one call of `exe args`; the smaller of `runs` tries.
    -> {"procs", "ms"} plus "error" (a Chinese reason) when the call did not succeed; None when it cannot start."""
    tmp = None
    if cwd is None:
        tmp = tempfile.mkdtemp(prefix="sa-shims-")  # empty: no .python-version / .ruby-version is picked up
        cwd = tmp
    try:
        results = []
        for _ in range(runs):
            try:
                r = _run_once([exe] + list(args), env, cwd, max_secs)
            except OSError:
                return None
            if r is None:
                return {"procs": 0, "ms": 0, "error": f"没量成：{max_secs:g} 秒内没结束"}
            results.append(r)
        out = {"procs": min(r[0] for r in results), "ms": round(min(r[1] for r in results), 1)}
        bad = [r[2] for r in results if r[2] != 0]
        if bad:
            out["error"] = f"没量成：调用失败（退出码 {bad[0]}）"
        return out
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def measure_interpreter(path, env, cwd=None):
    """measure() with the no-op arguments for this interpreter's family; None when the family is unknown.
    Callers decide beforehand whether `path` may be run at all (is_trusted)."""
    fam = family(path)
    if fam is None:
        return None
    return measure(path, NOOP[fam], env=env, cwd=cwd)


def real_interpreter(shim, env, cwd):
    """Path of the interpreter the shim ends up running (asked from the interpreter itself), or None."""
    fam = family(shim)
    if fam not in WHEREAMI:
        return None
    try:
        r = subprocess.run([shim] + WHEREAMI[fam], env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=60, universal_newlines=True)
    except (OSError, subprocess.SubprocessError):
        return None
    lines = r.stdout.strip().splitlines()
    if r.returncode != 0 or not lines or not os.path.isabs(lines[-1].strip()):
        return None
    return lines[-1].strip()


def _cost(path, m, home_dir):
    if not m:
        return None
    out = {"path": tilde(path, home_dir), "procs": m["procs"], "ms": m["ms"]}
    if m.get("error"):
        out["error"] = m["error"]
    return out


def collect(home_dir=None, path_list=None, roots=None, cwd=None):
    """The `shims` section of a snapshot: one row per interpreter shim found.
    path_list / roots default to the login shell's (LoginPathError if it cannot be read). cwd (default: where the tool
    runs) is the project: programs inside it are not run, even when the login shell's PATH has them."""
    h = home_dir or home()
    untrusted = untrusted_roots(h, cwd or os.getcwd())
    if path_list is None:
        info = login_info()
        path_list = info["path"]
        roots = info["roots"] if roots is None else roots
    env = clean_env(":".join(path_list))
    env["HOME"] = h
    trusted = trusted_dirs(h, path_list, roots)
    rows = []
    cwd = tempfile.mkdtemp(prefix="sa-shims-")
    try:
        for manager, _, cmd, shim in find_shims(h, roots):
            via = measure_interpreter(shim, env=env, cwd=cwd)
            ok = bool(via) and not via.get("error")
            real = real_interpreter(shim, env, cwd) if ok else None
            # `real` is what the (trusted) shim's interpreter reported about itself, not text from a hook or a repo
            direct = measure_interpreter(real, env=env, cwd=cwd) if real else None
            first = which(cmd, path_list)
            active = bool(first) and same_file(first, shim)  # a link to the shim runs the shim too
            if first is None:
                resolved = None
            elif active:
                resolved = via
            elif is_trusted(first, trusted, untrusted):
                resolved = measure_interpreter(first, env=env, cwd=cwd)
            else:
                resolved = {"procs": 0, "ms": 0, "error": "没量：不在可信目录里"}
            row = {
                "cmd": cmd,
                "manager": manager,
                "path": tilde(shim, h),
                "procs": via["procs"] if via else 0,
                "ms": via["ms"] if via else 0,
                "direct": _cost(real, direct, h),
                "active": active,
                "resolved": _cost(first, resolved, h) if first else None,
                "recipe": "pyenv-fast" if ok and active and manager == "pyenv" else None,
            }
            if not ok:
                row["error"] = (via or {}).get("error") or "没量成：垫片启动不了"
            rows.append(row)
    finally:
        shutil.rmtree(cwd, ignore_errors=True)
    return rows


def _cost_text(c):
    if c.get("error"):
        return c["error"]
    return f"{c['procs']} 个进程，{c['ms']:.0f} 毫秒"


def render_text(section):
    lines = ["命令经过垫片（版本管理器放在 PATH 里、用来挑选版本的小脚本）调用一次的开销",
             "（在一个空的临时目录里、按登录 shell 的 PATH 测量，每项取两次里较小的一次）：", ""]
    if not section:
        lines.append("没找到 pyenv / rbenv / nodenv / asdf / mise 的解释器垫片，这一项没有要处理的。")
        return "\n".join(lines)
    for r in section:
        lines.append(f"{r['cmd']}（{r['manager']}）：经垫片 {r['path']}")
        if r.get("error"):
            lines.append(f"    {r['error']}。垫片自己出错时测出的进程数没有意义，这一项不下结论；"
                         f"先在终端里直接运行 {r['cmd']} 看它报什么错。")
            lines.append("")
            continue
        lines.append(f"    调一次：{r['procs']} 个进程，{r['ms']:.0f} 毫秒")
        d = r.get("direct")
        if d:
            lines.append(f"    直接调它最终运行的解释器 {d['path']}：{_cost_text(d)}")
        res = r.get("resolved")
        if r.get("active"):
            lines.append(f"    登录 shell 里敲 {r['cmd']} 走的就是这个垫片 → 每次调用都付上面的开销。")
        elif res:
            lines.append(f"    登录 shell 里敲 {r['cmd']} 先找到的是 {res['path']}（{_cost_text(res)}），不经过这个垫片。")
        else:
            lines.append(f"    登录 shell 的 PATH 上找不到 {r['cmd']}。")
        if r.get("recipe"):
            lines.append(f"    可选改法：{r['recipe']}（见 references/recipes.md）")
        lines.append("")
    lines.append("说明：直接写解释器绝对路径的脚本和钩子不受垫片影响；只有写裸命令名（如 python3）的才会经过它。")
    return "\n".join(lines)
