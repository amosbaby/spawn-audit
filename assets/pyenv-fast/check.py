"""Compare bin/python3 (the fast path) with pyenv's real shim, case by case.

Same working directory, environment and arguments -> the two must give the same exit code, stdout and stderr.
Then processes created and wall time per call, and whether `pyenv init` still prints what it printed the first time
this ran (useful if you replaced `eval "$(pyenv init ...)"` in your start-up file with its output). Run it after a
pyenv upgrade or `pyenv install`:
    /usr/bin/python3 <install dir>/check.py [rounds]
Exit code 0 when every case matches, every interpreter shim has its link next to the fast path and no link is
left whose shim is gone. Run the installed copy (the one install.sh put next to bin/python3), not the one in the
tool's own folder. Works with the macOS system Python (3.9) and the standard library only.
"""
import json
import os
import re
import select
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FAST = os.path.join(HERE, "bin")
INIT_SAVED = os.path.join(HERE, "pyenv-init.saved")
HOME = os.path.expanduser("~")


def _recorded_root():
    """The root install.sh recorded for bin/python3; the same one the fast path uses."""
    try:
        with open(os.path.join(HERE, "pyenv-root")) as fh:
            return fh.readline().rstrip("\n") or None
    except OSError:
        return None


ROOT = _recorded_root() or os.environ.get("PYENV_ROOT") or os.path.join(HOME, ".pyenv")
SHIMS = os.path.join(ROOT, "shims")
PROBE = "import sys,os;print(sys.executable, sys.version_info[:3], os.environ.get('PYENV_VERSION'), os.environ['PATH'].split(':')[0])"
CLEAN_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


def login_path(timeout=60.0):
    """PATH as a login, interactive zsh sets it up (where pyenv itself is found); the current PATH if that fails.
    The answer is fenced by random marks and read up to the closing one, so what start-up files print around it, or a
    background job they leave holding the output, does not matter."""
    env = {k: os.environ[k] for k in ("HOME", "USER", "LOGNAME") if k in os.environ}
    env.update(SHELL="/bin/zsh", PATH=CLEAN_PATH)
    tag = os.urandom(8).hex()
    begin, end = f"<<check-begin-{tag}>>", f"<<check-end-{tag}>>"
    # A session of its own (run from a terminal, the shell would otherwise find it and run the lines that only a
    # terminal start runs) and the home directory (not where this was run from). The same as the tool's shims step.
    try:
        proc = subprocess.Popen(["/bin/zsh", "-lic", f"print -r -- '{begin}'\"$PATH\"'{end}'"], env=env, cwd=HOME,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    except OSError:
        return os.environ.get("PATH", CLEAN_PATH)
    buf, deadline = b"", time.monotonic() + timeout
    try:
        while end.encode() not in buf and time.monotonic() < deadline:
            if select.select([proc.stdout], [], [], max(deadline - time.monotonic(), 0))[0]:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                buf += chunk
    finally:
        proc.stdout.close()
        try:  # the shell and whatever it started share the session's process group: all of it goes, not only the shell
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.wait()
    out = buf.decode("utf-8", "replace")
    if begin in out and end in out:
        return out.split(begin, 1)[1].split(end, 1)[0]
    print("could not read the login shell's PATH; comparing with the current PATH instead")
    return os.environ.get("PATH", CLEAN_PATH)


def same(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


# any fast-path directory is kept off the baseline PATH, so the baseline is pyenv alone
OTHER_FAST = [os.path.join(os.environ.get("PYENV_FAST_DIR") or os.path.join(HOME, ".local", "pyenv-fast"), "bin"),
              os.path.join(HOME, ".local", "pyenv-fast", "bin")]
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("PYENV_", "_PYENV_")) or k == "PYENV_ROOT"}
PATH_SHIM = PATH_FAST = None


def setup_paths():
    """Both sides get the login shell's PATH minus every fast-path directory; the fast side puts this one first."""
    global PATH_SHIM, PATH_FAST
    base = [p for p in login_path().split(":") if p and not any(same(p, x) for x in [FAST, SHIMS] + OTHER_FAST)]
    PATH_SHIM = ":".join([SHIMS] + base)
    PATH_FAST = ":".join([FAST, SHIMS] + base)


def show(s):
    """Home directory as ~ in what is printed."""
    return s.replace(HOME, "~")


def installed():
    vdir = os.path.join(ROOT, "versions")
    if not os.path.isdir(vdir):
        return []
    names = [d for d in os.listdir(vdir) if d[:1].isdigit() and d.replace(".", "").isdigit()]
    return sorted(names, key=lambda v: tuple(map(int, v.split("."))))


def call(prog, args, cwd, extra, fast):
    env = dict(ENV, PATH=PATH_FAST if fast else PATH_SHIM, **extra)
    exe = shutil.which(prog, path=env["PATH"])
    if exe is None:
        return 127, "", f"{prog}: not found"
    r = subprocess.run([exe] + list(args), cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout, r.stderr


def probe_pid():
    pid = os.posix_spawn("/usr/bin/true", ["true"], {})
    os.waitpid(pid, 0)
    return pid


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    if not os.path.isfile(os.path.join(FAST, "python3")):
        print(f"there is no fast path next to this file ({show(FAST)}/python3): run install.sh, then the check.py it "
              "installs (running this copy would compare the real shim with itself)")
        return 2
    if not os.path.isdir(SHIMS):
        print(f"no pyenv shims at {show(SHIMS)}")
        return 2
    vers = installed()
    if not vers:
        print(f"no Python installed under {show(os.path.join(ROOT, 'versions'))}: nothing to compare")
        return 2
    setup_paths()
    old, new = vers[0], vers[-1]

    def minor(v):
        return ".".join(v.split(".")[:2])

    files = {
        f"exact {old}": f"{old}\n",
        f"exact {new}": f"{new}\n",
        "prefix major": f"{new.split('.')[0]}\n",
        f"prefix {minor(old)}": f"{minor(old)}\n",
        f"prefix {minor(new)}": f"{minor(new)}\n",
        "system": "system\n",
        "two lines": f"{old}\n{new}\n",
        "comment first": f"# pinned\n{minor(old)}\n",
        "blank lines first": f"\n\n{minor(new)}\n",
        "python- prefix": f"python-{minor(new)}\n",
        "not installed": "3.7\n",
        "empty file": "",
        "CRLF": f"{minor(old)}\r\n",
        "no trailing newline": old,
        "extra word": f"{old} extra\n",
        "path traversal": f"../versions/{old}\n",
    }
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="pyenv-fast-check-"))
    dirs = {}
    for name, content in files.items():
        d = os.path.join(tmp, name.replace(" ", "_"))
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, ".python-version"), "w", newline="") as fh:
            fh.write(content)
        dirs[name] = d
    dirs["no file (global)"] = os.path.join(tmp, "none")
    os.makedirs(dirs["no file (global)"])
    dirs["nested"] = os.path.join(dirs[f"exact {old}"], "a", "b")
    os.makedirs(dirs["nested"])
    dirs["~"] = HOME
    script = os.path.join(tmp, "hello.py")
    with open(script, "w") as fh:
        fh.write("import sys; print('hi', sys.version_info[:2])\n")

    two = ("no file (global)", f"exact {new}")
    cases = [("python3", ["-c", PROBE], name, {}) for name in dirs]
    cases += [("python", ["-c", PROBE], name, {}) for name in ("no file (global)", f"exact {old}", "system", "not installed")]
    for extra in ({"PYENV_VERSION": old}, {"PYENV_VERSION": minor(old)}, {"PYENV_VERSION": "system"}, {"PYENV_VERSION": f"{new}:{old}"},
                  {"PYENV_VERSION": "9.9"}, {"PYENV_DIR": dirs[f"exact {old}"]}, {"PYENV_DEBUG": "1"}):
        cases += [("python3", ["-c", PROBE], name, extra) for name in two]
    for args in (["-V"], ["-m", "pip", "--version"], [script], ["-I", "-c", "print(1)"]):
        cases += [("python3", args, name, {}) for name in ("no file (global)", f"exact {old}")]
    # python3.X: found only when the selected version is that minor; the shim's "command not found" otherwise
    vnames = sorted({f"python{minor(v)}" for v in vers})
    for vn in vnames:
        cases += [(vn, ["-c", PROBE], name, {}) for name in ("no file (global)", f"exact {old}", f"exact {new}", "system", "not installed", "two lines")]
        cases += [(vn, ["-c", PROBE], "no file (global)", {"PYENV_VERSION": v}) for v in (old, new, "system")]
        cases += [(vn, ["-m", "pip", "--version"], "no file (global)", {})]
    unlinked = [n for n in sorted(os.listdir(SHIMS)) if re.match(r"^python3\.\d+$", n) and not os.path.lexists(os.path.join(FAST, n))]
    unlinked += [n for n in ("python", "python3") if os.path.lexists(os.path.join(SHIMS, n)) and not os.path.lexists(os.path.join(FAST, n))]
    stale = [n for n in sorted(os.listdir(FAST)) if os.path.islink(os.path.join(FAST, n)) and not os.path.exists(os.path.join(SHIMS, n))]

    bad = 0
    try:
        print(f"== {len(cases)} cases, real shim vs {show(FAST)}")
        for prog, args, name, extra in cases:
            a = call(prog, args, dirs[name], extra, fast=False)
            b = call(prog, args, dirs[name], extra, fast=True)
            same_out = a == b if "PYENV_DEBUG" not in extra else a[:2] == b[:2]  # the debug trace names pids
            bad += not same_out
            label = f"{prog} {' '.join(args) if args[0] != '-c' else '-c <probe>'}"[:30]
            shown = {k: (v if len(v) < 24 else "...") for k, v in extra.items()}
            out = (a[1].strip() or (a[2].strip().splitlines() or [""])[-1])[:70]
            print(show(f"  {'same' if same_out else 'DIFFERENT'}  {name:<22} {label:<24} {json.dumps(shown) if shown else '':<32} exit={a[0]} {out}"))
            if not same_out:
                print(show(f"      shim: {a}\n      fast: {b}"))

        print(f"\n== cost per call ({rounds} rounds; fewest processes seen)")
        variants = [("real shim", PATH_SHIM), ("fast path", PATH_FAST)]
        stats = {label: ([], []) for label, _ in variants}
        for _ in range(rounds):
            for label, path in variants:
                exe = shutil.which("python3", path=path)
                p0 = probe_pid()
                t = time.perf_counter()
                subprocess.run([exe, "-c", "pass"], cwd=dirs["no file (global)"], env=dict(ENV, PATH=path), capture_output=True)
                ms = (time.perf_counter() - t) * 1000
                d = probe_pid() - p0 - 1
                if d >= 0:  # the pid counter wrapped otherwise
                    stats[label][0].append(d)
                stats[label][1].append(ms)
        for label, (procs, ms) in stats.items():
            if procs:
                print(f"  {label:<10} processes {min(procs)} (median {statistics.median(procs):.0f}), {statistics.median(ms):.0f} ms")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if unlinked:  # e.g. after `pyenv install` of a new minor: these names still go through the shim
        print(f"\nno fast link for: {', '.join(unlinked)}  ->  run install.sh again, or: ln -s python3 {show(FAST)}/<name>")
    if stale:  # e.g. after `pyenv uninstall`: harmless (they fall through to later PATH entries), but dead weight
        print(f"\nlinks whose shim is gone: {', '.join(stale)}  ->  rm {show(FAST)}/<name>")
    drift = init_drift()
    print("\nresult:", "all cases match" if not bad else f"{bad} case(s) differ")
    return 1 if bad or unlinked or stale or drift else 0


def init_drift():
    """If you replaced `eval "$(pyenv init - --no-rehash zsh)"` with what it prints, that copy has to follow pyenv.
    The first run saves today's output next to this file; later runs say when pyenv starts printing something else."""
    pyenv = shutil.which("pyenv", path=PATH_SHIM)
    if pyenv is None:
        print("\npyenv init: the pyenv command is not on the login shell's PATH; skipped")
        return False
    r = subprocess.run([pyenv, "init", "-", "--no-rehash", "zsh"], env=dict(ENV, PATH=PATH_SHIM), capture_output=True, text=True, timeout=60)
    now = re.sub(r"/Cellar/pyenv/[^/]+/", "/Cellar/pyenv/<version>/", r.stdout)
    if not os.path.exists(INIT_SAVED):
        with open(INIT_SAVED, "w") as fh:
            fh.write(now)
        print(f"\npyenv init: saved today's output to {show(INIT_SAVED)}")
        return False
    with open(INIT_SAVED) as fh:
        saved = fh.read()
    if now == saved:
        print("\npyenv init: output unchanged since it was saved")
        return False
    print(f"\npyenv init: OUTPUT CHANGED since {show(INIT_SAVED)} was saved.\n"
          f"  If your start-up file carries a copy of `pyenv init - --no-rehash zsh` in place of the eval line,\n"
          f"  compare the two and update that copy; then delete {show(INIT_SAVED)} and run this again to save the new output.\n"
          f"  If it does not, just delete {show(INIT_SAVED)}.")
    return True


if __name__ == "__main__":
    sys.exit(main())
