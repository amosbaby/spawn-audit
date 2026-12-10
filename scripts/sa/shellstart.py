"""Count the processes one zsh start-up brings and charge each of them to a line of a start-up file.

Two ways a zsh is started are measured:
  notty  stdin/stdout/stderr on /dev/null, no controlling terminal (an app starting a shell to read its environment)
  tty    on a pseudo-terminal (a terminal window)

For each way:
  1. Count: start `zsh -l -i -c true` in a clean environment (nothing of ours installed in it), follow every
     descendant with proctrack.follow and keep the run with the fewest processes (RUNS runs; one if a run is slow).
     This run is the truth for "how many" and "which programs".
  2. Attribute: start it once more with a DEBUG trap installed by our wrapper .zshenv, before any of the user's
     start-up files is read. Before every command, in the main shell, in functions, sourced files and subshells, the
     trap writes one record to a pipe inherited on a high fd: the call stack ($funcfiletrace), the current file:line,
     the real pid ($sysparams[pid]) and the time ($EPOCHREALTIME). Nothing else: never the command text, never a
     value. Nothing goes to stderr, so the start-up files' own redirections cannot capture it and their behaviour does
     not change. The outermost frame that is not our wrapper is the start-up line that is running.
     A process is charged to a line if it wrote a record itself (a subshell); otherwise to the line its parent shell
     was at, per its last record before the process was forked (fork time from libproc); a child of a program that
     is not a traced shell goes where its parent went.
  3. Align the two runs (see align()).

What the trace cannot see is said, not guessed: processes started by /etc/zshenv (it runs before the trap exists) and
processes started after a start-up file removed or replaced the trap (or turned off DEBUG_BEFORE_CMD) are counted as
unattributed, and the section says from which line on attribution stopped (`trace_broken`). Checkpoints written by the
wrapper after each start-up file detect that.

A start that does not finish within COUNT_SECS is killed and its mode marked `incomplete`. When the main shell has
exited and only background jobs it left behind are running, the measurement stops after SETTLE_SECS without new
processes; their number goes to `background`. Every process left in the measured shell's session is killed after each
run, and on Ctrl-C (kill_all()).

--rc FILE: zsh must read FILE instead of ~/.zshrc while every other start-up file runs as usual. A temporary ZDOTDIR
holds three short wrapper files (.zshenv, .zprofile, .zshrc) that source the user's real files. Each one gives the
user's file the ZDOTDIR a normal start would show it (unset for ~/.zshenv, what that left for ~/.zprofile), notes
what the file leaves it as (a ~/.zprofile may set it) and puts ZDOTDIR back to the wrapper directory, so zsh reads the
next wrapper file and not one in a ZDOTDIR the user's file just set. The .zshrc wrapper restores the user's ZDOTDIR
before sourcing FILE, so FILE and everything after it (compinit's .zcompdump, ~/.zlogin) sees the same environment as
a normal start. The directory holds no copy of any rc content and is removed afterwards. A start whose trace never
saw the .zshrc wrapper run (an early exit in a start-up file, say) is reported incomplete (rc_not_reached).
"""
import bisect
import collections
import ctypes
import fcntl
import os
import platform
import pty
import pwd
import re
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import termios
import threading
import time
from collections import Counter, defaultdict

from . import catalog, mask, proctrack, secretfiles

HOME = os.path.expanduser("~")
ZSH = "/bin/zsh"
CLEAN_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
TTY_TERM = "xterm-256color"
MODES = ("notty", "tty")
RUNS = 2                # count runs per mode; the smallest total is kept
SLOW_SECS = 5.0         # a run slower than this is not repeated
COUNT_SECS = 60.0       # a start still running after this long is killed and reported as incomplete
TRACE_SECS = 90.0       # the attribution run (it is slower: one record per command)
SETTLE_SECS = 1.0       # main shell gone, background jobs left: stop after this long without a new process
TRACE_FD_MIN = 200      # the trace pipe is given to zsh on the lowest free fd >= this (start-up files use 3-9)
DN = subprocess.DEVNULL

# Trace records, one per line, fields separated by \x1d:
#   \x1e frames(\x1f-joined) \x1d file:line \x1d pid \x1d epoch-time     one per command (DEBUG trap)
#   \x1c checkpoint \x1d trap-alive(0/1) \x1d debugbeforecmd(on/off) \x1d pid \x1d epoch-time
#   \x1a rc path \x1d found(0/1)                                          which .zshrc the wrapper sourced
EVENT = re.compile(rb"\x1e([^\x1a\x1c\x1d\x1e\n]*)\x1d([^\x1d\n]*)\x1d(\d+)\x1d([0-9.]+)\n")
CHECKPOINT = re.compile(rb"\x1c(\w+)\x1d([01])\x1d(\w*)\x1d(\d+)\x1d([0-9.]+)\n")
RC_RECORD = re.compile(rb"\x1a([^\x1d\n]*)\x1d([01])\n")
MAX_PENDING = 1 << 20   # an unterminated record longer than this is garbage; drop it


def home_short(path):
    """Path with the home directory written as ~."""
    if not path:
        return path
    if path == HOME:
        return "~"
    if path.startswith(HOME + "/"):
        return "~" + path[len(HOME):]
    return path


def home_text(text):
    """Any text with every occurrence of the home directory written as ~."""
    return text.replace(HOME, "~") if text else text


def clean_env(tty):
    """The only variables a measured shell gets (docs/DESIGN.md, privacy rule 10)."""
    pw = pwd.getpwuid(os.getuid())
    env = {"HOME": HOME, "USER": pw.pw_name, "LOGNAME": pw.pw_name, "SHELL": pw.pw_shell or ZSH, "PATH": CLEAN_PATH}
    if tty:
        env["TERM"] = TTY_TERM
    return env


# ---------------------------------------------------------------- starting and stopping a shell

_live = set()           # shells started by spawn() and not yet finished; their sessions are killed on Ctrl-C
_live_lock = threading.Lock()


def _take_tty():
    # Runs in the child after setsid(): make the pty on fd 0 its controlling terminal, as a terminal window does.
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def _drain_and_close(master):
    """Read the pty until the other side is gone, then close it. Closing it here (not from the main thread) makes sure
    this thread never reads from an fd number that has since been reused for something else."""
    try:
        while os.read(master, 65536):
            pass
    except OSError:
        pass
    finally:
        try:
            os.close(master)
        except OSError:
            pass


def spawn(cmd, env, tty, stderr=None, pass_fds=()):
    """Start cmd in a new session (so it never inherits our controlling terminal, which would let zsh open /dev/tty and
    behave like a terminal shell). tty=True puts it on a fresh pseudo-terminal. Returns (Popen, drain thread or None).
    stderr: where fd 2 goes; default /dev/null (notty) or the pty (tty)."""
    if not tty:
        p = subprocess.Popen(cmd, env=env, stdin=DN, stdout=DN, stderr=DN if stderr is None else stderr, cwd=HOME,
                             start_new_session=True, pass_fds=pass_fds)
        with _live_lock:
            _live.add(p)
        return p, None
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        p = subprocess.Popen(cmd, env=env, stdin=slave, stdout=slave, stderr=slave if stderr is None else stderr,
                             cwd=HOME, start_new_session=True, pass_fds=pass_fds, preexec_fn=_take_tty)
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)
    with _live_lock:
        _live.add(p)
    th = threading.Thread(target=_drain_and_close, args=(master,), daemon=True)
    th.start()
    return p, th


def kill_session(sid):
    """Kill everything left in the session of a shell we started with start_new_session=True (it is the session leader:
    sid == its pid, and its process group id). A job-controlled rc moves its commands to other process groups of the
    same session, so the group alone is not enough: every process of the session is looked up and killed. Only
    processes of that session are touched, nothing is looked up by name; anything that left it with setsid() is not
    ours to kill. The one implementation: statecmp and shims use it too."""
    try:
        os.killpg(sid, signal.SIGKILL)
    except OSError:
        pass
    for pid in proctrack.pids():
        if pid == os.getpid():
            continue
        try:
            if os.getsid(pid) == sid:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def kill_all():
    """Ctrl-C: kill the sessions of every shell still running. Safe to call any time."""
    with _live_lock:
        live = list(_live)
    for p in live:
        kill_session(p.pid)
        try:
            p.wait(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            pass
        with _live_lock:
            _live.discard(p)


def finish(p, drain, timeout=10.0):
    """Wait for a shell we started; kill its session if it hangs."""
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_session(p.pid)
        p.wait()
    except BaseException:
        kill_session(p.pid)
        raise
    finally:
        with _live_lock:
            _live.discard(p)
    if drain is not None:
        drain.join(timeout=2.0)


def _zsh_quote(text):
    return "'" + text.replace("'", "'\\''") + "'"


def checkpoint_cmd(name, fd):
    """zsh code that reports whether our DEBUG trap is still the one installed: the trap sets __sa_tick=1 before every
    command, so after `__sa_tick=0; :` it is 1 only if the trap ran for `:`."""
    return ("__sa_tick=0; :; print -r -u %d -- \"\x1c%s\x1d$__sa_tick\x1d${options[debugbeforecmd]}"
            "\x1d$sysparams[pid]\x1d$EPOCHREALTIME\"" % (fd, name))


# zsh code: give ZDOTDIR back the state the user's own files left it in (unset, or this value, exported or not)
RESTORE_USER_ZDOTDIR = ("if (( __sa_user_zd_set )); then ZDOTDIR=$__sa_user_zd;"
                        " [[ $__sa_user_zd_type == *export* ]] && export ZDOTDIR; else unset ZDOTDIR; fi\n")


class Wrapper:
    """Temporary ZDOTDIR whose start-up files only source the user's real ones (see the module docstring).

    rc=None sources the user's own .zshrc (from the ZDOTDIR their ~/.zshenv chose, else $HOME). The wrapper always
    loads zsh/system; loading a module starts no process. trace_fd: install the DEBUG trap writing to that fd, and the
    checkpoints. Without it nothing is traced (used for counting with --rc, and by statecmp)."""

    def __init__(self, rc=None, trace_fd=None):
        self.rc = rc
        self.trace_fd = trace_fd
        self.path = None

    def __enter__(self):
        self.path = tempfile.mkdtemp(prefix="spawn-audit-")
        rc_expr = _zsh_quote(self.rc) if self.rc else '"$__sa_user_zd/.zshrc"'
        fd = self.trace_fd
        trace_setup = check_env = check_profile = check_rc = rc_record = ""
        if fd is not None:
            trace_setup = (
                "zmodload zsh/datetime 2>/dev/null\n"
                "typeset -g __sa_tick=0\n"
                # Only frames, file:line, pid and time: never $ZSH_DEBUG_CMD or any value.
                "trap 'print -r -u %d -- \"\x1e${(j:\x1f:)funcfiletrace}\x1d${(%%):-%%x:%%I}\x1d$sysparams[pid]"
                "\x1d$EPOCHREALTIME\"; __sa_tick=1' DEBUG\n" % fd)
            check_env = checkpoint_cmd("zshenv", fd) + "\n"
            check_profile = checkpoint_cmd("zprofile", fd) + "\n"
            check_rc = checkpoint_cmd("zshrc", fd) + "\n"
            rc_record = ('[[ -r $__sa_rc ]] && __sa_found=1 || __sa_found=0\n'
                         'print -r -u %d -- "\x1a$__sa_rc\x1d$__sa_found"\nunset __sa_found\n' % fd)
        files = {
            ".zshenv": (
                "zmodload zsh/system 2>/dev/null\n"
                + trace_setup +
                "typeset -g __sa_zd=$ZDOTDIR\n"
                "unset ZDOTDIR\n"
                '[[ -r $HOME/.zshenv ]] && source "$HOME/.zshenv"\n'
                "typeset -g __sa_user_zd=${ZDOTDIR:-$HOME} __sa_user_zd_set=${+ZDOTDIR} __sa_user_zd_type=${(t)ZDOTDIR}\n"
                "ZDOTDIR=$__sa_zd\n"
                + check_env
            ),
            ".zprofile": (
                # The user's .zprofile sees the ZDOTDIR their .zshenv left (a normal start has no wrapper), and may set
                # it itself: whatever it leaves is where the .zshrc comes from. Then the wrapper takes over again, so
                # that zsh reads our .zshrc next, not the one in a ZDOTDIR the .zprofile just set (which would bypass
                # us). The unset drops the export flag the user's own ZDOTDIR may have had.
                "if [[ -r $__sa_user_zd/.zprofile ]]; then\n"
                "  " + RESTORE_USER_ZDOTDIR +
                '  source "$__sa_user_zd/.zprofile"\n'
                "  typeset -g __sa_user_zd=${ZDOTDIR:-$HOME} __sa_user_zd_set=${+ZDOTDIR} __sa_user_zd_type=${(t)ZDOTDIR}\n"
                "  unset ZDOTDIR\n"
                "  ZDOTDIR=$__sa_zd\n"
                "fi\n"
                + check_profile),
            ".zshrc": (
                # /etc/zshrc put HISTFILE under our ZDOTDIR; point it where a normal start would.
                '[[ $HISTFILE == "$__sa_zd/.zsh_history" ]] && HISTFILE="$__sa_user_zd/.zsh_history"\n'
                + RESTORE_USER_ZDOTDIR +
                "typeset -g __sa_rc=" + rc_expr + "\n"
                "unset __sa_zd __sa_user_zd __sa_user_zd_set __sa_user_zd_type\n"
                + rc_record +
                '[[ -r $__sa_rc ]] && source "$__sa_rc"\n'
                "unset __sa_rc\n"
                + check_rc
            ),
        }
        for name, body in files.items():
            with open(os.path.join(self.path, name), "w") as fh:
                fh.write(body)
        return self.path

    def __exit__(self, *exc):
        shutil.rmtree(self.path, ignore_errors=True)
        return False


# ---------------------------------------------------------------- counting

Count = collections.namedtuple("Count", "names secs timed_out background")


def _follow(p, max_secs, known):
    try:
        r = proctrack.follow(p.pid, max_secs, known, is_done=lambda: p.poll() is not None, settle=SETTLE_SECS)
    except BaseException:
        kill_session(p.pid)  # Ctrl-C: do not leave the measured shell running
        raise
    kill_session(p.pid)  # a timed-out start, or background jobs it left behind
    return r


def count_once(tty, zdotdir=None):
    """One untraced start -> Count(names, seconds the main shell ran, timed out?, background jobs left)."""
    env = clean_env(tty)
    if zdotdir:
        env["ZDOTDIR"] = zdotdir
    known = proctrack.pids()
    p, drain = spawn([ZSH, "-l", "-i", "-c", "true"], env, tty)
    try:
        r = _follow(p, COUNT_SECS, known)
    finally:
        finish(p, drain)
    # a start that timed out has no "after the start": what still runs is the start itself
    return Count(Counter(v["name"] for v in r.seen.values()), r.root_secs, r.timed_out, 0 if r.timed_out else r.background)


# ---------------------------------------------------------------- the trace


def top_frame(frames, current, wrapper_dir):
    """The start-up file line a record runs under: the outermost frame that is a real file and not our wrapper.
    frames: funcfiletrace joined by \\x1f (innermost first); current: %x:%I. -> (path, line) or None."""
    chain = [f for f in frames.split("\x1f") if f][::-1] + [current]
    prefix = wrapper_dir.rstrip("/") + "/" if wrapper_dir else None
    for ref in chain:
        path, sep, line = ref.rpartition(":")
        if not sep or not line.isdigit() or "/" not in path:
            continue  # "zsh:0" (zsh itself), "zsh:1" (the -c string)
        if prefix and path.startswith(prefix):
            continue
        return path, int(line)
    return None


class TraceParser:
    """Turns the trace pipe's bytes into events [(epoch, pid, (path, line) or None, call depth)], checkpoints
    [(name, trap_alive, debugbeforecmd, pid, epoch)] and the rc record (path, found)."""

    def __init__(self, wrapper_dir):
        self.wrapper_dir = wrapper_dir
        self.pending = b""
        self.events, self.checkpoints, self.rc = [], [], None

    def feed(self, data):
        buf = self.pending + data
        cut = buf.rfind(b"\n") + 1
        done, self.pending = buf[:cut], buf[cut:]
        if len(self.pending) > MAX_PENDING:
            self.pending = b""
        if not done:
            return
        dec = lambda b: b.decode("utf-8", "replace")  # noqa: E731
        for m in EVENT.finditer(done):
            frames = dec(m.group(1))
            self.events.append((float(m.group(4)), int(m.group(3)), top_frame(frames, dec(m.group(2)), self.wrapper_dir),
                                len([f for f in frames.split("\x1f") if f])))
        for m in CHECKPOINT.finditer(done):
            self.checkpoints.append((dec(m.group(1)), m.group(2) == b"1", dec(m.group(3)), int(m.group(4)),
                                     float(m.group(5))))
        for m in RC_RECORD.finditer(done):
            self.rc = (dec(m.group(1)), m.group(2) == b"1")


def _read_trace(fd, parser, stop):
    """Reader thread: reads the trace pipe as it fills (a start can write tens of thousands of records; a full pipe
    would block zsh) until stop is set and nothing more is waiting, then closes fd. Any error ends it quietly."""
    try:
        while True:
            ready, _, _ = select.select([fd], [], [], 0.05)
            if ready:
                data = os.read(fd, 1 << 16)
                if not data:
                    break
                parser.feed(data)
            elif stop.is_set():
                break
    except Exception:  # noqa: BLE001
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


Trace = collections.namedtuple("Trace", "root seen events checkpoints rc broken")


def find_break(events, checkpoints, root):
    """Did a start-up file switch our trace off? -> None, or (epoch after which the main shell's records are not to be
    trusted, (path, line) of where that happened: line None when only the file is known, or None).
    Checkpoints run in the main shell after .zshenv, .zprofile, .zshrc and the -c command; the first one that finds
    the trap gone or replaced (tick 0) or DEBUG_BEFORE_CMD off marks the break. A removed trap leaves its last record
    on the line that removed it. With DEBUG_BEFORE_CMD off the trap still runs but after each command, so lines are
    off by one from then on and only the file is reported."""
    good = 0.0
    for name, alive, dbc, pid, ts in sorted(checkpoints, key=lambda c: c[4]):
        if pid != root:
            continue
        if alive and dbc == "on":
            good = ts
            continue
        window = [e for e in events if e[1] == root and e[2] is not None and good <= e[0] < ts]
        if not alive:
            if window:
                last = max(window, key=lambda e: e[0])
                return last[0], last[2]
            return good, None
        return good, (max(window, key=lambda e: e[0])[2][0], None) if window else None
    return None


def trace_once(tty, rc=None, max_secs=None):
    """One traced start through a wrapper with the DEBUG trap -> Trace."""
    r, w = os.pipe()
    fd = fcntl.fcntl(w, fcntl.F_DUPFD, TRACE_FD_MIN)
    os.close(w)
    parser, stop = None, threading.Event()
    try:
        with Wrapper(rc, trace_fd=fd) as zd:
            parser = TraceParser(zd)
            reader = threading.Thread(target=_read_trace, args=(r, parser, stop), daemon=True)
            env = dict(clean_env(tty), ZDOTDIR=zd)
            known = proctrack.pids()
            p, drain = spawn([ZSH, "-l", "-i", "-c", checkpoint_cmd("end", fd)], env, tty, pass_fds=(fd,))
            os.close(fd)
            fd = None
            reader.start()
            r = None  # owned by the reader thread now
            try:
                res = _follow(p, max_secs or TRACE_SECS, known)
            finally:
                finish(p, drain)
                stop.set()
                reader.join(timeout=5.0)
    finally:
        for f in (fd, r):
            if f is not None:
                try:
                    os.close(f)
                except OSError:
                    pass
    # fork times are epoch seconds from libproc; fall back to the poll time on the same clock if one is missing
    offset = time.time() - time.monotonic()
    seen = {}
    for pid, v in res.seen.items():
        v = dict(v)
        if v.get("start") is None:
            v["start"] = v["t"] + offset
        seen[pid] = v
    events = sorted(parser.events, key=lambda e: e[0])
    return Trace(p.pid, seen, events, parser.checkpoints, parser.rc, find_break(events, parser.checkpoints, p.pid))


# ---------------------------------------------------------------- attribution


def attribute(seen, events, root, broken_after=None):
    """Charge every process in seen to a start-up line.
    seen: {pid: {"name", "ppid", "start" (epoch fork time)}}; events: [(epoch, pid, (path, line) or None, depth)];
    root: the main shell; broken_after: epoch after which the main shell's trace is not to be trusted.
    -> ({(path, line): Counter(name)}, Counter(name) unattributed, [(tier, (path, line))] zsh stand-ins)

    A process that wrote records itself (a subshell) goes to the line of its first record. Otherwise its parent
    decides: a traced shell gives the line of its last record before the fork; any other parent passes on its own
    line (the children of an external program belong to the line that started the program). A process born before
    its parent's first record (e.g. by /etc/zshenv, before the trap existed) or after the main shell's trace broke is
    unattributed: we know we do not know, so we do not guess."""
    timeline, depth = defaultdict(list), defaultdict(list)
    for ev in events:
        ts, pid, top = ev[0], ev[1], ev[2]
        timeline[pid].append((ts, top))
        depth[pid].append(ev[3] if len(ev) > 3 else 0)
    stamps = {pid: [ts for ts, _ in tl] for pid, tl in timeline.items()}
    memo = {}

    def line_of(pid, depth=0):
        if pid in memo:
            return memo[pid]
        v = seen.get(pid)
        if v is None or depth > 64:
            return None
        if pid in timeline:
            res = timeline[pid][0][1]
        else:
            parent, start = v.get("ppid"), v.get("start")
            res = None
            if parent in timeline and start is not None:
                i = bisect.bisect_right(stamps[parent], start) - 1
                if i >= 0:
                    res = timeline[parent][i][1]
                    if parent == root and broken_after is not None and start > broken_after:
                        res = None
                elif parent in seen:
                    res = line_of(parent, depth + 1)
            elif parent in seen:
                res = line_of(parent, depth + 1)
        memo[pid] = res
        return res

    # With a DEBUG trap set, zsh no longer execs the last command of a subshell in place: `$(starship init zsh)`
    # becomes a zsh subshell plus starship instead of just starship, so the trace sees more zsh than the untraced
    # count. Such a subshell is still charged to its line, but listed as a "stand-in" so that align() removes the
    # extra zsh from these first, most likely first:
    #   0  one record and one child forked after it: a plain `$(program …)`
    #   1  its last child was forked after its last record, at the subshell's own call depth (the last thing it did
    #      was start a program at top level: the case zsh execs in place)
    #   2  its last child was forked after its last record, inside a function or sourced file
    #   3  any other zsh subshell with children
    last_child, n_children = {}, Counter()
    for v in seen.values():
        if v.get("start") is not None:
            last_child[v.get("ppid")] = max(last_child.get(v.get("ppid"), 0.0), v["start"])
            n_children[v.get("ppid")] += 1

    def stand_in_tier(pid):
        if seen[pid]["name"] != "zsh" or pid not in last_child or pid not in timeline:
            return None
        if last_child[pid] >= timeline[pid][-1][0]:
            if len(timeline[pid]) == 1 and n_children[pid] == 1:
                return 0
            return 1 if depth[pid][-1] == depth[pid][0] else 2
        return 3

    by_line, lost, stand_ins = defaultdict(Counter), Counter(), []
    for pid, v in seen.items():
        hit = line_of(pid)
        if hit is None:
            lost[v["name"]] += 1
            continue
        by_line[hit][v["name"]] += 1
        tier = stand_in_tier(pid)
        if tier is not None:
            stand_ins.append((tier, hit))
    # Within a tier, lines that start few processes first: on a line that starts only `$(program)` the zsh is almost
    # surely the stand-in, while a line that starts a swarm (nvm.sh) also has real subshells among its zsh.
    stand_ins.sort(key=lambda s: (s[0], sum(by_line[s[1]].values()), s[1]))
    return dict(by_line), lost, stand_ins


def align(traced, by_name, drop_first=()):
    """Make the traced run's per-line counts consistent with the untraced count run.

    The untraced run is the truth for how many processes of each program a start brings; the traced run only says
    where they came from, and run-to-run jitter (a cache refreshed in one run, the trap slowing a race) can make it
    see more or fewer. So, per program name, the lines may hold at most as many as the untraced run counted: any
    excess is taken off one at a time from the line holding the most of that name (jitter grows with how much a line
    starts). Programs the traced run saw less often than the count run are left on the lines it did see, and the
    rest of the total becomes `unattributed`. By construction every line count is real, the lines plus
    `unattributed` add up to the total, and `unattributed` is never negative.
    drop_first: [(tier, (path, line))] zsh subshells that stand in for a process the trap kept from exec'ing (see
    attribute()); excess zsh is taken from these first, in order.
    -> ({(path, line): Counter}, unattributed)"""
    lines = {k: Counter(v) for k, v in traced.items()}
    excess = sum(c["zsh"] for c in lines.values()) - by_name.get("zsh", 0)
    for _tier, key in drop_first:
        if excess <= 0:
            break
        if key in lines and lines[key]["zsh"] > 0:
            lines[key]["zsh"] -= 1
            if lines[key]["zsh"] <= 0:
                del lines[key]["zsh"]
            excess -= 1
    names = set()
    for c in lines.values():
        names.update(c)
    for name in names:
        excess = sum(c[name] for c in lines.values()) - by_name.get(name, 0)
        while excess > 0:
            key = max((k for k in lines if lines[k][name] > 0), key=lambda k: (lines[k][name], k))
            lines[key][name] -= 1
            if lines[key][name] <= 0:
                del lines[key][name]
            excess -= 1
    lines = {k: c for k, c in lines.items() if sum(c.values()) > 0}
    unattributed = sum(by_name.values()) - sum(sum(c.values()) for c in lines.values())
    return lines, unattributed


# ---------------------------------------------------------------- classifying a line

# Tools whose output is a credential or differs on every run: never suggest caching it to a file.
CRED_TOOLS = {"op", "aws", "aws-vault", "vault", "gcloud", "az", "bw", "lpass", "pass", "gopass", "security",
              "secret-tool", "keyring", "doppler", "infisical", "chamber", "sops", "gh"}
CRED_COMMAND = re.compile(
    r"\bsecurity\s+find-(?:generic|internet)-password\b|\bop\s+(?:read|signin|item|inject|run|whoami|account)\b"
    r"|\b(?:pass|gopass|lpass)\s+show\b|\bsecret-tool\s+lookup\b|\bkeyring\s+get\b|\bbw\s+(?:get|unlock)\b"
    r"|\bvault\s+(?:read|login|token|kv\s+get)\b|\baws\s+(?:configure\s+export-credentials|sts\b|secretsmanager\b"
    r"|ssm\s+get-parameter|sso\s+login|ecr\s+get-login)|\baws-vault\s+(?:exec|export)\b|\bgcloud\s+auth\b"
    r"|\baz\s+account\s+get-access-token\b|\bgh\s+auth\s+token\b|\bdoppler\s+secrets\b")
# Per-shell agents and environments: their output names a socket, a pid or a machine of this session.
AGENT_COMMAND = re.compile(r"\b(ssh-agent|gpg-agent|keychain|gpg-connect-agent)\b|\bdocker-machine\s+env\b")
NVM_SOURCE = re.compile(r"(?:^|[\s;&|(])\\?(?:source|\.)\s+.*nvm\.sh")
PYENV_INIT = re.compile(r"\bpyenv\s+init\b")
PYENV_INIT_DASH = re.compile(r"\bpyenv\s+init\s+-(?=[\s\"'`);|&]|$)")  # `pyenv init -`: the form pyenv-init-static replaces
# $(cat FILE): exactly one argument that is not an option and holds no glob or brace list (inside quotes everything is
# literal, as it is for $(<FILE)); nothing piped or redirected after it. `$(<a b)` would run b as a command.
_CAT_ARG = (r"""(?!-)(?:"[^"`$]*(?:\$\{?\w+\}?[^"`$]*)*"|'[^']*'|(?:\$\{\w+\}|[^\s"'*?\[\]{}|;&()<>`\\])+)""")
CAT_FILE = re.compile(r"\$\(\s*cat\s+" + _CAT_ARG + r"\s*\)|`\s*cat\s+" + _CAT_ARG + r"\s*`")
PROMPT_ONLY = re.compile(
    r"\bstarship\b|oh-my-posh|powerlevel10k|\bp10k\b|zsh-syntax-highlighting|fast-syntax-highlighting"
    r"|zsh-autosuggestions|zsh-history-substring-search|\bfzf\s+--zsh\b|\.fzf\.zsh\b|fzf/shell/(key-bindings|completion)"
    r"|\bpromptinit\b|spaceship")
PER_SHELL = re.compile(r"\bfnm\s+env\b|\b(mise|rtx)\s+activate\b")
EVAL_CMD = re.compile(r"\beval\s+[\"']?(?:\$\(|`)\s*([^\"'`)]*)|(?:\bsource|\.)\s+<\(\s*([^\"')]*)")
SUBST = re.compile(r"\$\(\s*([^\s\"'`()]+)")
ASSIGN = re.compile(r"(?:^|[\s;&|({!])(?:(?:export|typeset|declare|local|readonly)\s+(?:[-+]\w+\s+)*)?"
                    r"([A-Za-z_][A-Za-z0-9_]*)=")
# Subcommands and flags that make a tool print fixed shell code for itself: only these are worth caching.
INIT_WORDS = {"init", "hook", "completion", "completions", "shellenv", "activate", "--zsh", "--bash"}
SECRET_TOKENS = {"KEY", "APIKEY", "TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD", "PASS", "PAT",
                 "CREDENTIAL", "CREDENTIALS", "PRIVATEKEY", "ACCESSKEY"}
NVM_MIN = 5  # below this an nvm line is not the "auto-use" cost this cause describes


def is_system_file(path):
    return path.startswith("/etc/") or path.startswith("/private/etc/")


def is_secret_var(name):
    """A variable name that holds a credential: judged by its _-separated words, so KEYTIMEOUT, AUTHOR or
    SSH_AUTH_SOCK are not secrets while OPENAI_API_KEY, NPM_TOKEN or GITHUB_AUTH_TOKEN are."""
    words = [w for w in re.split(r"[^A-Za-z0-9]+|_", (name or "").upper()) if w]
    if any(w in SECRET_TOKENS or w.endswith(("APIKEY", "TOKEN", "SECRET", "PASSWORD")) for w in words):
        return True
    return "AUTH" in words and not ({"SOCK", "SOCKET", "METHOD", "MODE"} & set(words))


def _tool(word):
    return os.path.basename(word.strip("\"'"))


def _fetch_tools(text):
    """Programs that fetch a secret on this line, or an empty set."""
    tools = set()
    for m in CRED_COMMAND.finditer(text):
        tools.add(_tool(m.group(0).split()[0]))
    for m in ASSIGN.finditer(text):
        if is_secret_var(m.group(1)):
            value = re.split(r"\s*(?:;|&&|\|\|)\s*", text[m.end():], 1)[0]  # this assignment's value only
            sub = SUBST.search(value)
            if sub:
                tools.add(_tool(sub.group(1)))
    for m in EVAL_CMD.finditer(text):
        words = (m.group(1) or m.group(2) or "").split()
        if words and _tool(words[0]) in CRED_TOOLS and not INIT_WORDS & set(words[1:]):
            tools.add(_tool(words[0]))
    return tools


def _init_eval_tool(text):
    """The tool of `eval "$(tool init …)"` / `source <(tool completion zsh)`: fixed output worth caching. Else None."""
    for m in EVAL_CMD.finditer(text):
        words = (m.group(1) or m.group(2) or "").split()
        if len(words) >= 2 and INIT_WORDS & set(words[1:]):
            tool = _tool(words[0])
            if tool not in CRED_TOOLS and not AGENT_COMMAND.search(tool):
                return tool
    return None


def candidates(text):
    """[(cause, programs it accounts for, or None for "whatever else the line started")] matched by the line's text."""
    out = []
    fetch = _fetch_tools(text)
    plain_cat = bool(CAT_FILE.search(text))
    if plain_cat:
        # $(cat FILE) has a fix that caches nothing and reads the same file ($(<FILE)), whatever the variable is
        # called; the line's text stays masked, so a person makes that edit, not an agent
        fetch.discard("cat")
    if fetch:
        out.append(("secret-fetch", fetch))
    agents = {m.group(1) or "docker-machine" for m in AGENT_COMMAND.finditer(text)}
    per_shell = {m.group(0).split()[0] for m in PER_SHELL.finditer(text)} | agents
    if NVM_SOURCE.search(text) and "--no-use" not in text:
        out.append(("nvm-auto-use", None))
    if PYENV_INIT.search(text):
        out.append(("pyenv-init", None))
    if plain_cat:
        out.append(("cat-file", {"cat"}))
    prompt = bool(PROMPT_ONLY.search(text))
    if prompt:
        out.append(("prompt-only", None))
    if per_shell:
        out.append(("per-shell-init", per_shell))
    tool = _init_eval_tool(text)
    if tool and not prompt and not per_shell and not PYENV_INIT.search(text) and tool not in fetch:
        out.append(("tool-init-eval", {tool}))
    return out


def classify(path, text, procs):
    """cause code for one start-up line, or None when unsure. path: real path; text: the raw line (kept in memory
    only); procs: Counter of the programs it started.

    When the text matches more than one cause (say a secret read and `source nvm.sh` on one line), each cause is
    given the programs it accounts for, one cause may take "the rest", and the cause with the most processes wins;
    if that cannot be split (two "rest" causes, or a tie) the line is left unclassified."""
    text = text or ""
    count = sum(procs.values())
    names = set(procs)
    if is_system_file(path):
        return "system-file"
    if len(PYENV_INIT.findall(text)) != len(PYENV_INIT_DASH.findall(text)):
        return None  # `pyenv init --path` and the like print something else than pyenv-init-static replaces: unsure
    cands = candidates(text)
    if not cands:
        return "self-fork" if names == {"zsh"} else None
    if len(cands) > 1:
        rest_causes = [c for c, tools in cands if tools is None]
        if len(rest_causes) > 1:
            return None
        shares = {c: sum(procs.get(t, 0) for t in tools) for c, tools in cands if tools is not None}
        if rest_causes:
            shares[rest_causes[0]] = count - sum(shares.values())
        best = max(shares.values())
        winners = [c for c, n in shares.items() if n == best]
        if len(winners) != 1:
            return None
        cause = winners[0]
        tools = dict(cands)[cause]
        share = best
    else:
        cause, tools = cands[0]
        share = count
    if cause == "nvm-auto-use" and share < NVM_MIN:
        return None
    if cause == "tool-init-eval" and names != set(tools):
        return None  # it started something else too (a script, a wrapper): not the plain case the recipe covers
    return cause


def set_recipes(modes, rc):
    """recipe per row, after both modes are known: a prompt-only line gets tty-gate only if it also starts processes
    without a terminal (otherwise it is already gated and there is nothing to do).

    A recipe is only given for a line in the rc itself (rc: the name the section shows it under): `compare` swaps the
    rc for the old copy and reads every other start-up file (.zshenv, .zprofile, .zlogin, anything the rc sources) as it
    is on both sides, so a change made anywhere else can not be verified and the tool does not offer one. Such a row
    keeps its cause, gets recipe None and outside_rc true (written only when a recipe was withheld for this reason)."""
    notty = {}
    for m in modes:
        if m["mode"] == "notty":
            notty = {(r["file"], r["line"]): r["count"] for r in m["by_line"]}
    for m in modes:
        for r in m["by_line"]:
            cause = r["cause"]
            if cause == "prompt-only":
                r["recipe"] = "tty-gate" if notty.get((r["file"], r["line"]), 0) > 0 else None
            else:
                r["recipe"] = catalog.CAUSE_RECIPE.get(cause) if cause else None
            if r["recipe"] and r["file"] != rc:
                r["recipe"] = None
                r["outside_rc"] = True


# ---------------------------------------------------------------- building the section


class LineReader:
    """Raw text of start-up file lines, cached per file. Raw text stays in memory; callers mask it before output.
    Files that sa.secretfiles says hold secrets are never opened."""

    def __init__(self):
        self.files = {}

    def raw(self, path, line):
        if path not in self.files:
            lines = []
            if not secretfiles.is_secret_file(path):
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        lines = fh.read().split("\n")
                except OSError:
                    lines = []
            self.files[path] = lines
        lines = self.files[path]
        return lines[line - 1].strip() if 0 < line <= len(lines) else ""


def _sorted_counts(counter):
    return dict(sorted(((k, v) for k, v in counter.items() if v > 0), key=lambda kv: (-kv[1], kv[0])))


def build_mode(mode, names, secs, lines, unattributed, show_path, reader):
    """One entry of shell_start.modes (recipe is filled in later by set_recipes)."""
    rows = []
    for (path, line), procs in lines.items():
        raw = reader.raw(path, line)
        rows.append({"file": show_path(path), "line": line, "text": mask.mask_line(raw), "procs": _sorted_counts(procs),
                     "count": sum(procs.values()), "cause": classify(path, raw, procs), "recipe": None})
    rows.sort(key=lambda r: (-r["count"], r["file"], r["line"]))
    return {"mode": mode, "total": sum(names.values()), "secs": round(secs, 2), "by_name": _sorted_counts(names),
            "by_line": rows, "unattributed": unattributed}


def measure_mode(mode, rc_abs, count_zdotdir, show_path, reader):
    """Count and attribute one way of starting. -> (mode entry, rc record from the trace or None)"""
    tty = mode == "tty"
    best, incomplete = None, False
    for _ in range(RUNS):
        c = count_once(tty, count_zdotdir)
        if c.timed_out:
            best, incomplete = c, True  # a hung start is not run again; the numbers are only what came before it
            break
        if best is None or sum(c.names.values()) < sum(best.names.values()):
            best = c
        if c.secs > SLOW_SECS:
            break
    trace = trace_once(tty, rc_abs, COUNT_SECS if incomplete else TRACE_SECS)
    broken_after = trace.broken[0] if trace.broken else None
    traced, _lost, stand_ins = attribute(trace.seen, trace.events, trace.root, broken_after)
    lines, unattributed = align(traced, best.names, stand_ins)
    entry = build_mode(mode, best.names, best.secs, lines, unattributed, show_path, reader)
    if incomplete:
        entry["incomplete"] = True
    elif trace.rc is None:
        # The wrapper's .zshrc never ran, so what was counted is not the start of the rc we were asked about: a start-up
        # file ended the shell early (exit, exec) or took the start away from the wrapper in a way we do not know.
        entry["incomplete"] = True
        entry["rc_not_reached"] = True
    if best.background:
        entry["background"] = best.background
    if trace.broken:
        top = trace.broken[1]
        entry["trace_broken"] = {"file": show_path(top[0]) if top else None, "line": top[1] if top else None}
    return entry, trace.rc


def collect(rc=None, label=None):
    """Measure both ways of starting zsh. rc: another file to read instead of ~/.zshrc (e.g. a backup).
    label is accepted for the common collect() interface; it belongs to the snapshot, not this section.
    -> the snapshot's shell_start section. Optional keys: rc_found (false when no .zshrc exists) and, per mode,
    incomplete (with rc_not_reached when the start never got to the .zshrc), background, trace_broken."""
    rc_abs = os.path.abspath(os.path.expanduser(rc)) if rc else None
    if rc_abs and not os.path.isfile(rc_abs):
        raise FileNotFoundError("找不到要测的配置文件：" + home_short(rc_abs))
    shown = {"rc": home_short(rc_abs) if rc_abs else "~/.zshrc"}

    def show_path(path):
        return shown["rc"] if rc_abs and path == rc_abs else home_short(path)

    reader, modes, rc_found = LineReader(), [], True
    with Wrapper(rc_abs) as zd:
        for mode in MODES:
            entry, rc_record = measure_mode(mode, rc_abs, zd if rc_abs else None, show_path, reader)
            if rc_record and not rc_abs:
                shown["rc"] = home_short(rc_record[0])  # the file the shell really read (ZDOTDIR may move it)
                rc_found = rc_record[1]
            modes.append(entry)
    set_recipes(modes, shown["rc"])
    section = {"rc": shown["rc"], "modes": modes}
    if not rc_found:
        section["rc_found"] = False
    return section


def incomplete_modes(section):
    return [m["mode"] for m in (section or {}).get("modes", []) if m.get("incomplete")]


# ---------------------------------------------------------------- machine


def _mem_gb():
    try:
        libc = ctypes.CDLL("/usr/lib/libc.dylib", use_errno=True)
        value = ctypes.c_uint64(0)
        size = ctypes.c_size_t(ctypes.sizeof(value))
        if libc.sysctlbyname(b"hw.memsize", ctypes.byref(value), ctypes.byref(size), None, 0) == 0:
            return int(round(value.value / 2 ** 30))
    except (OSError, AttributeError):
        pass
    return 0


def _zsh_version():
    try:
        out = subprocess.run([ZSH, "--version"], stdin=DN, capture_output=True, text=True, timeout=10,
                             env={"PATH": CLEAN_PATH}).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.match(r"zsh (\S+)", out or "")
    return m.group(1) if m else None


def machine_info():
    """The snapshot's machine section. No host name, user name or serial number."""
    return {"os": "macOS " + (platform.mac_ver()[0] or "?"), "arch": platform.machine() or "?",
            "cores": os.cpu_count() or 0, "mem_gb": _mem_gb(), "zsh": _zsh_version()}


# ---------------------------------------------------------------- text


def _fmt_counts(counts, limit=10):
    items = list(counts.items())
    text = "  ".join(f"{n}×{c}" for n, c in items[:limit])
    return text + (f"  等 {len(items)} 种" if len(items) > limit else "")


OUTSIDE_RC = "不给改法：这一行不在 {rc} 里，而 compare 只能比较 {rc}，验证不了这个文件里的改动。"


def advice(row, rc="~/.zshrc"):
    """One Chinese line saying why the line starts processes and what to do about it."""
    cause, recipe = row.get("cause"), row.get("recipe")
    if not cause:
        return "原因：没认出来，需要人看一下这一行。"
    head = "原因：" + catalog.CAUSES.get(cause, cause) + "。"
    if row.get("outside_rc"):
        return head + OUTSIDE_RC.format(rc=rc)
    if recipe:
        title = catalog.RECIPES.get(recipe, {}).get("title", recipe)
        return head + f"改法：{title}（references/recipes.md#{recipe}）"
    if cause == "prompt-only":
        return head + "已经只在终端窗口里加载，不用改。"
    if cause in catalog.KEEP_REASON:
        return head + "不用改：" + catalog.KEEP_REASON[cause]
    return head


def render_text(section, max_lines=12):
    rc = section.get("rc", "?")
    if section.get("rc_found") is False:
        head = f"没有找到 shell 配置文件（应在 {rc}），下面只有系统自带启动文件带出的程序。"
    else:
        head = f"配置文件：{rc}"
    out = ["开一个 shell 时连带启动了多少个程序（每启动一个，安全软件就要检查一次）。" + head,
           "（「来自哪一行」是另起一个 shell、逐条命令记下它在哪个文件第几行得到的；只记行号和进程号，不记命令内容。）"]
    for m in section.get("modes", []):
        out.append("")
        title = catalog.MODES.get(m["mode"], m["mode"])
        if m.get("rc_not_reached"):
            out.append(f"【{title}】没量完：启动没有走到 .zshrc（某个启动文件让 shell 提前结束了，或者以别的办法绕开了本工具的包装）。"
                       f"下面的 {m['total']} 个只是走到那一步之前的，不能当作结果。")
        elif m.get("incomplete"):
            out.append(f"【{title}】没量完：启动过程卡住，超过时间被终止。下面的数字只是卡住之前的 {m['total']} 个。")
        else:
            out.append(f"【{title}】共 {m['total']} 个，用时 {m['secs']} 秒")
        if m.get("background"):
            out.append(f"  启动完之后还有 {m['background']} 个后台进程在跑（配置文件里用 & 放到后台的命令），已算在总数里。")
        if m["by_name"]:
            out.append("  按程序：" + _fmt_counts(m["by_name"]))
        broken = m.get("trace_broken")
        if broken:
            if broken.get("line"):
                where = f"从 {broken['file']} 第 {broken['line']} 行之后"
            elif broken.get("file"):
                where = f"从 {broken['file']} 里的某一行起"
            else:
                where = "从某个启动文件起"
            out.append(f"  注意：这份配置改了跟踪设置（DEBUG trap 或 DEBUG_BEFORE_CMD），{where}的归因不可靠，"
                       "那之后出现的程序都算在「没能对应」里。")
        rows = m["by_line"]
        if rows:
            out.append("  按配置文件里的行（多的在前）：")
        for r in rows[:max_lines]:
            out.append(f"    {r['file']}:{r['line']}  {_fmt_counts(r['procs'], 6)}")
            if r["text"]:
                out.append(f"        {r['text'][:160]}")
            out.append(f"        {advice(r, rc)}")
        if len(rows) > max_lines:
            rest = sum(r["count"] for r in rows[max_lines:])
            out.append(f"    其余 {len(rows) - max_lines} 行合计 {rest} 个")
        if m["unattributed"]:
            why = "上面说的跟踪设置被改之后出现的、" if broken else ""
            out.append(f"  另有 {m['unattributed']} 个没能对应到具体某一行（{why}/etc/zshenv 带出的——它在记录开始之前执行，"
                       "或两次运行之间的正常波动）。")
    return "\n".join(out)
