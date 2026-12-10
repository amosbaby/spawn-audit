"""Follow one process and its descendants by polling libproc (no processes are started to do it).
Names and counts only; argv() returns arguments without the environment that follows them.

Every function degrades instead of raising: if libproc cannot be loaded (not macOS) pids() is empty, info() is None and
argv() is []. The module-level buffers are shared, so calls are serialised with a lock (watch and shellstart may run
in different threads).
"""
import collections
import ctypes
import os
import struct
import threading
import time

try:
    lp = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    lp.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    lp.proc_pidinfo.restype = ctypes.c_int
    lp.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lp.proc_listallpids.restype = ctypes.c_int
    lp.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lp.proc_pidpath.restype = ctypes.c_int
except (OSError, AttributeError):
    lp = None
try:
    libc = ctypes.CDLL("/usr/lib/libc.dylib", use_errno=True)
except OSError:
    libc = None

PROC_PIDT_SHORTBSDINFO = 13
CTL_KERN, KERN_PROCARGS2 = 1, 49


class Short(ctypes.Structure):
    _fields_ = [("pid", ctypes.c_uint32), ("ppid", ctypes.c_uint32), ("pgid", ctypes.c_uint32), ("status", ctypes.c_uint32),
                ("comm", ctypes.c_char * 16), ("flags", ctypes.c_uint32), ("uid", ctypes.c_uint32), ("gid", ctypes.c_uint32),
                ("ruid", ctypes.c_uint32), ("rgid", ctypes.c_uint32), ("svuid", ctypes.c_uint32), ("svgid", ctypes.c_uint32),
                ("rfu", ctypes.c_uint32)]


_lock = threading.Lock()
_pidbuf = [(ctypes.c_int * 8192)()]
PATHBUF = ctypes.create_string_buffer(4096)
ARGBUF = ctypes.create_string_buffer(262144)


def pids():
    """Set of every pid on the machine right now (empty on failure)."""
    if lp is None:
        return set()
    with _lock:
        try:
            while True:
                buf = _pidbuf[0]
                n = lp.proc_listallpids(buf, ctypes.sizeof(buf))
                if n <= 0:
                    return set()
                if n < len(buf):
                    return set(buf[:n])
                _pidbuf[0] = (ctypes.c_int * (len(buf) * 2))()  # full buffer: there may be more, grow and retry
        except (OSError, ValueError):
            return set()


def info(pid):
    """{"ppid", "name"} for a live pid, or None. name is the executable's file name (the short command name if the path
    cannot be read)."""
    if lp is None:
        return None
    with _lock:
        try:
            s = Short()
            if lp.proc_pidinfo(int(pid), PROC_PIDT_SHORTBSDINFO, 0, ctypes.byref(s), ctypes.sizeof(s)) <= 0:
                return None
            n = lp.proc_pidpath(int(pid), PATHBUF, ctypes.sizeof(PATHBUF))
            path = PATHBUF.value.decode("utf-8", "replace") if n > 0 else ""
            return dict(ppid=s.ppid, name=os.path.basename(path) or s.comm.decode("utf-8", "replace"))
        except (OSError, ValueError, OverflowError):
            return None


def pgid(pid):
    """Process group of a live pid, or None."""
    if lp is None:
        return None
    with _lock:
        try:
            s = Short()
            if lp.proc_pidinfo(int(pid), PROC_PIDT_SHORTBSDINFO, 0, ctypes.byref(s), ctypes.sizeof(s)) <= 0:
                return None
            return s.pgid
        except (OSError, ValueError, OverflowError):
            return None


class BsdInfo(ctypes.Structure):
    # struct proc_bsdinfo (sys/proc_info.h); only the start time is read
    _fields_ = [("flags", ctypes.c_uint32 * 12), ("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32),
                ("misc", ctypes.c_uint32 * 5), ("nice", ctypes.c_int32),
                ("start_sec", ctypes.c_uint64), ("start_usec", ctypes.c_uint64)]


PROC_PIDTBSDINFO = 3


def start_time(pid):
    """When pid was forked, in epoch seconds (the clock zsh's $EPOCHREALTIME uses), or None."""
    if lp is None:
        return None
    with _lock:
        try:
            b = BsdInfo()
            if lp.proc_pidinfo(int(pid), PROC_PIDTBSDINFO, 0, ctypes.byref(b), ctypes.sizeof(b)) != ctypes.sizeof(b):
                return None
            return b.start_sec + b.start_usec / 1e6
        except (OSError, ValueError, OverflowError):
            return None


def argv(pid):
    """Arguments of a live pid (the environment that follows them is never decoded), or [] on any failure."""
    if libc is None:
        return []
    with _lock:
        try:
            mib = (ctypes.c_int * 3)(CTL_KERN, KERN_PROCARGS2, int(pid))
            size = ctypes.c_size_t(ctypes.sizeof(ARGBUF))
            if libc.sysctl(mib, 3, ARGBUF, ctypes.byref(size), None, 0) != 0 or size.value < 8:
                return []
            raw = ARGBUF.raw[:size.value]
        except (OSError, ValueError, OverflowError):
            return []
    try:
        argc = struct.unpack("i", raw[:4])[0]
        rest = raw[4:].split(b"\0", 1)  # executable path, then padding, then argv, then the environment
        if len(rest) < 2 or argc <= 0:
            return []
        return [p.decode("utf-8", "replace") for p in rest[1].lstrip(b"\0").split(b"\0")[:argc]]
    except struct.error:
        return []


def track(root, max_secs=20.0, known=None):
    """Poll as fast as possible until root and every descendant seen are gone. -> (last name seen per descendant pid, seconds)"""
    known = set(known) if known is not None else pids()
    tracked, alive, t0 = {}, {root}, time.time()
    family = {root}
    while time.time() - t0 < max_secs:
        cur = pids()
        fresh = sorted(cur - known)
        known |= cur
        for _ in (1, 2):  # second pass: a grandchild listed before its parent
            for p in fresh:
                if p in family:
                    continue
                i = info(p)
                if i and i["ppid"] in family:
                    family.add(p)
                    alive.add(p)
                    tracked[p] = i["name"]
        for p in list(alive):
            if p not in cur:
                alive.discard(p)
            elif p != root:
                i = info(p)
                if i:
                    tracked[p] = i["name"]  # a fork shows the parent's name until it execs
        if not alive:
            break
    return tracked, time.time() - t0


def _done(is_done):
    if is_done is None:
        return False
    try:
        return bool(is_done())
    except Exception:  # noqa: BLE001 - a failing callback must not stop the tracking loop
        return False


Follow = collections.namedtuple("Follow", "seen secs root_secs timed_out background")
Follow.__doc__ = """Result of follow().
seen        {pid: {"name", "ppid", "t" (time.monotonic() first seen), "start" (epoch seconds it was forked, or None)}}
secs        seconds the loop ran
root_secs   seconds from the start until the root exited (secs if it never did)
timed_out   True when max_secs ran out while the root was still running
background  descendants still running when the loop stopped (started by the root, outliving it)"""


def follow(root, max_secs=30.0, known=None, is_done=None, settle=None):
    """Poll as fast as possible, recording every descendant of root, until root and all descendants are gone.

    settle: once the root has exited, stop as soon as no new descendant has appeared for this many seconds, even if
    some are still running (a background job left by a start-up file would otherwise keep us here until max_secs).
    None waits for every descendant, as track2 always did.
    is_done: callable that says the root has exited (a root we started stays listed as a zombie until waited for)."""
    known = set(known) if known is not None else pids()
    seen, alive, family, t0 = {}, {root}, {root}, time.monotonic()
    root_end, last_new = None, t0
    while True:
        now = time.monotonic()
        if now - t0 >= max_secs:
            break
        cur = pids()
        fresh = sorted(cur - known)
        known |= cur
        for _ in (1, 2):  # second pass: a grandchild listed before its parent
            for p in fresh:
                if p in family:
                    continue
                i = info(p)
                if i and i["ppid"] in family:
                    family.add(p)
                    alive.add(p)
                    seen[p] = {"name": i["name"], "ppid": i["ppid"], "t": now, "start": start_time(p)}
                    last_new = now
        for p in list(alive):
            if p == root:
                if p not in cur or _done(is_done):
                    alive.discard(p)
                    root_end = now
            elif p not in cur:
                alive.discard(p)
            else:
                i = info(p)
                if i and p in seen:
                    seen[p]["name"] = i["name"]  # a fork shows the parent's name until it execs
        if not alive:
            break
        if settle is not None and root_end is not None and now - max(root_end, last_new) >= settle:
            break
        if not cur:
            time.sleep(0.01)  # libproc unavailable or failing: do not spin at full speed until max_secs
    end = time.monotonic()
    return Follow(seen, end - t0, (root_end if root_end is not None else end) - t0, root_end is None and root in alive,
                  len(alive - {root}))


def track2(root, max_secs=30.0, known=None, is_done=None):
    """Like track, but keeps for every descendant its parent and when it was first seen (time.monotonic()).
    is_done: callable that says the root has exited (a root we started stays listed as a zombie until waited for).
    -> (seen, seconds). follow() gives the same plus whether the root finished in time."""
    r = follow(root, max_secs, known, is_done)
    return r.seen, r.secs
