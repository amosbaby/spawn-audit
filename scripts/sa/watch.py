"""Who keeps starting processes in the background: watch the process table for a while, attribute every new process
to the ancestor that already existed when watching began, and pick out the shells started along the way.

Only names, parent links and first-seen times are kept. For shells, the options (arguments starting with `-`, such as
`-ilc`) are kept as well; every other argument is dropped on the spot. No environment is read.
"""
import ctypes
import os
import re
import time
from collections import Counter, defaultdict

from . import proctrack

SHELLS = {"zsh", "bash", "sh", "fish", "dash", "ksh"}
SHORT_FLAG_RE = re.compile(r"^[-+][A-Za-z0-9]{1,12}$")
KNOWN_LETTERS = frozenset("cilsxefduvnoprm")  # the single-letter options worth showing; any other cluster is dropped
LONG_FLAGS = {"--login", "--interactive", "--norc", "--noprofile", "--no-rcs", "--posix", "--restricted"}
# A drop of more than this between pids seen in order means the pid counter went round. The system's upper
# limit is not in the public SDK headers, so no exact figure is assumed; any round trip makes the total approximate.
WRAP_DROP = 30000
RECHECK_SECS = 1.0        # a fork keeps its parent's name until it execs: look again for this long
TOP_CHILDREN = 8
UNKNOWN = "（父进程已退出，无法归并）"


def probe():
    """Start /usr/bin/true and wait for it; its pid marks where the system's pid counter is."""
    pid = os.posix_spawn("/usr/bin/true", ["true"], {})
    os.waitpid(pid, 0)
    return pid


def estimate_total(p0, p1, seen_in_order):
    """Processes created strictly between two probe pids. -> (total, exact)

    pids are handed out in increasing order and go round at the system's limit. Without a wrap the count is
    p1 - p0 - 1. With one wrap -- seen as p1 <= p0, or as a large drop between pids observed in between -- the
    part before the wrap is counted up to the highest pid seen and the part after from the lowest pid seen after
    it, which is a lower bound. With more than one wrap no count can be derived: the number of processes seen is
    returned instead. `exact` is False whenever a wrap happened."""
    seq = [p0] + list(seen_in_order) + [p1]
    drops = [k for k in range(1, len(seq)) if seq[k] < seq[k - 1] - WRAP_DROP]
    if p1 <= p0 and not drops:
        drops = [len(seq) - 1]
    if not drops:
        return max(p1 - p0 - 1, 0), True
    if len(drops) > 1:
        return len(seen_in_order), False
    k = drops[0]
    before, after = seq[:k], seq[k:]
    return max(before) - p0 + (p1 - min(after)), False


def _pgid(pid):
    """Process group of a process, from the same libproc record proctrack reads; None if unreadable."""
    s = proctrack.Short()
    if proctrack.lp.proc_pidinfo(pid, 13, 0, ctypes.byref(s), ctypes.sizeof(s)) <= 0:
        return None
    return s.pgid


def shell_flags(args):
    """Only the shell's own leading options; command text and everything else is discarded here.

    Parsing stops at the first argument that is not an option: that is the script or the -c text, and whatever
    follows it belongs to that script (it may be `--password=...`), not to the shell.
    """
    seen = []
    it = iter(args[1:])
    for a in it:
        if a.startswith("--") and len(a) > 2:
            if a in LONG_FLAGS and a not in seen:
                seen.append(a)  # other long options are skipped: their spelling may carry a value
            continue
        if not SHORT_FLAG_RE.match(a):
            break
        letters = a[1:]
        # shown only when every letter is a known option and none repeats: a cluster such as -phunter2 is still
        # parsed as options by the shell, but its spelling is not something to copy into a report
        if set(letters) <= KNOWN_LETTERS and len(set(letters)) == len(letters) and a not in seen:
            seen.append(a)
        if "o" in letters or "O" in letters:
            next(it, None)  # -o / -O take a name as their own argument
    return " ".join(seen)


def reads_rc(flags):
    """Whether the options make a program-started shell interactive (-i), so that it reads ~/.zshrc every time.

    zsh is also interactive, without -i, when its standard input is a terminal (man zshoptions, INTERACTIVE): a
    terminal window's -zsh or a zsh typed by hand. Those are shells the user opened, not ones a program keeps
    starting, so they are not flagged here. A login shell that is not interactive (-l alone, as Claude Code's
    Bash tool starts it) reads ~/.zprofile and ~/.zlogin but not ~/.zshrc.
    """
    for f in flags.split():
        if f.startswith("--"):
            if f == "--interactive":
                return True
        elif "i" in f[1:]:
            return True
    return False


def _shell_options(pt, pid, name):
    """The shell options of `pid`, or None when it is not (or no longer) that shell. The name is checked again
    after reading the arguments, and argv[0] must name a shell too: a process can exec another program between
    the two reads, and that program's arguments must never be taken for shell options."""
    args = pt.argv(pid)
    again = pt.info(pid)
    if not args or not again or again["name"] != name:
        return None
    if os.path.basename(args[0]).lstrip("-") not in SHELLS:
        return None
    return shell_flags(args)


def observe(secs, interval=0.05, pt=proctrack, clock=time.monotonic, sleep=time.sleep, pgid=None):
    """Poll the process table for `secs`. -> (base, new)
    base: {pid: {"name", "ppid"}} for processes present at the start;
    new:  {pid: {"name", "ppid", "t", "flags", "orphan"}} for processes seen appearing (flags only for shells).
    orphan: first seen under launchd (ppid 1) while still in another process's group -- launchd's own jobs lead
    their group, so such a process was started by something that had already exited. pgid(pid) is how the group
    is read; without it (a scripted process table) nothing is marked."""
    if pgid is None and pt is proctrack:
        pgid = _pgid
    base = {}
    for p in pt.pids():
        i = pt.info(p)
        if i:
            base[p] = {"name": i["name"], "ppid": i["ppid"]}
    known = set(base)
    new = {}
    recent = {}  # pid -> record, while a later exec may still change its name
    t0 = clock()
    end = t0 + secs
    while True:
        now = clock()
        if now >= end:
            break
        cur = pt.pids()
        for p in sorted(cur - known):
            i = pt.info(p)
            if not i:  # gone already, or not ours to look at
                continue
            orphan = False
            if i["ppid"] == 1 and pgid is not None:
                g = pgid(p)
                orphan = g is not None and g not in (p, 1)
            new[p] = recent[p] = {"name": i["name"], "ppid": i["ppid"], "t": now - t0, "flags": None,
                                  "orphan": orphan}
        known |= cur
        for p in list(recent):
            rec = recent[p]
            if p not in cur or now - t0 - rec["t"] >= RECHECK_SECS:
                del recent[p]
                continue
            # a shell's fork carries the shell's name and arguments until it execs: keep looking for the whole window
            i = pt.info(p)
            if i:
                rec["name"] = i["name"]
            rec["flags"] = _shell_options(pt, p, rec["name"]) if rec["name"] in SHELLS else None
        sleep(interval)
    return base, new


def summarize(secs, total_new, base, new, root=None, exclude=(), total_exact=True):
    """The `watch` section from what observe() saw. exclude: pids whose own processes are not counted (ourselves)."""
    exclude = set(exclude)
    allp = dict(base)
    allp.update(new)

    def top(pid):
        """The ancestor of a new process that already existed at the start (None when the chain is broken)."""
        cur, hops = pid, 0
        while cur in new and hops < 200:
            if new[cur].get("orphan"):
                return None
            cur = new[cur]["ppid"]
            hops += 1
        return cur if cur in base else None

    def under(pid, anc):
        cur, hops = pid, 0
        while cur in allp and hops < 200:
            if cur == anc:
                return True
            cur = allp[cur]["ppid"]
            hops += 1
        return cur == anc

    counted = []
    for p in sorted(new):
        if p in exclude or any(under(p, x) for x in exclude):
            continue
        if root is not None and not under(new[p]["ppid"], root):
            continue
        counted.append(p)

    groups = defaultdict(list)  # by the starting ancestor's name: two terminals' shells are one row
    for p in counted:
        t = top(p)
        groups[base[t]["name"] if t is not None else UNKNOWN].append(p)

    def is_launch(p):
        """A shell started by something that is not itself a shell. A shell's own subshells look exactly like
        this (same name, same arguments), so shells under shells are left out rather than counted twice."""
        rec = new[p]
        if rec["name"] not in SHELLS:
            return False
        parent = allp.get(rec["ppid"])
        return not (parent and parent["name"] in SHELLS)

    rows = []
    for name, members in groups.items():
        names = Counter(new[p]["name"] for p in members)
        launches = defaultdict(list)
        mset = set(members)
        for p in members:
            if is_launch(p):
                kids = sum(1 for q in mset if q != p and under(q, p))
                flags = new[p]["flags"]
                launches["?" if flags is None else flags].append((new[p]["t"], kids))  # "?": options not read
        shells = []
        for flags, evs in sorted(launches.items(), key=lambda kv: -len(kv[1])):
            evs.sort()
            gaps = [b[0] - a[0] for a, b in zip(evs, evs[1:])]
            shells.append({"flags": flags, "times": len(evs),
                           "procs_each": int(round(sum(k for _, k in evs) / len(evs))),
                           "interval_s": round(sum(gaps) / len(gaps), 1) if gaps else None})
        rows.append({"name": name, "count": len(members),
                     "top_children": dict(names.most_common(TOP_CHILDREN)), "shells": shells})
    rows.sort(key=lambda r: (-r["count"], r["name"]))
    out = {"secs": secs, "total_new": total_new, "seen": len(counted), "by_parent": rows}
    if not total_exact:
        out["total_exact"] = False
    return out


def collect(secs=60, root=None, interval=0.05):
    """The `watch` section: `secs` seconds of watching the whole machine, or only `root`'s descendants."""
    me = os.getpid()
    p0 = probe()
    base, new = observe(secs, interval)
    p1 = probe()
    order = [p for p, _ in sorted(new.items(), key=lambda kv: (kv[1]["t"], kv[0]))]
    total, exact = estimate_total(p0, p1, order)
    # our own descendants are left out, unless the subtree asked for is one of them
    return summarize(secs, total, base, new, root=root, exclude={p0, p1} if root is not None else {me, p0, p1},
                     total_exact=exact)


def render_text(section):
    secs, total, seen = section["secs"], section["total_new"], section["seen"]
    if section.get("total_exact", True):
        lines = [f"观察了 {secs:g} 秒：这段时间全机新起了约 {total} 个进程（约每秒 {total / secs if secs else 0:.1f} 个）。"]
    else:
        lines = [f"观察了 {secs:g} 秒：这段时间进程号转了一圈以上，全机新起的进程数只能估出下限，至少 {total} 个；"
                 "下面的百分比不可靠。"]
    if total:
        lines.append(f"轮询进程表看到了其中 {seen} 个（{seen * 100 / total:.0f}%）。")
    else:
        lines.append(f"轮询进程表看到了 {seen} 个。")
    lines.append("轮询是隔一小段时间看一次进程表，寿命比间隔还短的进程会漏掉；别的用户的进程也看不到详情。"
                 "下面的归并只覆盖看到的那部分。只看某个进程时，上面的全机总数仍是整台机器的。")
    lines.append("")
    if not section["by_parent"]:
        lines.append("没看到新进程。")
    hints = []
    for r in section["by_parent"]:
        kids = "、".join(f"{n}×{c}" for n, c in r["top_children"].items())
        lines.append(f"{r['count']:>6}  {r['name']}   名下最多的：{kids}")
        for sh in r.get("shells", []):
            flags = {"": "（无选项）", "?": "（没读到选项）"}.get(sh["flags"], sh["flags"])
            gap = f"，平均每 {sh['interval_s']:g} 秒一次" if sh.get("interval_s") is not None else ""
            lines.append(f"        起了 {sh['times']} 次 shell，选项 {flags}{gap}，每次另外带出约 {sh['procs_each']} 个进程")
            if reads_rc(sh["flags"]):
                hints.append(f"「{r['name']}」在反复起带 {flags} 的 shell：带 -i 的（交互式）shell 每次都会完整执行 ~/.zshrc，"
                             "里面每多一个外部命令，这里每次就多一个进程。建议跑 `spawn_audit.py shell` 看每次启动由哪些行构成。"
                             "（终端窗口里你自己开的 shell 不带 -i 也会读 ~/.zshrc，那不算在这里。）")
    if hints:
        lines.append("")
        lines.extend(hints)
    return "\n".join(lines)
