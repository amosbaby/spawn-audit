"""Checks a snapshot against the shape in docs/DESIGN.md. validate() returns a list of problems; empty means it fits.

Every measuring module's tests run its collect() output through validate_section(); the report's tests run their
fixtures through validate(). That is what keeps modules written by different people fitting together.
"""
from . import catalog

SCHEMA = 1


def reads_rc(flags):
    """Whether the options make a program-started shell interactive (-i), so that it reads ~/.zshrc every time.

    zsh is also interactive, without -i, when its standard input is a terminal (man zshoptions, INTERACTIVE): a
    terminal window's -zsh or a zsh typed by hand. Those are shells the user opened, not ones a program keeps
    starting, so they are not flagged here. A login shell that is not interactive (-l alone, as Claude Code's
    Bash tool starts it) reads ~/.zprofile and ~/.zlogin but not ~/.zshrc.
    """
    for f in flags.split():
        if f == "--interactive" or (f.startswith("-") and not f.startswith("--") and "i" in f[1:]):
            return True  # a "+i" cluster switches the option off, so it is not looked at
    return False


def _need(errs, where, obj, key, types, optional=False):
    if not isinstance(obj, dict):
        errs.append(f"{where}: 应是对象")
        return None
    if key not in obj:
        if not optional:
            errs.append(f"{where}: 缺 {key}")
        return None
    value = obj[key]
    if value is None and type(None) in types:
        return None
    if not isinstance(value, types) or isinstance(value, bool) and bool not in types:
        errs.append(f"{where}.{key}: 类型不对（{type(value).__name__}）")
        return None
    return value


def _counts(errs, where, obj):
    if not isinstance(obj, dict) or any(not isinstance(k, str) or not isinstance(v, int) or isinstance(v, bool) for k, v in obj.items()):
        errs.append(f"{where}: 应是「程序名 → 个数」")


def _recipe(errs, where, obj):
    r = _need(errs, where, obj, "recipe", (str, type(None)))
    if r is not None and r not in catalog.RECIPES:
        errs.append(f"{where}.recipe: 未登记的代号 {r}")


def _cost(errs, where, obj, key):
    d = _need(errs, where, obj, key, (dict, type(None)), optional=True)
    if d is not None:
        _need(errs, f"{where}.{key}", d, "path", (str,))
        _need(errs, f"{where}.{key}", d, "procs", (int,))
        _need(errs, f"{where}.{key}", d, "ms", (int, float))
        _need(errs, f"{where}.{key}", d, "error", (str,), optional=True)  # why this one was not measured


def _flag(errs, where, obj, key):
    """An optional true/false marker."""
    if isinstance(obj, dict) and key in obj and not isinstance(obj[key], bool):
        errs.append(f"{where}.{key}: 应是 true 或 false")


def _shell_start(errs, s):
    _need(errs, "shell_start", s, "rc", (str,))
    _flag(errs, "shell_start", s, "rc_found")  # written only as false: no .zshrc exists
    modes = _need(errs, "shell_start", s, "modes", (list,)) or []
    for m in modes:
        name = _need(errs, "shell_start.modes[]", m, "mode", (str,))
        where = f"shell_start[{name}]"
        if name is not None and name not in catalog.MODES:
            errs.append(f"{where}: mode 只能是 {sorted(catalog.MODES)}")
        total = _need(errs, where, m, "total", (int,))
        _need(errs, where, m, "secs", (int, float))
        _need(errs, where, m, "unattributed", (int,))
        _flag(errs, where, m, "incomplete")  # the start did not finish in time
        _flag(errs, where, m, "rc_not_reached")  # written with incomplete: the start ended before the .zshrc was read
        _need(errs, where, m, "background", (int,), optional=True)  # still running after the shell had exited
        broken = _need(errs, where, m, "trace_broken", (dict,), optional=True)  # the rc switched the tracing off
        if broken is not None:
            _need(errs, where + ".trace_broken", broken, "file", (str, type(None)))
            _need(errs, where + ".trace_broken", broken, "line", (int, type(None)))
        by_name = _need(errs, where, m, "by_name", (dict,))
        if by_name is not None:
            _counts(errs, where + ".by_name", by_name)
            if total is not None and sum(v for v in by_name.values() if isinstance(v, int)) != total:
                errs.append(f"{where}: by_name 加起来不等于 total")
        lines = _need(errs, where, m, "by_line", (list,)) or []
        last = None
        for row in lines:
            if not isinstance(row, dict):
                errs.append(f"{where}.by_line[]: 应是对象")
                continue
            w = f"{where}.by_line[{row.get('file')}:{row.get('line')}]"
            _need(errs, w, row, "file", (str,))
            _need(errs, w, row, "line", (int,))
            _need(errs, w, row, "text", (str,))
            procs = _need(errs, w, row, "procs", (dict,))
            count = _need(errs, w, row, "count", (int,))
            if procs is not None:
                _counts(errs, w + ".procs", procs)
                if count is not None and sum(v for v in procs.values() if isinstance(v, int)) != count:
                    errs.append(f"{w}: procs 加起来不等于 count")
            cause = _need(errs, w, row, "cause", (str, type(None)))
            if cause is not None and cause not in catalog.CAUSES:
                errs.append(f"{w}.cause: 未登记的代号 {cause}")
            _recipe(errs, w, row)
            _flag(errs, w, row, "outside_rc")  # written only as true: a recipe was withheld, the line is not in the rc
            if count is not None:
                if last is not None and count > last:
                    errs.append(f"{where}.by_line: 没按 count 从大到小排")
                last = count
        if total is not None and isinstance(m.get("unattributed"), int):
            attributed = sum(r.get("count", 0) for r in lines if isinstance(r, dict) and isinstance(r.get("count"), int))
            if attributed + m["unattributed"] != total:
                errs.append(f"{where}: by_line 的 count 之和 + unattributed 不等于 total")


def _shims(errs, rows):
    for row in rows:
        if not isinstance(row, dict):
            errs.append("shims[]: 应是对象")
            continue
        w = f"shims[{row.get('cmd')}]"
        for key in ("cmd", "manager", "path"):
            _need(errs, w, row, key, (str,))
        _need(errs, w, row, "procs", (int,))
        _need(errs, w, row, "ms", (int, float))
        _cost(errs, w, row, "direct")
        _cost(errs, w, row, "resolved")
        _need(errs, w, row, "active", (bool,), optional=True)
        _need(errs, w, row, "error", (str,), optional=True)  # the shim itself failed: no conclusion for this row
        _recipe(errs, w, row)


def _hooks(errs, rows):
    for row in rows:
        if not isinstance(row, dict):
            errs.append("hooks[]: 应是对象")
            continue
        w = f"hooks[{row.get('event')}]"
        for key in ("event", "source", "script"):
            _need(errs, w, row, key, (str,))
        _need(errs, w, row, "matcher", (str, type(None)))
        _need(errs, w, row, "interpreter", (str, type(None)))
        _need(errs, w, row, "resolves_to", (str, type(None)))
        _need(errs, w, row, "via_shim", (bool,))
        _need(errs, w, row, "est_procs", (int, type(None)))
        _need(errs, w, row, "note", (str,), optional=True)  # why est_procs is missing
        _recipe(errs, w, row)


def _watch(errs, s):
    _need(errs, "watch", s, "secs", (int, float))
    _need(errs, "watch", s, "total_new", (int,))
    _need(errs, "watch", s, "seen", (int,))
    _flag(errs, "watch", s, "total_exact")  # written only as false: total_new is a lower bound
    for row in _need(errs, "watch", s, "by_parent", (list,)) or []:
        w = f"watch.by_parent[{row.get('name') if isinstance(row, dict) else '?'}]"
        _need(errs, w, row, "name", (str,))
        _need(errs, w, row, "count", (int,))
        top = _need(errs, w, row, "top_children", (dict,))
        if top is not None:
            _counts(errs, w + ".top_children", top)
        for sh in _need(errs, w, row, "shells", (list,)) or []:
            _need(errs, w + ".shells[]", sh, "flags", (str,))
            _need(errs, w + ".shells[]", sh, "times", (int,))
            _need(errs, w + ".shells[]", sh, "procs_each", (int,))
            _need(errs, w + ".shells[]", sh, "interval_s", (int, float, type(None)))
    # added later and optional: a snapshot written before ancestor chains existed has neither key
    for c in _need(errs, "watch", s, "chains", (list,), optional=True) or []:
        _watch_chain(errs, c)
    rest = _need(errs, "watch", s, "chains_rest", (dict,), optional=True)
    if rest is not None:
        _need(errs, "watch.chains_rest", rest, "kinds", (int,))
        _need(errs, "watch.chains_rest", rest, "count", (int,))


def _watch_chain(errs, c):
    """One ancestor chain: process names, pids and start times only. levels run from the top (launchd) down."""
    w = "watch.chains[]"
    _need(errs, w, c, "count", (int,))
    _need(errs, w, c, "per_sec", (int, float))
    _need(errs, w, c, "first_t", (int, float))
    _need(errs, w, c, "last_t", (int, float))
    broken = _need(errs, w, c, "broken", (str,), optional=True)  # written only when the chain stops short
    if broken is not None and broken not in ("exited", "reused"):
        errs.append(f"{w}.broken: 只能是 exited 或 reused")
    _flag(errs, w, c, "orphan")  # written only as true
    kids = _need(errs, w, c, "children", (dict,))
    if kids is not None:
        _counts(errs, w + ".children", kids)
    for lv in _need(errs, w, c, "levels", (list,)) or []:
        _need(errs, w + ".levels[]", lv, "name", (str,))
        _need(errs, w + ".levels[]", lv, "n_pids", (int,))
        for e in _need(errs, w + ".levels[]", lv, "pids", (list,)) or []:
            _need(errs, w + ".levels[].pids[]", e, "pid", (int,))
            _need(errs, w + ".levels[].pids[]", e, "start", (int, float, type(None)))
            _need(errs, w + ".levels[].pids[]", e, "alive", (bool,), optional=True)  # absent: not checked


SECTIONS = {"shell_start": (dict, _shell_start), "shims": (list, _shims), "hooks": (list, _hooks), "watch": (dict, _watch)}


def validate_section(name, value):
    """Problems in one section (the thing a module's collect() returns)."""
    errs = []
    kind, check = SECTIONS[name]
    if not isinstance(value, kind):
        return [f"{name}: 应是 {kind.__name__}"]
    check(errs, value)
    return errs


def validate(snapshot):
    """Problems in a whole snapshot. Sections are optional; whatever is present must fit."""
    errs = []
    if _need(errs, "snapshot", snapshot, "schema", (int,)) not in (SCHEMA, None):
        errs.append(f"snapshot.schema: 只认 {SCHEMA}")
    for key in ("tool_version", "created_at", "label"):
        _need(errs, "snapshot", snapshot, key, (str,))
    machine = _need(errs, "snapshot", snapshot, "machine", (dict,))
    if machine is not None:
        for key in ("os", "arch"):
            _need(errs, "machine", machine, key, (str,))
        _need(errs, "machine", machine, "cores", (int,))
        _need(errs, "machine", machine, "mem_gb", (int, float))
        _need(errs, "machine", machine, "zsh", (str, type(None)))
    if isinstance(snapshot, dict):
        for name in SECTIONS:
            if name in snapshot:
                errs.extend(validate_section(name, snapshot[name]))
    return errs
