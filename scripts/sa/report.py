"""Snapshot JSON (docs/DESIGN.md, schema 1) -> one self-contained HTML report.

    render(snapshots, title=None) -> str

`snapshots` is oldest first; the last one is "now", the earlier ones only feed the change-over-time view.

Rules this module keeps:
- Standard library only, Python 3.9.
- Every prose explanation of a cause or recipe comes from catalog; this module only adds connective text.
- Every string taken from a snapshot is untrusted: it reaches the page only through esc(), and never inside
  <script> or an event attribute. Tooltip text rides in escaped data-tip attributes and is set with textContent.
- No external resources, no randomness, no current time: same input, same bytes.
- The page is complete without JS; the inline script only adds the theme switch, mode tabs and tooltips.
- Malformed input never raises: whatever can be drawn is drawn and the footer lists what schema.validate found.
"""
import difflib
import html
import re

from . import catalog, schema
from .schema import reads_rc

DEFAULT_TITLE = "进程开销体检报告"
MODE_ORDER = tuple(catalog.MODES)
MAX_ERRORS_SHOWN = 20

# Shown when a kept line's cause has no catalog.KEEP_REASON.
_KEEP_DEFAULT = "目前没有现成的改法。"

# ---------------------------------------------------------------- small helpers


def esc(value):
    """HTML-escape any value for text or a quoted attribute."""
    return html.escape(value if isinstance(value, str) else str(value), quote=True)


def _num(v):
    """A finite number, else None. JSON lets Infinity / NaN / 1e999 through; they are treated as missing."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
        return None
    if abs(v) > 10 ** 12:  # no count or duration here is ever that large; an int this size cannot become a float
        return None
    return v


def _int(v):
    n = _num(v)
    return int(n) if n is not None else None


def _str(v):
    return v if isinstance(v, str) else None


def _dict(v):
    return v if isinstance(v, dict) else {}


def _list(v):
    return v if isinstance(v, list) else []


def fmt_n(n):
    if isinstance(n, float) and not n.is_integer():
        return "{:,.1f}".format(n)
    return "{:,}".format(int(n))


def fmt_secs(s):
    text = "{:.2f}".format(s).rstrip("0").rstrip(".")
    return text + " 秒"


def fmt_ms(ms):
    return "{:,} 毫秒".format(int(round(ms)))


def fmt_time(value):
    """'2026-12-10T00:12:00+08:00' -> '2026-12-10 00:12'; anything else is shown as given."""
    s = _str(value)
    if not s:
        return ""
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})", s)
    return "{} {}".format(m.group(1), m.group(2)) if m else s


def pct(part, whole):
    return int(round(100.0 * part / whole)) if whole else 0


def mode_name(mode):
    return catalog.MODES.get(mode, mode)


def mode_short(mode):
    """'应用起的 shell（没有终端）' -> '应用起的 shell'."""
    return mode_name(mode).split("（")[0]


def loc(row):
    return "{}:{}".format(row["file"], row["line"]) if row["line"] is not None else row["file"]


def procs_list(procs):
    """{'bash': 15, 'ps': 1} -> 'bash ×15 · ps ×1' (escaped), biggest first."""
    items = sorted(procs.items(), key=lambda kv: (-kv[1], kv[0]))
    return " · ".join("{} ×{}".format(esc(k), v) for k, v in items)


def bar(p, kind, tip, label=None):
    """A horizontal bar on a 0..1 scale with its figure at the tip. `tip` is plain text (escaped here)."""
    p = max(0.0, min(1.0, p))
    fill = '<span class="fill {}" style="--p:{:.4f}"></span>'.format(kind, p) if p > 0 else ""
    return ('<span class="bar" tabindex="0" role="img" aria-label="{t}" data-tip="{t}">{f}'
            '<span class="bar-val">{v}</span></span>').format(t=esc(tip), f=fill, v=esc(label or ""))


# ---------------------------------------------------------------- normalising (never raises)


def _norm_row(r):
    r = _dict(r)
    procs = {k: max(0, _int(v)) for k, v in _dict(r.get("procs")).items() if isinstance(k, str) and _int(v) is not None}
    count = _int(r.get("count"))
    return {
        "file": _str(r.get("file")) or "（未知文件）",
        "line": _int(r.get("line")),
        "text": _str(r.get("text")) or "",
        "procs": procs,
        "count": max(0, count if count is not None else sum(procs.values())),
        "cause": _str(r.get("cause")),
        "recipe": _str(r.get("recipe")),
        "outside_rc": r.get("outside_rc") is True,  # a recipe was withheld: the line is not in the rc compare swaps
    }


def _norm_mode(m):
    m = _dict(m)
    rows = [_norm_row(r) for r in _list(m.get("by_line")) if isinstance(r, dict)]
    rows.sort(key=lambda r: -r["count"])
    unattributed = max(0, _int(m.get("unattributed")) or 0)
    total = _int(m.get("total"))
    if total is None:
        total = sum(r["count"] for r in rows) + unattributed
    broken = m.get("trace_broken")
    if isinstance(broken, dict):
        broken = {"file": _str(broken.get("file")), "line": _int(broken.get("line"))}
    else:
        broken = None
    return {"mode": _str(m.get("mode")) or "?", "total": max(0, total), "secs": _num(m.get("secs")),
            "rows": rows, "unattributed": unattributed, "incomplete": m.get("incomplete") is True,
            "rc_not_reached": m.get("incomplete") is True and m.get("rc_not_reached") is True,
            "background": max(0, _int(m.get("background")) or 0), "trace_broken": broken}


def _norm_cost(c):
    c = _dict(c)
    if _int(c.get("procs")) is None:
        return None
    return {"path": _str(c.get("path")) or "", "procs": _int(c.get("procs")), "ms": _num(c.get("ms")),
            "error": _str(c.get("error"))}


def _norm_chains(chains):
    """The ancestor chains of a watch section; a snapshot from before they existed has none."""
    out = []
    for c in _list(chains):
        c = _dict(c)
        levels = []
        for lv in _list(c.get("levels")):
            lv = _dict(lv)
            if not _str(lv.get("name")):
                continue
            pids = [{"pid": _int(e.get("pid")), "start": _num(e.get("start")),
                     "alive": e.get("alive") if isinstance(e.get("alive"), bool) else None}
                    for e in map(_dict, _list(lv.get("pids"))) if _int(e.get("pid")) is not None]
            levels.append({"name": lv["name"], "n_pids": _int(lv.get("n_pids")) or len(pids), "pids": pids})
        if not levels and c.get("broken") not in ("exited", "reused"):
            continue
        out.append({"levels": levels, "count": _int(c.get("count")) or 0, "per_sec": _num(c.get("per_sec")),
                    "first_t": _num(c.get("first_t")), "last_t": _num(c.get("last_t")),
                    "broken": c.get("broken") if c.get("broken") in ("exited", "reused") else None,
                    "orphan": c.get("orphan") is True,
                    "kids": {k: _int(v) for k, v in _dict(c.get("children")).items()
                             if isinstance(k, str) and _int(v) is not None}})
    out.sort(key=lambda c: -c["count"])
    return out


def _norm(snap, index):
    s = _dict(snap)
    out = {
        "label": _str(s.get("label")) or "快照 {}".format(index + 1),
        "created_at": _str(s.get("created_at")),
        "tool_version": _str(s.get("tool_version")),
        "machine": _dict(s.get("machine")),
        "shell_start": None, "shims": None, "hooks": None, "watch": None,
    }
    ss = s.get("shell_start")
    if isinstance(ss, dict):
        modes = {}
        for m in _list(ss.get("modes")):
            if isinstance(m, dict):
                nm = _norm_mode(m)
                modes.setdefault(nm["mode"], nm)
        order = [k for k in MODE_ORDER if k in modes] + sorted(k for k in modes if k not in MODE_ORDER)
        out["shell_start"] = {"rc": _str(ss.get("rc")) or "", "modes": modes, "order": order,
                              "rc_found": ss.get("rc_found") is not False}
    if isinstance(s.get("shims"), list):
        rows = []
        for r in s["shims"]:
            r = _dict(r)
            if not _str(r.get("cmd")):
                continue
            active = r.get("active")
            rows.append({"cmd": r["cmd"], "manager": _str(r.get("manager")) or "", "path": _str(r.get("path")) or "",
                         "procs": _int(r.get("procs")), "ms": _num(r.get("ms")),
                         "direct": _norm_cost(r.get("direct")), "resolved": _norm_cost(r.get("resolved")),
                         "active": active if isinstance(active, bool) else None, "recipe": _str(r.get("recipe")),
                         "error": _str(r.get("error"))})
        out["shims"] = rows
    if isinstance(s.get("hooks"), list):
        rows = []
        for r in s["hooks"]:
            r = _dict(r)
            if not r:
                continue
            rows.append({"event": _str(r.get("event")) or "?", "matcher": _str(r.get("matcher")),
                         "source": _str(r.get("source")) or "", "script": _str(r.get("script")) or "",
                         "interpreter": _str(r.get("interpreter")), "resolves_to": _str(r.get("resolves_to")),
                         "via_shim": r.get("via_shim") is True, "est_procs": _int(r.get("est_procs")),
                         "recipe": _str(r.get("recipe")), "note": _str(r.get("note"))})
        rows.sort(key=lambda h: (not h["via_shim"], -(h["est_procs"] or 0)))
        out["hooks"] = rows
    w = s.get("watch")
    if isinstance(w, dict):
        parents = []
        for p in _list(w.get("by_parent")):
            p = _dict(p)
            if not _str(p.get("name")):
                continue
            shells = []
            for sh in _list(p.get("shells")):
                sh = _dict(sh)
                if _str(sh.get("flags")) is not None:
                    shells.append({"flags": sh["flags"], "times": _int(sh.get("times")) or 0,
                                   "procs_each": _int(sh.get("procs_each")) or 0,
                                   "interval_s": _num(sh.get("interval_s"))})
            top = {k: _int(v) for k, v in _dict(p.get("top_children")).items()
                   if isinstance(k, str) and _int(v) is not None}
            parents.append({"name": p["name"], "count": _int(p.get("count")) or 0, "top": top, "shells": shells})
        parents.sort(key=lambda p: -p["count"])
        out["watch"] = {"secs": _num(w.get("secs")), "total_new": _int(w.get("total_new")),
                        "seen": _int(w.get("seen")), "parents": parents,
                        "total_exact": w.get("total_exact") is not False,
                        "chains": _norm_chains(w.get("chains")), "chains_rest": _int(_dict(w.get("chains_rest")).get("count"))}
    return out


# ---------------------------------------------------------------- analysis


def _merge_rows(snap, pick):
    """Rows of every mode chosen by pick(row), merged by (file, line, text) -> [{row, counts{mode: n}}]."""
    merged, order = {}, []
    ss = snap["shell_start"]
    if not ss:
        return []
    for mode in ss["order"]:
        for r in ss["modes"][mode]["rows"]:
            if not pick(r):
                continue
            key = (r["file"], r["line"], r["text"])
            if key not in merged:
                merged[key] = {"row": r, "counts": {}}
                order.append(key)
            merged[key]["counts"][mode] = merged[key]["counts"].get(mode, 0) + r["count"]
    return [merged[k] for k in order]


def _counts_text(counts):
    return "，".join("{} {} 个".format(esc(mode_short(m)), fmt_n(n)) for m, n in counts.items())


def _todos(snap):
    """Recipes worth doing in this snapshot, biggest saving first.

    Each: code, save (sort key: processes saved per occurrence), save_html (headline), places (list of html).
    """
    todos = {}

    def get(code):
        return todos.setdefault(code, {"code": code, "save": 0, "parts": [], "places": []})

    ss = snap["shell_start"]
    if ss:
        per_mode = {}
        # a line outside the rc keeps its cause but is not a to-do: compare cannot verify a change to it
        for item in _merge_rows(snap, lambda r: r["recipe"] and not r["outside_rc"]):
            code = item["row"]["recipe"]
            t = get(code)
            for mode, n in item["counts"].items():
                per_mode.setdefault(code, {}).setdefault(mode, 0)
                per_mode[code][mode] += n
            t["places"].append('<code class="loc">{}</code> <code class="snip">{}</code> <span class="muted">{}</span>'
                               .format(esc(loc(item["row"])), esc(item["row"]["text"]), _counts_text(item["counts"])))
        for code, modes in per_mode.items():
            t = get(code)
            for mode in ss["order"]:
                if mode in modes:
                    n = modes[mode]
                    total = ss["modes"][mode]["total"]
                    t["parts"].append("{} 每次少 {} 个（{} → {}）".format(
                        esc(mode_short(mode)), fmt_n(n), fmt_n(total), fmt_n(max(0, total - n))))
                    t["save"] = max(t["save"], n)
    for sh in snap["shims"] or []:
        if not sh["recipe"] or sh["procs"] is None:
            continue
        t = get(sh["recipe"])
        after = sh["direct"]["procs"] if sh["direct"] else 1
        n = max(0, sh["procs"] - after)
        extra = ""
        if sh["ms"] is not None and sh["direct"] and sh["direct"]["ms"] is not None:
            extra = "，快约 {}".format(fmt_ms(max(0, sh["ms"] - sh["direct"]["ms"])))
        t["parts"].append("每调一次 {} 少 {} 个进程{}".format(esc(sh["cmd"]), fmt_n(n), extra))
        t["save"] = max(t["save"], n)
        t["places"].append('命令 <code class="loc">{}</code> 经 {} 的垫片 <code class="snip">{}</code>'
                           ' <span class="muted">每次 {} 个进程</span>'
                           .format(esc(sh["cmd"]), esc(sh["manager"]), esc(sh["path"]), fmt_n(sh["procs"])))
    for h in snap["hooks"] or []:
        if not h["recipe"]:
            continue
        t = get(h["recipe"])
        est = h["est_procs"]
        if est is not None:
            n = max(0, est - 1)  # an interpreter called by absolute path is one process
            t["parts"].append("钩子 {} 每次触发约少 {} 个进程".format(esc(h["event"]), fmt_n(n)))
            t["save"] = max(t["save"], n)
        t["places"].append('钩子 <code class="loc">{}{}</code> <code class="snip">{}</code>'
                           ' <span class="muted">{}</span>'.format(
                               esc(h["event"]), esc(" · " + h["matcher"]) if h["matcher"] else "",
                               esc(h["script"]),
                               "每次约 {} 个进程".format(fmt_n(est)) if est is not None else "进程数没量出来"))
    out = list(todos.values())
    out.sort(key=lambda t: (-t["save"], t["code"]))
    return out


def _unknown_procs(now):
    """Processes with no known cause, in the worse way of starting a shell: those the trace could not charge to a line
    plus those on lines whose cause was not recognised."""
    ss = now["shell_start"]
    unknown = 0
    if ss:
        for m in ss["modes"].values():
            unknown = max(unknown, m["unattributed"] + sum(r["count"] for r in m["rows"] if not r["cause"]))
    return unknown


def _summary(now, todos):
    recipes = [t["code"] for t in todos]
    places = sum(len(t["places"]) for t in todos)
    unknown = _unknown_procs(now)
    if recipes:
        head = "有 {} 种改法，涉及 {} 处".format(len(recipes), fmt_n(places))
        note = "另有 {} 个进程没认出原因".format(fmt_n(unknown)) if unknown else ""
    elif unknown:
        head, note = "没有已知需要改的，{} 个进程没认出原因".format(fmt_n(unknown)), ""
    else:
        head, note = "没有需要改的", ""
    return {"recipes": recipes, "places": places, "unknown": unknown, "head": head, "note": note}


def todo_summary(snapshot):
    """What there is to do in one snapshot, counted once for everyone: the first screen of the report and the
    terminal conclusion (spawn_audit.conclusion) both use this, so they cannot disagree.

    -> {"recipes": [codes, the one that saves most first], "places": how many places they touch (start-up lines, shims
    and hooks together; a line seen in both ways of starting counts once), "unknown": processes with no known cause,
    "head": the sentence both sides say ("有 N 种改法，涉及 M 处"), "note": "另有 U 个进程没认出原因" when there are
    recipes and also unknown processes, else ""}. A line outside the rc (outside_rc) is not a to-do. Never raises on
    a malformed snapshot."""
    now = _norm(snapshot if isinstance(snapshot, dict) else {}, 0)
    return _summary(now, _todos(now))


def _level(n):
    if n <= 10:
        return "已经很少"
    if n <= 40:
        return "不算多，还能再少"
    return "偏多，是机器变卡的主要来源之一"


def _recipe_title(code):
    r = catalog.RECIPES.get(code)
    return r["title"] if r else code


# ---------------------------------------------------------------- sections


def _section(sec_id, num, eyebrow, heading, lead, body):
    return ('<section class="sec" id="{id}" aria-labelledby="{id}-h">'
            '<header class="sec-h"><p class="eyebrow"><span class="num">{num:02d}</span>{eb}</p>'
            '<h2 id="{id}-h">{h}</h2>{lead}</header>{body}</section>').format(
        id=sec_id, num=num, eb=eyebrow, h=heading, lead='<p class="lead">{}</p>'.format(lead) if lead else "",
        body=body)


def _blind(now):
    """What this snapshot has no conclusion about, as short phrases. "Nothing to change" never covers these."""
    out = []
    ss = now["shell_start"]
    if ss and any(m["trace_broken"] for m in ss["modes"].values()):
        out.append('配置改了跟踪设置，之后的进程对不到行（见<a href="#lines">来源</a>）')
    hooks = now["hooks"] or []
    n = sum(1 for h in hooks if not h["interpreter"])
    if n:
        out.append('{} 个钩子没认出用的解释器（见<a href="#hooks">钩子</a>）'.format(n))
    n = sum(1 for h in hooks if h["interpreter"] and h["est_procs"] is None)
    if n:
        out.append('{} 个钩子的开销没量（见<a href="#hooks">钩子</a>）'.format(n))
    n = sum(1 for s in now["shims"] or [] if s["error"])
    if n:
        out.append('{} 个垫片没量成（见<a href="#shims">垫片</a>）'.format(n))
    return out


def _outside_rows(now):
    """Rows whose recipe was withheld because they are not in the rc (merged over the modes)."""
    return _merge_rows(now, lambda r: r["outside_rc"])


def _hero(snaps, now, todos):
    ss = now["shell_start"]
    parts = ['<p class="eyebrow">结论 · {}{}</p>'.format(
        esc(now["label"]), " · " + esc(fmt_time(now["created_at"])) if now["created_at"] else "")]
    summary = _summary(now, todos)  # the same counting as the terminal conclusion (todo_summary)
    unknown = summary["unknown"]
    if todos:
        parts.append('<h2 class="headline">{}，先改「{}」</h2>'.format(esc(summary["head"]), esc(_recipe_title(todos[0]["code"]))))
    else:
        parts.append('<h2 class="headline">{}</h2>'.format(esc(summary["head"])))
    stuck = [mode_short(k) for k, m in ss["modes"].items() if m["incomplete"]] if ss else []
    if stuck:  # said before any number: the totals below are lower bounds, not results
        parts[-1] = '<h2 class="headline">这次没量完</h2>'
        unreached = [mode_short(k) for k, m in ss["modes"].items() if m["rc_not_reached"]]
        hung = [mode_short(k) for k, m in ss["modes"].items() if m["incomplete"] and not m["rc_not_reached"]]
        if hung:
            parts.append('<p class="hero-lead"><strong>{} 的启动在限定时间内没有结束</strong>，下面的数字只是卡住之前的，'
                         '不能当作结果。先找出启动文件里是什么在等待（等输入、等网络、死循环），再重新量。</p>'
                         .format("、".join(esc(x) for x in hung)))
        if unreached:
            parts.append('<p class="hero-lead"><strong>{} 的启动没有走到 .zshrc</strong>，下面的数字只算到那一步，'
                         '不能当作结果。先找出是哪个启动文件让 shell 提前结束了（exit、exec），再重新量。</p>'
                         .format("、".join(esc(x) for x in unreached)))

    sentences = []
    if ss and ss["order"]:
        tiles = []
        for mode in ss["order"]:
            m = ss["modes"][mode]
            first = None
            for s in snaps[:-1]:
                if s["shell_start"] and mode in s["shell_start"]["modes"]:
                    first = (s["label"], s["shell_start"]["modes"][mode]["total"])
                    break
            delta = ""
            if first is not None:
                was = first[1]
                if was > m["total"]:
                    delta = '<p class="tile-delta good">比「{}」的 {} 个少 {} 个（↓ {}%）</p>'.format(
                        esc(first[0]), fmt_n(was), fmt_n(was - m["total"]), pct(was - m["total"], was))
                elif was < m["total"]:
                    delta = '<p class="tile-delta">比「{}」的 {} 个多 {} 个（↑ {}%）</p>'.format(
                        esc(first[0]), fmt_n(was), fmt_n(m["total"] - was), pct(m["total"] - was, was))
                else:
                    delta = '<p class="tile-delta">和「{}」一样</p>'.format(esc(first[0]))
            tiles.append(
                '<div class="tile"><p class="tile-label">{} 每次带出</p>'
                '<p class="tile-value">{}<span class="tile-unit">个进程</span></p>{}</div>'.format(
                    esc(mode_short(mode)), fmt_n(m["total"]), delta))
        parts.append('<div class="tiles{}">{}</div>'.format(" one" if len(tiles) == 1 else "", "".join(tiles)))
        main = ss["modes"][ss["order"][0]]
        sentences.append("{} 每次带出 {} 个进程，{}。".format(
            esc(mode_short(main["mode"])), fmt_n(main["total"]), _level(main["total"])))
        sentences.append("安全软件要检查每一个新起的进程；应用为了读环境变量会在后台反复起这种 shell，"
                         "终端每开一个窗口或标签页也会起一个，所以这里的每一个进程都会被重复检查很多次。")
    else:
        sentences.append("这份快照没有测 shell 启动。")
    parts.append('<p class="hero-lead">{}</p>'.format("".join(sentences)))

    if todos:
        items = []
        for t in todos[:2]:
            items.append('<li><a href="#fix-{}">{}</a><span class="save-line">{}</span></li>'.format(
                esc(t["code"]), esc(_recipe_title(t["code"])), "；".join(t["parts"]) or "能少的数量没量出来"))
        parts.append('<div class="first-fix"><p class="ff-title">最该先改</p><ol>{}</ol></div>'.format("".join(items)))
        if summary["note"]:
            parts.append('<p class="note">{}，见下面「<a href="#keep-unknown">没认出来的</a>」。</p>'.format(esc(summary["note"])))
    else:
        if unknown:
            reason = ("快照里没有带改法的条目，但有 {} 个进程没认出原因，见下面「<a href=\"#keep-unknown\">没认出来的</a>」。"
                      .format(fmt_n(unknown)))
        elif ss and _outside_rows(now):
            reason = ("有些行原因认出来了，但不在 {} 里，compare 验证不了，所以工具不给改法；其余的进程都有不改的理由。"
                      "见下面「<a href=\"#keep\">不建议动的</a>」。".format(esc(ss["rc"])))
        elif ss:
            reason = "剩下的进程都有不改的理由，见下面「<a href=\"#keep\">不建议动的</a>」。"
        else:
            reason = "快照里没有带改法的条目。"
        parts.append('<div class="first-fix ok"><p class="ff-title">✓ 剩下的进程</p><p>{}</p></div>'.format(reason))
    blind = _blind(now)
    if blind:
        parts.append('<p class="note">没有结论的部分：{}。它们不算在上面的结论里。</p>'.format("；".join(blind)))
    return '<section class="hero" aria-label="结论">{}</section>'.format("".join(parts))


def _match_rows(old, new):
    """Pair rows of two snapshots of one mode. Line numbers move when a file is edited, so match on file + text;
    then, among the leftovers, a row in the same file starting the same programs whose text is similar
    (e.g. `--no-use` appended, or `[[ -n $TTY ]] &&` put in front) counts as the same line.
    Returns (pairs [(i, j)], unmatched old indexes, unmatched new indexes)."""
    left_old, left_new, pairs = list(range(len(old))), list(range(len(new))), []
    for j in list(left_new):
        for i in left_old:
            if old[i]["file"] == new[j]["file"] and old[i]["text"] == new[j]["text"]:
                pairs.append((i, j))
                left_old.remove(i)
                left_new.remove(j)
                break
    candidates = []
    for i in left_old:
        for j in left_new:
            a, b = old[i], new[j]
            if a["file"] != b["file"] or not a["procs"] or set(a["procs"]) != set(b["procs"]):
                continue
            if a["text"] and b["text"] and (a["text"] in b["text"] or b["text"] in a["text"]):
                score = 1.0
            else:
                score = difflib.SequenceMatcher(None, a["text"], b["text"]).ratio()
            if score >= 0.5:
                candidates.append((-score, i, j))
    for _, i, j in sorted(candidates):
        if i in left_old and j in left_new:
            pairs.append((i, j))
            left_old.remove(i)
            left_new.remove(j)
    return pairs, left_old, left_new


def _as_zshrc(rows, rc):
    """A snapshot measured with `shell --rc FILE` (a backup, say) names FILE on its rows. FILE stood in for
    ~/.zshrc, so across snapshots its rows are compared, and shown, as ~/.zshrc."""
    if not rc or rc == "~/.zshrc":
        return rows
    return [dict(r, file="~/.zshrc") if r["file"] == rc else r for r in rows]


def _mode_changes(a, b, rc_a="", rc_b=""):
    """Per-line changes from mode result a to b, biggest first: [{file, text, cause, frm, to}]."""
    rows_a, rows_b = _as_zshrc(a["rows"], rc_a), _as_zshrc(b["rows"], rc_b)
    pairs, gone, added = _match_rows(rows_a, rows_b)
    out = []
    for i, j in pairs:
        r = rows_b[j]
        out.append({"file": r["file"], "text": r["text"], "cause": r["cause"] or rows_a[i]["cause"],
                    "frm": rows_a[i]["count"], "to": r["count"]})
    for i in gone:
        r = rows_a[i]
        out.append({"file": r["file"], "text": r["text"], "cause": r["cause"], "frm": r["count"], "to": 0})
    for j in added:
        r = rows_b[j]
        out.append({"file": r["file"], "text": r["text"], "cause": r["cause"], "frm": 0, "to": r["count"]})
    if a["unattributed"] != b["unattributed"]:
        out.append({"file": None, "text": "", "cause": None, "frm": a["unattributed"], "to": b["unattributed"]})
    out = [c for c in out if c["frm"] != c["to"]]
    out.sort(key=lambda c: -abs(c["to"] - c["frm"]))  # stable: ties keep the snapshot's own order
    return out


def _step(prev, cur, modes):
    """The detail line between two snapshots: what changed in each mode and which lines did it."""
    groups = []  # [(modes, a_total, b_total, changes)]
    for m in modes:
        a = prev["shell_start"]["modes"].get(m)
        b = cur["shell_start"]["modes"].get(m)
        if a is None or b is None:
            continue
        changes = _mode_changes(a, b, prev["shell_start"]["rc"], cur["shell_start"]["rc"])
        sig = (a["total"], b["total"], [(c["file"], c["text"], c["frm"], c["to"]) for c in changes])
        for g in groups:
            if g[0] == sig:
                g[1].append(m)
                break
        else:
            groups.append((sig, [m], a["total"], b["total"], changes))
    if not groups:
        return ""
    blocks = []
    for _, ms, total_a, total_b, changes in groups:
        who = "两种方式都" if len(ms) > 1 and len(ms) == len(modes) else "、".join(esc(mode_short(m)) for m in ms) + " "
        d = total_b - total_a
        if d == 0:
            blocks.append('<p class="step-h">{}没变（{} 个进程）。</p>'.format(who, fmt_n(total_a)))
            continue
        head = '{}{} {} 个进程（{} → {}）{}'.format(
            who, "少了" if d < 0 else "多了", fmt_n(abs(d)), fmt_n(total_a), fmt_n(total_b),
            "，主要来自：" if changes else "。")
        lis = []
        for c in changes[:3]:
            if c["file"] is None:
                where = "<strong>没对到具体行</strong>"
            else:
                where = '<code class="loc">{}</code> <code class="snip">{}</code>'.format(esc(c["file"]), esc(c["text"]))
            cause = catalog.CAUSES.get(c["cause"], c["cause"]) if c["cause"] else "没认出原因"
            if c["file"] is None:
                cause = ""
            lis.append('<li><span class="ft">{} → {}</span><span class="step-where">{} <span class="muted">{}</span>'
                       '</span></li>'.format(fmt_n(c["frm"]), fmt_n(c["to"]), where, esc(cause)))
        more = '<p class="note">另有 {} 行也有变化。</p>'.format(len(changes) - 3) if len(changes) > 3 else ""
        blocks.append('<p class="step-h">{}</p>{}{}'.format(
            head, '<ul class="step-rows">{}</ul>'.format("".join(lis)) if lis else "", more))
    return ('<li class="tl-step"><p class="step-title">「{}」→「{}」</p>{}</li>'.format(
        esc(prev["label"]), esc(cur["label"]), "".join(blocks)))


def _trend(snaps, num):
    rows = [s for s in snaps if s["shell_start"] and s["shell_start"]["order"]]
    if len(rows) < 2:
        return ""
    modes = [m for m in MODE_ORDER if any(m in s["shell_start"]["modes"] for s in rows)]
    modes += sorted({m for s in rows for m in s["shell_start"]["modes"]} - set(modes))
    peak = max(s["shell_start"]["modes"][m]["total"] for s in rows for m in s["shell_start"]["modes"]) or 1
    kinds = {m: "s{}".format(i + 1) if i < 2 else "s1" for i, m in enumerate(modes)}

    legend = "".join('<span class="lg"><span class="key {}"></span>{}</span>'.format(kinds[m], esc(mode_name(m)))
                     for m in modes)
    items = []
    prev = None
    index = {id(s): i for i, s in enumerate(snaps)}
    for s in rows:
        # a step is explained only between snapshots that are next to each other in the input
        if prev is not None and index[id(s)] == index[id(prev)] + 1:
            items.append(_step(prev, s, modes))
        lines = []
        for m in modes:
            mm = s["shell_start"]["modes"].get(m)
            if mm is None:
                lines.append('<div class="tl-bar"><span class="tl-mode">{}</span><span class="muted small">没测</span>'
                             '</div>'.format(esc(mode_short(m))))
                continue
            tip = "{} · {}：{} 个进程".format(s["label"], mode_short(m), fmt_n(mm["total"]))
            if prev and m in prev["shell_start"]["modes"]:
                d = prev["shell_start"]["modes"][m]["total"] - mm["total"]
                if d:
                    tip += "（比上一次{} {} 个）".format("少" if d > 0 else "多", fmt_n(abs(d)))
            lines.append('<div class="tl-bar"><span class="tl-mode">{}</span>{}</div>'.format(
                esc(mode_short(m)), bar(mm["total"] / peak, kinds[m], tip, fmt_n(mm["total"]))))
        items.append('<li class="tl-row"><div class="tl-label"><span class="tl-name">{}</span>'
                     '<span class="tl-date">{}</span></div><div class="tl-bars">{}</div></li>'.format(
                         esc(s["label"]), esc(fmt_time(s["created_at"])), "".join(lines)))
        prev = s
    skipped = [s["label"] for s in snaps if not (s["shell_start"] and s["shell_start"]["order"])]
    note = ""
    if skipped:
        note = '<p class="note">没有测 shell 启动的快照不在图里：{}。</p>'.format(
            "、".join("「{}」".format(esc(x)) for x in skipped))

    first, last = rows[0], rows[-1]
    said = []
    for m in modes:
        a = first["shell_start"]["modes"].get(m)
        b = last["shell_start"]["modes"].get(m)
        if a and b:
            said.append("{} 从 {} 个变成 {} 个".format(esc(mode_short(m)), fmt_n(a["total"]), fmt_n(b["total"])))
    lead = ""
    if said:
        lead = "从「{}」到「{}」，{}。每两次之间列出了变化最大的几行。".format(
            esc(first["label"]), esc(last["label"]), "，".join(said))

    head = "".join("<th scope=\"col\">{}</th>".format(esc(mode_name(m))) for m in modes)
    body = ""
    for s in rows:
        cells = "".join("<td>{}</td>".format(fmt_n(s["shell_start"]["modes"][m]["total"])
                                             if m in s["shell_start"]["modes"] else "—") for m in modes)
        body += "<tr><th scope=\"row\">{}</th><td>{}</td>{}</tr>".format(
            esc(s["label"]), esc(fmt_time(s["created_at"])), cells)
    table = ('<details class="tableview"><summary>以表格查看</summary><div class="tw"><table><thead><tr>'
             '<th scope="col">快照</th><th scope="col">时间</th>{}</tr></thead><tbody>{}</tbody></table></div>'
             '</details>').format(head, body)
    fig = ('<figure class="chart"><figcaption class="sr">每个快照里两种启动方式各带出多少个进程，单位：个进程；'
           '两个快照之间写了这一步变化最大的几行。</figcaption>'
           '<div class="legend">{}</div><ol class="tl">{}</ol></figure>').format(legend, "".join(items))
    return _section("trend", num, "变化", "每次改动之后少了多少", lead, fig + table + note)


def _verdict_badge(row, link=True):
    if row["recipe"]:
        text = "可以改：" + _recipe_title(row["recipe"])
        cls, href = "fix", "#fix-" + row["recipe"]
    elif row["outside_rc"]:
        text, cls, href = "不给改法", "keep", "#keep-outside"
    elif row["cause"]:
        text, cls, href = "不建议动", "keep", "#keep"
    else:
        text, cls, href = "没认出来", "unk", "#keep-unknown"
    if link:
        return '<a class="badge {}" href="{}">{}</a>'.format(cls, esc(href), esc(text))
    return '<span class="badge {}">{}</span>'.format(cls, esc(text))


def _lines_view(snap, sid, is_now):
    """Mode tabs and per-line rows for one snapshot. Only the newest snapshot links to the fix/keep sections."""
    ss = snap["shell_start"]
    panels, tabs = [], []
    for i, mode in enumerate(ss["order"]):
        m = ss["modes"][mode]
        peak = max(m["total"], 1)  # bar length = share of this mode's total
        rows = []
        for r in m["rows"]:
            cause = catalog.CAUSES.get(r["cause"], "") if r["cause"] else "没认出这一行为什么会起进程"
            tip = "{}：{} 个进程，占这种方式的 {}%".format(loc(r), fmt_n(r["count"]), pct(r["count"], m["total"]))
            rows.append(
                '<li class="ln"><div class="ln-main"><div class="ln-loc"><code class="loc">{loc}</code>{badge}</div>'
                '<code class="snip block">{text}</code>'
                '<p class="ln-meta"><span class="ln-cause">{cause}</span>{procs}</p></div>'
                '<div class="ln-fig">{bar}</div></li>'.format(
                    loc=esc(loc(r)), badge=_verdict_badge(r, is_now), text=esc(r["text"]) or "（没有行文本）",
                    cause=esc(cause), procs=' <span class="procs">{}</span>'.format(procs_list(r["procs"]))
                    if r["procs"] else "",
                    bar=bar(r["count"] / peak, "s1" if r["recipe"] else "mute", tip, fmt_n(r["count"]))))
        if m["unattributed"]:
            tip = "没对到具体行：{} 个进程".format(fmt_n(m["unattributed"]))
            rows.append('<li class="ln unattr"><div class="ln-main"><div class="ln-loc"><strong>没对到具体行</strong>'
                        '</div><p class="ln-meta">这些进程起来了，但没能对到启动文件里的某一行。</p></div>'
                        '<div class="ln-fig">{}</div></li>'.format(
                            bar(m["unattributed"] / peak, "mute", tip, fmt_n(m["unattributed"]))))
        if not rows:
            rows.append('<li class="ln empty">没有带出进程的行。</li>')
        secs = "，用时 {}".format(fmt_secs(m["secs"])) if m["secs"] is not None else ""
        attributed = sum(r["count"] for r in m["rows"])
        summary = "共 {} 个进程{}；{} 行带出了 {} 个".format(fmt_n(m["total"]), secs, len(m["rows"]), fmt_n(attributed))
        summary += "，{} 个没对到具体行".format(fmt_n(m["unattributed"])) if m["unattributed"] else "，全部对到了具体行"
        if m["rc_not_reached"]:
            summary = "没量完：启动没有走到 .zshrc，下面只算到那一步。" + summary
        elif m["incomplete"]:
            summary = "没量完：启动在限定时间内没有结束，下面只是卡住之前的。" + summary
        if m["background"]:
            summary += "。启动完之后还有 {} 个后台进程在跑，它们后来又起了什么不在这里".format(fmt_n(m["background"]))
        warn = ""
        if m["trace_broken"]:
            b = m["trace_broken"]
            where = "<code>{}</code>{}".format(esc(b["file"]), " 第 {} 行".format(b["line"]) if b["line"] else "") \
                if b["file"] else "某一处"
            warn = ('<div class="callout warnbox" role="note"><p class="ff-title">这份配置改了跟踪设置</p>'
                    '<p>从 {} 起，配置自己改动了这个工具用来对行号的设置（DEBUG trap 或 DEBUG_BEFORE_CMD），'
                    '之后新起的进程都算在「没对到具体行」里，不代表它们没有来源。</p></div>').format(where)
        pid = "lines-{}-{}".format(sid, i)
        panels.append('<div class="tabpanel" id="{pid}" role="tabpanel" aria-labelledby="{pid}-tab" tabindex="0">'
                      '<h3 class="panel-h">{name}</h3><p class="panel-sum">{sum}。</p>{warn}'
                      '<ol class="lnlist">{rows}</ol></div>'.format(
                          pid=pid, name=esc(mode_name(mode)), sum=summary, warn=warn, rows="".join(rows)))
        tabs.append('<button type="button" role="tab" id="{pid}-tab" aria-controls="{pid}" aria-selected="{sel}"'
                    ' tabindex="{ti}">{name}<span class="tab-n">{n}</span></button>'.format(
                        pid=pid, sel="true" if i == 0 else "false", ti="0" if i == 0 else "-1",
                        name=esc(mode_name(mode)), n=fmt_n(m["total"])))
    tablist = ""
    if len(tabs) > 1:
        tablist = '<div class="tabs" role="tablist" aria-label="启动方式">{}</div>'.format("".join(tabs))
    legend = ('<div class="legend"><span class="lg"><span class="key s1"></span>可以改</span>'
              '<span class="lg"><span class="key mute"></span>不建议动或没认出来</span></div>')
    return '<div class="tabbox" data-tabs>{}{}{}</div>'.format(tablist, legend, "".join(panels))


def _lines(snaps, now, num):
    ss = now["shell_start"]
    if not ss:
        return ""
    if not ss["order"]:
        return _section("lines", num, "来源", "这些进程从哪来", "", '<p class="empty">快照里没有任何一种启动方式的数据。</p>')
    shown = [(i, s) for i, s in enumerate(snaps) if s["shell_start"] and s["shell_start"]["order"]]
    views = []
    for i, s in shown:
        is_now = s is now
        views.append('<div class="snapview" data-snap="{}"{}>{}</div>'.format(
            i, "" if is_now else " hidden", _lines_view(s, i, is_now)))
    picker = ""
    if len(shown) > 1:
        options = "".join('<option value="{}"{}>{}{}</option>'.format(
            i, " selected" if s is now else "", esc(s["label"]),
            "（{}）".format(esc(fmt_time(s["created_at"]))) if s["created_at"] else "") for i, s in shown)
        picker = ('<div class="snap-pick"><label for="snap-pick">看哪个快照</label>'
                  '<select id="snap-pick" data-snap-pick>{}</select></div>').format(options)
    lead = ("把每个进程对到启动文件 <code>{}</code> 等文件里的具体一行；被这一行间接执行的代码，都记在这一行上。"
            "条越长，这一行带出的进程越多。").format(esc(ss["rc"] or "~/.zshrc"))
    if not ss["rc_found"]:
        lead = ("这台机器上没有找到 shell 配置文件（应在 <code>{}</code>），下面量的是没有它时的启动。"
                .format(esc(ss["rc"] or "~/.zshrc")))
    if picker:
        lead += "默认显示「{}」，可以切换到更早的快照。".format(esc(now["label"]))
    return _section("lines", num, "来源", "这些进程从哪来", lead, picker + "".join(views))


def _fixes(todos, num):
    if not todos:
        return ""
    cards = []
    for t in todos:
        r = catalog.RECIPES.get(t["code"])
        if r:
            body = ('<p class="card-sum">{}</p><dl class="kv"><dt>代价</dt><dd>{}</dd></dl><p class="measured">{}</p>'
                    .format(esc(r["summary"]), esc(r["tradeoff"]), esc(r["measured"])))
            title = r["title"]
        else:
            body = '<p class="card-sum">工具的代号表里没有这个改法，按代号去 <code>references/recipes.md</code> 里找。</p>'
            title = t["code"]
        save = ('<p class="save"><span class="save-n">{}</span><span class="save-u">个进程</span>'
                '<span class="save-l">最多能少</span></p>').format(fmt_n(t["save"])) if t["save"] else ""
        places = "".join("<li>{}</li>".format(p) for p in t["places"])
        cards.append(
            '<article class="card" id="fix-{code}" aria-labelledby="fix-{code}-h"><div class="card-top">'
            '<h3 id="fix-{code}-h">{title}</h3>{save}</div>'
            '<p class="card-gain">{gain}</p>{body}'
            '<div class="where"><p class="where-h">在这份快照里</p><ul>{places}</ul></div>'
            '<p class="more">完整步骤见 <code>references/recipes.md</code> 的 <code>{code}</code> 一节。</p>'
            '</article>'.format(code=esc(t["code"]), title=esc(title), save=save,
                                gain="；".join(t["parts"]) + "。" if t["parts"] else "", body=body, places=places))
    lead = "按能少的进程数从多到少排。每一项都要先备份、改完重新测量，并确认改前改后 shell 的最终状态一致。"
    return _section("fix", num, "建议", "可以怎么改", lead, '<div class="cards">{}</div>'.format("".join(cards)))


def _keep(now, num):
    ss = now["shell_start"]
    if not ss:
        return ""
    kept = _merge_rows(now, lambda r: not r["recipe"] and r["cause"] and not r["outside_rc"])
    outside = _outside_rows(now)
    unknown = _merge_rows(now, lambda r: not r["recipe"] and not r["cause"])
    unattr = [(m, ss["modes"][m]["unattributed"]) for m in ss["order"] if ss["modes"][m]["unattributed"]]
    if not kept and not outside and not unknown and not unattr:
        return ""
    groups, order = {}, []
    for item in kept:
        c = item["row"]["cause"]
        if c not in groups:
            groups[c] = []
            order.append(c)
        groups[c].append(item)
    blocks = []
    for c in order:
        reason = catalog.KEEP_REASON.get(c) or _KEEP_DEFAULT
        lis = "".join('<li><code class="loc">{}</code> <code class="snip">{}</code> <span class="muted">{}</span></li>'
                      .format(esc(loc(i["row"])), esc(i["row"]["text"]), _counts_text(i["counts"])) for i in groups[c])
        blocks.append('<div class="keep-group"><h3>{}</h3><p class="why">{}</p><ul>{}</ul></div>'.format(
            esc(catalog.CAUSES.get(c, c)), esc(reason), lis))
    if outside:
        lis = "".join('<li><code class="loc">{}</code> <code class="snip">{}</code> <span class="muted">{}</span>'
                      ' <span class="procs">{}</span></li>'.format(
                          esc(loc(i["row"])), esc(i["row"]["text"]), _counts_text(i["counts"]),
                          esc(catalog.CAUSES.get(i["row"]["cause"], i["row"]["cause"]))) for i in outside)
        blocks.append('<div class="keep-group" id="keep-outside"><h3>在 {rc} 以外的启动文件里的</h3>'
                      '<p class="why">原因认出来了，但这些行不在 {rc} 里。compare 只能比较 {rc}（把它换成另一份再比），'
                      '别的启动文件两边读的是同一份，所以改了这些行也验证不了；工具不给改法。</p>'
                      '<ul>{lis}</ul></div>'.format(rc=esc(ss["rc"]), lis=lis))
    unk = ""
    if unknown or unattr:
        lis = "".join('<li><code class="loc">{}</code> <code class="snip">{}</code> <span class="muted">{}</span>'
                      '<span class="procs">{}</span></li>'.format(
                          esc(loc(i["row"])), esc(i["row"]["text"]), _counts_text(i["counts"]),
                          procs_list(i["row"]["procs"])) for i in unknown)
        lis += "".join('<li><strong>没对到具体行</strong> <span class="muted">{} {} 个</span></li>'.format(
            esc(mode_short(m)), fmt_n(n)) for m, n in unattr)
        unk = ('<div class="keep-group unknown" id="keep-unknown"><h3>没认出来的</h3>'
               '<p class="why">工具不认识这些行为什么会起进程，所以既没给改法，也不说该留。照实列在这里，可以自己看一眼。</p>'
               '<ul>{}</ul></div>').format(lis)
    lead = "这些行也带出了进程，但改它们得不偿失。"
    return _section("keep", num, "保留", "不建议动的", lead if blocks else "", "".join(blocks) + unk)


def _shims(now, num):
    rows = now["shims"]
    if rows is None:
        return ""
    lead = ("「垫片」是版本管理器（比如 pyenv）放在 PATH 里的小脚本，用来挑选该运行哪个版本；"
            "命令经过它时，要先跑完这个脚本才轮到真正的程序。")
    if not rows:
        return _section("shims", num, "垫片", "命令经过垫片", lead, '<p class="empty">没有发现经过垫片的命令。</p>')
    cards = []
    for sh in rows:
        if sh["error"]:  # the shim itself failed: its numbers mean nothing
            cards.append('<div class="panel"><h3><code>{}</code> <span class="muted">· {} 的垫片</span></h3>'
                         '<p class="state"><strong>{}</strong>。垫片自己出错时量出的进程数没有意义，这一项不下结论；'
                         '先在终端里直接运行 <code>{}</code> 看它报什么错。</p></div>'.format(
                             esc(sh["cmd"]), esc(sh["manager"] or "版本管理器"), esc(sh["error"]), esc(sh["cmd"])))
            continue
        entries, skipped = [], []
        for name, cost in (("直接调解释器", sh["direct"]), ("现在实际调到的", sh["resolved"])):
            if cost and cost["error"]:
                skipped.append("{}（<code>{}</code>）：{}".format(name, esc(cost["path"]), esc(cost["error"])))
        if sh["direct"] and sh["direct"]["error"]:
            sh = dict(sh, direct=None)
        if sh["resolved"] and sh["resolved"]["error"]:
            sh = dict(sh, resolved=None)
        if sh["procs"] is not None:
            entries.append(("经垫片调一次", sh["procs"], sh["ms"], sh["path"], "mute"))
        if sh["direct"]:
            entries.append(("直接调解释器", sh["direct"]["procs"], sh["direct"]["ms"], sh["direct"]["path"], "s1"))
        res = sh["resolved"]
        if res and res["path"] != sh["path"] and (not sh["direct"] or res["path"] != sh["direct"]["path"]):
            entries.append(("现在实际调到的", res["procs"], res["ms"], res["path"], "s1"))
        peak = max([e[1] for e in entries] + [1])
        bars = ""
        for name, procs, ms, path, kind in entries:
            val = "{} 个{}".format(fmt_n(procs), " · " + fmt_ms(ms) if ms is not None else "")
            tip = "{}：{} 个进程{}".format(name, fmt_n(procs), "，" + fmt_ms(ms) if ms is not None else "")
            bars += ('<div class="cmp"><div class="cmp-h"><span>{}</span><code class="snip">{}</code></div>{}</div>'
                     .format(esc(name), esc(path), bar(procs / peak, kind, tip, val)))
        if sh["active"] is True:
            state = "登录 shell 里调 <code>{}</code>，最先找到的就是这个垫片。".format(esc(sh["cmd"]))
        elif sh["active"] is False:
            state = "登录 shell 里这个命令已经不经过它了{}。".format(
                "，最先找到的是 <code>{}</code>".format(esc(res["path"])) if res else "")
        else:
            state = ""
        fix = ' <a class="badge fix" href="#fix-{}">可以改：{}</a>'.format(
            esc(sh["recipe"]), esc(_recipe_title(sh["recipe"]))) if sh["recipe"] else ""
        if skipped:
            bars += '<p class="note">{}。</p>'.format("；".join(skipped))
        cards.append('<div class="panel"><h3><code>{}</code> <span class="muted">· {} 的垫片</span>{}</h3>'
                     '<p class="state">{}</p>{}</div>'.format(esc(sh["cmd"]), esc(sh["manager"] or "版本管理器"), fix,
                                                             state, bars))
    return _section("shims", num, "垫片", "命令经过垫片", lead, "".join(cards))


def _hooks(now, num):
    rows = now["hooks"]
    if rows is None:
        return ""
    note = ("解释器是从钩子命令和它调用的脚本里静态推断的，钩子本身没有被执行；只量了登录 shell 的 PATH 和版本管理器"
            "目录里的解释器，项目和插件目录里的文件一律不运行。应用里钩子实际用的 PATH 可能不同。改动后要重启应用才生效。")
    if not rows:
        return _section("hooks", num, "钩子", "Claude Code 的钩子", "钩子每触发一次就调一次解释器。" + note,
                        '<p class="empty">没有找到登记的钩子。</p>')
    hot = [h for h in rows if h["via_shim"]]
    rest = [h for h in rows if not h["via_shim"]]
    unknown = [h for h in rest if not h["interpreter"]]
    blind = "另有 {} 个没认出用的解释器，不下结论。".format(len(unknown)) if unknown else ""
    if hot:
        lead = "{} 个钩子里有 {} 个每次触发都会经过垫片，每触发一次就多起一串进程。".format(len(rows), len(hot))
    elif unknown:
        lead = "{} 个钩子里，认出解释器的 {} 个都不经过垫片。".format(len(rows), len(rows) - len(unknown))
    else:
        lead = "{} 个钩子都不经过垫片，不用改。".format(len(rows))
    lead += blind + note

    cards = []
    for h in hot:
        fix = ' <a class="badge fix" href="#fix-{}">可以改：{}</a>'.format(
            esc(h["recipe"]), esc(_recipe_title(h["recipe"]))) if h["recipe"] else ""
        est = ("每次约 <strong>{}</strong> 个进程".format(fmt_n(h["est_procs"])) if h["est_procs"] is not None
               else "进程数没量出来")
        interp = ""
        if h["interpreter"]:
            interp = '<p class="hk-line"><span class="muted">解释器</span> <code>{}</code>{}</p>'.format(
                esc(h["interpreter"]), " → <code>{}</code>".format(esc(h["resolves_to"])) if h["resolves_to"] else "")
        cards.append(
            '<li class="hk hot"><div class="hk-top"><p class="hk-ev"><strong>{ev}</strong>{mt}</p>'
            '<p class="hk-est">{est}</p></div>'
            '<p class="hk-line"><span class="muted">来源</span> <code>{src}</code> '
            '<span class="muted">脚本</span> <code>{script}</code></p>{interp}'
            '<p class="hk-badges"><span class="badge warn">经过垫片</span>{fix}</p></li>'
            .format(ev=esc(h["event"]),
                    mt=' <span class="muted">· {}</span>'.format(esc(h["matcher"])) if h["matcher"] else "",
                    est=est, src=esc(h["source"]), script=esc(h["script"]), interp=interp, fix=fix))
    body = '<ul class="hklist">{}</ul>'.format("".join(cards)) if cards else ""

    if rest:
        def tr(h):
            if h["interpreter"]:
                interp = "<code>{}</code>{}".format(
                    esc(h["interpreter"]), " → <code>{}</code>".format(esc(h["resolves_to"])) if h["resolves_to"] else "")
            else:
                interp = '<span class="muted">没认出</span>'
            est = fmt_n(h["est_procs"]) if h["est_procs"] is not None else \
                '<span class="muted">{}</span>'.format(esc(h["note"]) if h["note"] else "没量出来")
            return ('<tr><td data-label="事件">{}</td><td data-label="匹配">{}</td><td data-label="来源"><code>{}</code></td>'
                    '<td data-label="脚本"><code>{}</code></td><td data-label="解释器">{}</td>'
                    '<td data-label="每次约" class="num">{}</td></tr>').format(
                esc(h["event"]), esc(h["matcher"]) if h["matcher"] else '<span class="muted">全部</span>',
                esc(h["source"]), esc(h["script"]), interp, est)
        known = [h for h in rest if h["interpreter"]]
        inline = [h for h in rest if not h["interpreter"]]
        tbody = "".join(tr(h) for h in known)
        if inline:
            tbody += ('<tr class="grp"><th colspan="6" scope="rowgroup">{} 个没认出用的解释器'
                      '（命令或脚本里有读不懂的部分，或者它不调解释器），不下结论</th></tr>'.format(len(inline)))
            tbody += "".join(tr(h) for h in inline)
        body += ('<details class="hk-rest"><summary>{}</summary><div class="tw">'
                 '<table class="stack"><thead><tr><th scope="col">事件</th><th scope="col">匹配</th>'
                 '<th scope="col">来源</th><th scope="col">脚本</th><th scope="col">解释器 → 解析到</th>'
                 '<th scope="col" class="num">每次约几个进程</th></tr></thead><tbody>{}</tbody></table></div></details>'
                 ).format("{} 个钩子不经过垫片".format(len(known)) + (
                     "，{} 个没认出".format(len(inline)) if inline else ""), tbody)
    return _section("hooks", num, "钩子", "Claude Code 的钩子", lead, body)


MAX_CALLOUTS = 3


_BROKEN_TEXT = {"exited": "（父进程已退出）", "reused": "（pid 已被复用，到此为止）"}
_BROKEN_NOTE = {"exited": "再往上的父进程在被看到之前就退出了，查不到是谁启动的。",
                "reused": "再往上记录的那个 pid 已经被别的进程用了，链到此为止，不往下猜。"}


def _chain_level(lv):
    shown = []
    for e in lv["pids"][:3]:
        facts = []
        if e["alive"] is not None:
            facts.append("还在运行" if e["alive"] else "已退出")
        shown.append("pid {}".format(e["pid"]) + ("（{}）".format("，".join(facts)) if facts else ""))
    text = "{}：{}".format(esc(lv["name"]), "、".join(shown))
    if lv["n_pids"] > len(shown):
        text += " 等共 {} 个".format(lv["n_pids"])
    return '<p class="ln-meta"><span class="procs">{}</span></p>'.format(text)


def _watch_chains(w):
    """Who started the processes, by the chain of programs above the parent: names and pids (the start times stay in
    the snapshot: the page must be the same bytes wherever it is opened, and a local clock time is not)."""
    chains = w["chains"]
    if not chains:
        return ""
    peak = max([c["count"] for c in chains] + [1])
    rows = []
    for c in chains[:12]:
        names = [esc(lv["name"]) for lv in c["levels"]]
        if c["broken"]:
            names.insert(0, '<span class="muted">{}</span>'.format(esc(_BROKEN_TEXT[c["broken"]])))
        kids = procs_list(c["kids"])
        meta = []
        if c["per_sec"] is not None:
            meta.append("约每秒 {:g} 个".format(c["per_sec"]))
        if c["first_t"] is not None and c["last_t"] is not None:
            meta.append("第 {:g}–{:g} 秒之间".format(c["first_t"], c["last_t"]))
        body = '<div class="ln-loc"><strong>{}</strong></div>'.format(" → ".join(names))
        body += '<p class="ln-meta"><span class="procs">起了：{}</span>{}</p>'.format(
            kids, " · " + " · ".join(meta) if meta else "")
        body += "".join(_chain_level(lv) for lv in c["levels"])
        if c["broken"]:
            body += '<p class="ln-meta">{}</p>'.format(esc(_BROKEN_NOTE[c["broken"]]))
        if c["orphan"] and len(c["levels"]) > 1:
            body += ('<p class="ln-meta"><strong>可能是遗留的孤儿进程：</strong>{} 直接挂在 launchd 下，它通常不是 '
                     'launchd 直接启动的，多半是原来的父进程退出后被 launchd 接管了。</p>').format(esc(c["levels"][1]["name"]))
        tip = "{}：{} 个进程".format(" → ".join(lv["name"] for lv in c["levels"]), fmt_n(c["count"]))
        rows.append('<li class="ln"><div class="ln-main">{}</div><div class="ln-fig">{}</div></li>'.format(
            body, bar(c["count"] / peak, "s1", tip, fmt_n(c["count"]))))
    more = ""
    if len(chains) > 12 or w["chains_rest"]:
        more = '<p class="note">另有一些链没列出（共 {} 个进程）。</p>'.format(
            fmt_n(sum(c["count"] for c in chains[12:]) + (w["chains_rest"] or 0)))
    return ('<h3 class="panel-h">按祖先链排名（谁在频繁起进程，从最早的祖先写到直接起进程的那个）</h3>'
            '<ol class="lnlist">{}</ol>{}<p class="note">链上只记程序名、pid、启动时间，不记命令行（启动时间在快照里，页面上不显示）。'
            '观察结束时已经退出的进程查不到了，所以这里是观察当场记下的。</p>').format("".join(rows), more)


def _watch(now, num):
    w = now["watch"]
    if w is None:
        return ""
    stats = []
    if w["secs"] is not None:
        stats.append(("观察时长", fmt_secs(w["secs"])))
    if w["total_new"] is not None:
        stats.append(("全机新起", "{}{} 个进程".format("" if w["total_exact"] else "至少 ", fmt_n(w["total_new"]))))
    if w["seen"] is not None:
        cov = "（覆盖 {}%）".format(pct(w["seen"], w["total_new"])) if w["total_new"] and w["total_exact"] else ""
        stats.append(("工具看到", "{} 个{}".format(fmt_n(w["seen"]), cov)))
    stat_html = '<dl class="stats">{}</dl>'.format(
        "".join("<div><dt>{}</dt><dd>{}</dd></div>".format(k, v) for k, v in stats)) if stats else ""

    # one callout per source: all of its interactive shells together
    hot = []
    for p in w["parents"]:
        shells = [sh for sh in p["shells"] if reads_rc(sh["flags"])]
        times = sum(sh["times"] for sh in shells)
        total = sum(sh["times"] * sh["procs_each"] for sh in shells)
        if times > 1 and total > 0:
            flags = []
            for sh in shells:
                if sh["flags"] not in flags:
                    flags.append(sh["flags"])
            hot.append({"name": p["name"], "times": times, "total": total, "flags": flags})
    hot.sort(key=lambda h: -h["total"])  # stable: ties keep the by_parent order
    callouts = ""
    for h in hot[:MAX_CALLOUTS]:
        avg = h["total"] / float(h["times"])
        flags = "、".join("<code>{}</code>".format(esc(f)) for f in h["flags"])
        text = "「{}」在观察期间起了 {} 次交互式 shell（选项 {}），平均每次带出 {} 个进程，合计 {} 个。".format(
            esc(h["name"]), fmt_n(h["times"]), flags, fmt_n(round(avg, 1)), fmt_n(h["total"]))
        if w["secs"]:
            per_hour = 3600.0 / w["secs"]
            text += "照这个频率，一小时约 {} 次、{} 个进程。".format(
                fmt_n(int(round(h["times"] * per_hour))), fmt_n(int(round(h["total"] * per_hour))))
        text += "如果这是你正在跑的开发工具或 agent 起的，属于正常使用，不用处理；需要留意的是你没在用时它也在反复起。"
        callouts += '<div class="callout"><p class="ff-title">反复起 shell</p><p>{}</p></div>'.format(text)
    if hot:
        intro = "交互式 shell 每次都完整执行 <code>~/.zshrc</code>"
        if now["shell_start"]:
            intro += "，上面「{}」每少一个进程，这里每起一次就跟着少一个".format(esc(mode_short("notty")))
        callouts = '<p class="callout-intro">{}。下面是观察期间反复起这种 shell 的来源。</p>'.format(intro) + callouts
    if len(hot) > MAX_CALLOUTS:
        callouts += '<p class="note">另有 {} 个来源也在反复起交互式 shell，见下面的排名。</p>'.format(
            len(hot) - MAX_CALLOUTS)

    rows = []
    peak = max([p["count"] for p in w["parents"]] + [1])
    for p in w["parents"][:12]:
        kids = procs_list(p["top"])
        shells = "；".join("{}的 shell {} 次".format(
            "没读到选项" if sh["flags"] == "?" else "带 {} 选项".format(esc(sh["flags"])) if sh["flags"] else "不带选项",
            sh["times"]) for sh in p["shells"])
        meta = " · ".join(x for x in (kids, shells) if x)
        tip = "{}：{} 个进程".format(p["name"], fmt_n(p["count"]))
        rows.append('<li class="ln"><div class="ln-main"><div class="ln-loc"><strong>{}</strong></div>'
                    '<p class="ln-meta"><span class="procs">{}</span></p></div><div class="ln-fig">{}</div></li>'.format(
                        esc(p["name"]), meta, bar(p["count"] / peak, "s1", tip, fmt_n(p["count"]))))
    more = ""
    if len(w["parents"]) > 12:
        more = '<p class="note">另有 {} 个来源没列出。</p>'.format(len(w["parents"]) - 12)
    listing = ('<h3 class="panel-h">按来源排名（谁起的进程最多）</h3><ol class="lnlist">{}</ol>{}'.format("".join(rows), more)
               if rows else '<p class="empty">没有记录到任何来源。</p>')
    chain_html = _watch_chains(w)
    lead = "在一段时间里看全机新起的进程，按是谁起的归类。有的进程活得太短，来不及看到，所以有覆盖率。"
    if not w["total_exact"]:
        lead += "这次观察期间进程号转了一圈以上，全机总数只能给出下限，覆盖率不可靠，所以不显示。"
    return _section("watch", num, "后台", "后台谁在起进程", lead, stat_html + callouts + listing + chain_html)


def _footer(snaps, now, problems):
    m = now["machine"]
    mparts = []
    if _str(m.get("os")):
        mparts.append(esc(m["os"]))
    if _str(m.get("arch")):
        mparts.append(esc(m["arch"]))
    if _int(m.get("cores")) is not None:
        mparts.append("{} 核".format(_int(m["cores"])))
    if _num(m.get("mem_gb")) is not None:
        mparts.append("{} GB 内存".format(fmt_n(_num(m["mem_gb"]))))
    if _str(m.get("zsh")):
        mparts.append("zsh " + esc(m["zsh"]))
    versions = sorted({s["tool_version"] for s in snaps if s["tool_version"]})
    snap_list = "".join("<li>{}{}</li>".format(esc(s["label"]), "（{}）".format(esc(fmt_time(s["created_at"])))
                                               if s["created_at"] else "") for s in snaps)
    next_steps = ('<div class="next"><p class="ff-title">接下来</p><ol>'
                  '<li>改完后重新测一遍，生成新的快照和报告。用上次的 <code>--out</code> 目录，新快照才接得上这条时间线：'
                  '<code>scripts/spawn_audit.py doctor --out &lt;上次的目录&gt; --label 改后</code></li>'
                  '<li>确认改前改后 shell 的最终状态一致：<code>scripts/spawn_audit.py compare &lt;改之前的备份&gt;</code></li>'
                  '</ol></div>')
    warn = ""
    if problems:
        shown = "".join("<li><code>{}</code></li>".format(esc(p)) for p in problems[:MAX_ERRORS_SHOWN])
        rest = "<li>……另有 {} 处</li>".format(len(problems) - MAX_ERRORS_SHOWN) if len(problems) > MAX_ERRORS_SHOWN else ""
        warn = ('<div class="callout warnbox" role="note"><p class="ff-title">输入有 {} 处不合格式</p>'
                '<p>能画的部分照常画出，缺的或认不出的部分略过了。</p><ul class="errs">{}{}</ul></div>').format(
            len(problems), shown, rest)
    details = (
        '<details class="method"><summary>怎么量的、有什么局限</summary><div class="method-body">'
        '<h3>测量方法</h3><ul>'
        '<li>用干净的环境起 shell，分「没有终端」和「有终端」两种方式，跟踪它从启动到结束新起的每一个进程。</li>'
        '<li>用 zsh 的执行跟踪把每个进程对到启动文件里的具体一行；跟踪原文只在内存里解析，不落盘。</li>'
        '<li>垫片分别经垫片和直接调用各测一次；钩子只读配置做静态推算，不执行钩子；后台观察按父进程归类。</li>'
        '<li>每种方式测两次，取较小的一次（单次超过 5 秒就只测一次）。数字来自单次测量，前后差一两个属于正常波动。</li>'
        '<li>数的是 <code>zsh -l -i -c true</code> 起的进程：配置加载完就退出，不画提示符，所以第一次画提示符时'
        '（<code>precmd</code> 钩子、提示符主题）才起的进程不在「终端窗口里每次 N 个」里。</li></ul>'
        '<h3>这份报告里有什么、没有什么</h3><ul>'
        '<li>有：程序名和个数、启动文件的路径和行号、遮盖过的行文本、钩子的事件和脚本名。</li>'
        '<li>没有：密钥的值（赋值右边一律遮成 …）、命令行全文、环境变量、主机名、用户名、邮箱；家目录写成 ~。</li></ul>'
        '<h3>这份报告</h3><ul>'
        '<li>快照（按时间先后）：<ol class="snaps">{snaps}</ol></li>'
        '<li>工具版本：{ver}</li><li>机器：{mach}</li></ul>'
        '</div></details>').format(snaps=snap_list, ver=esc("、".join(versions)) if versions else "未记录",
                                   mach="，".join(mparts) if mparts else "未记录")
    stamp = '<p class="stamp">报告根据「{}」{} 的快照生成。</p>'.format(
        esc(now["label"]), esc(fmt_time(now["created_at"])) if now["created_at"] else "")
    return '<footer class="foot">{}{}{}{}</footer>'.format(next_steps, warn, details, stamp)


# ---------------------------------------------------------------- page

_LIGHT = {"page": "#f9f9f9", "surface": "#ffffff", "ink": "#191919", "ink2": "#666666", "grid": "#e7e7e7",
          "axis": "#c2c2c2", "border": "rgba(11,11,11,0.10)", "s1": "#257de0", "s2": "#f47230", "mute": "#b8b8b8",
          "link": "#1b64be", "good": "#006c10", "tint": "#eef5fd", "tint-ink": "#0f4a96", "code": "#f2f2f0",
          "warn": "#8a4b00", "warn-bg": "#fff4e5", "tile": "#f6f6f4", "good-bg": "#ebf6ed"}
_DARK = {"page": "#0b0b0b", "surface": "#191919", "ink": "#efefef", "ink2": "#9c9c9c", "grid": "#303030",
         "axis": "#474747", "border": "rgba(255,255,255,0.10)", "s1": "#338ced", "s2": "#e76624", "mute": "#5c5c5c",
         "link": "#84b9f3", "good": "#53c556", "tint": "#132338", "tint-ink": "#b6d5f8", "code": "#242424",
         "warn": "#f3b56b", "warn-bg": "#2b2013", "tile": "#202020", "good-bg": "#13241a"}


def _vars(d):
    return "".join("--{}:{};".format(k, v) for k, v in d.items())


_CSS = """
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--page);color:var(--ink);font:15px/1.7 "PingFang SC",-apple-system,BlinkMacSystemFont,"Helvetica Neue","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC",system-ui,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1000px;margin:0 auto;padding:28px 24px 72px}
code{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:.86em;background:var(--code);border-radius:4px;padding:.08em .35em;overflow-wrap:anywhere}
a{color:var(--link);text-underline-offset:2px}
a:focus-visible,button:focus-visible,[tabindex]:focus-visible,summary:focus-visible{outline:2px solid var(--s1);outline-offset:2px;border-radius:4px}
p{margin:0}
.muted{color:var(--ink2)}
.small{font-size:13px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.top h1{font-size:16px;font-weight:600;margin:0;letter-spacing:.02em}
.top .meta{color:var(--ink2);font-size:13px}
.theme-btn{display:none;font:inherit;font-size:13px;color:var(--ink);background:var(--surface);border:1px solid var(--border);border-radius:999px;padding:4px 14px;cursor:pointer}
.js .theme-btn{display:inline-block}
.theme-btn:hover{border-color:var(--axis)}
.hero{background:var(--surface);border:1px solid var(--border);border-radius:18px;padding:36px 36px 32px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
.eyebrow{font-size:12px;letter-spacing:.06em;color:var(--ink2);margin:0 0 10px;font-weight:600}
.eyebrow .num{display:inline-block;margin-right:10px;color:var(--ink);font-variant-numeric:tabular-nums}
.headline{font-size:30px;line-height:1.3;margin:0 0 26px;font-weight:650;letter-spacing:-.01em}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:14px;margin-bottom:24px}
.tiles.one{max-width:460px}
.tile{background:var(--tile);border-radius:14px;padding:18px 22px 16px}
.tile-label{font-size:14px;color:var(--ink2)}
.tile-value{font-size:68px;font-weight:600;line-height:1.05;letter-spacing:-.03em;margin:6px 0 6px}
.tile-unit{font-size:16px;font-weight:400;letter-spacing:0;color:var(--ink2);margin-left:8px}
.tile-delta{font-size:13px;color:var(--ink2)}
.tile-delta.good{color:var(--good)}
.hero-lead{font-size:16px;max-width:46em;margin-bottom:22px}
.first-fix{border-left:3px solid var(--s1);background:var(--tint);border-radius:0 12px 12px 0;padding:14px 18px}
.first-fix.ok{border-left-color:var(--good);background:var(--good-bg)}
.first-fix ol{margin:4px 0 0;padding-left:1.3em}
.first-fix li{margin:4px 0}
.first-fix li a{font-weight:600;margin-right:10px}
.save-line{color:var(--ink);font-size:14px}
.ff-title{font-size:12px;font-weight:700;letter-spacing:.06em;color:var(--tint-ink);margin-bottom:2px}
.first-fix.ok .ff-title{color:var(--good);font-size:15px}
.toc{display:flex;flex-wrap:wrap;gap:6px 8px;margin:18px 0 8px;padding:0;list-style:none}
.toc a{display:inline-block;font-size:13px;color:var(--ink2);text-decoration:none;border:1px solid var(--border);border-radius:999px;padding:3px 12px;background:var(--surface)}
.toc a:hover{color:var(--ink);border-color:var(--axis)}
.sec{margin-top:56px}
.sec-h{margin-bottom:20px;max-width:52em}
.sec-h h2{font-size:22px;margin:0 0 6px;font-weight:650}
.lead{color:var(--ink2)}
.lead code{color:var(--ink)}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:var(--ink2);margin:0 0 12px}
.lg{display:inline-flex;align-items:center;gap:6px}
.key{display:inline-block;width:12px;height:12px;border-radius:3px}
.key.s1,.fill.s1{background:var(--s1)}
.key.s2,.fill.s2{background:var(--s2)}
.key.mute,.fill.mute{background:var(--mute)}
.chart{margin:0;background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:20px 22px}
.bar{position:relative;display:flex;align-items:center;gap:8px;min-height:24px;width:100%;cursor:default;border-radius:4px}
.fill{display:block;height:14px;width:calc((100% - 4em) * var(--p));min-width:3px;border-radius:0 4px 4px 0;flex:none}
.bar:hover .fill,.bar:focus-visible .fill{filter:brightness(1.12)}
.bar-val{font-size:13px;font-variant-numeric:tabular-nums;white-space:nowrap;color:var(--ink)}
.tl{list-style:none;margin:0;padding:0}
.tl-step{margin:0 0 8px;padding:10px 14px 10px;background:var(--tile);border-radius:10px;font-size:13px}
.tl-step+.tl-row{border-top:0}
.step-title{font-size:12px;color:var(--ink2);font-weight:600}
.step-h{margin-top:2px}
.step-rows{list-style:none;margin:4px 0 0;padding:0}
.step-rows li{display:grid;grid-template-columns:5.5em minmax(0,1fr);gap:10px;padding:2px 0}
.ft{font-variant-numeric:tabular-nums;white-space:nowrap;font-weight:600}
.step-where{min-width:0;overflow-wrap:anywhere}
.step-where .snip{background:none;padding:0}
.snap-pick{display:none;align-items:center;flex-wrap:wrap;gap:6px 10px;margin:0 0 12px;font-size:14px;color:var(--ink2)}
.js .snap-pick{display:flex}
.snap-pick select{font:inherit;font-size:14px;color:var(--ink);background:var(--surface);border:1px solid var(--axis);border-radius:8px;padding:4px 8px;max-width:100%}
.hk-rest{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:12px 18px;margin-top:12px}
.hk-rest summary{cursor:pointer;color:var(--link)}
.hk-rest table{width:100%;font-size:13px}
.hk-rest td,.hk-rest th{padding:6px 12px 6px 0;vertical-align:top;overflow-wrap:anywhere}
.hk-rest .grp th{padding-top:16px;color:var(--ink2);font-weight:600}
.hk-rest td:first-child{white-space:nowrap;overflow-wrap:normal}
td.num,th.num{text-align:right;white-space:nowrap}
.tl-row{display:grid;grid-template-columns:minmax(0,15em) minmax(0,1fr);gap:4px 20px;padding:12px 0;border-top:1px solid var(--grid)}
.tl-row:first-child{border-top:0;padding-top:4px}
.tl-name{display:block;font-weight:600}
.tl-date{display:block;font-size:12px;color:var(--ink2);font-variant-numeric:tabular-nums}
.tl-bar{display:grid;grid-template-columns:8.5em minmax(0,1fr);align-items:center;gap:10px}
.tl-mode{font-size:12px;color:var(--ink2);white-space:nowrap}
.tableview{margin-top:10px;font-size:14px}
.tableview summary,.method summary{cursor:pointer;color:var(--link)}
.tw{overflow-x:auto}
table{border-collapse:collapse;margin-top:8px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:6px 14px 6px 0;border-bottom:1px solid var(--grid);font-weight:400}
thead th{color:var(--ink2);font-size:13px}
tbody th{font-weight:600}
.note{font-size:13px;color:var(--ink2);margin-top:10px}
.empty{color:var(--ink2);background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:16px 20px}
.tabbox{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:18px 22px 10px}
.tabs{display:none;gap:4px;margin:0 0 14px;padding:4px;background:var(--tile);border-radius:10px;width:fit-content;max-width:100%;flex-wrap:wrap}
.js .tabs{display:flex}
.tabs button{font:inherit;font-size:14px;border:0;background:transparent;color:var(--ink2);padding:6px 14px;border-radius:8px;cursor:pointer}
.tabs button[aria-selected=true]{background:var(--surface);color:var(--ink);font-weight:600;box-shadow:0 1px 2px rgba(0,0,0,.12)}
.tab-n{margin-left:8px;font-variant-numeric:tabular-nums;color:var(--ink2);font-weight:400}
.tabpanel+.tabpanel{margin-top:22px}
.js [role=tablist]~.tabpanel .panel-h{display:none}
.js .tabpanel+.tabpanel{margin-top:0}
.panel-h{font-size:16px;margin:0 0 2px}
.panel-sum{font-size:13px;color:var(--ink2);margin-bottom:8px}
.lnlist{list-style:none;margin:0;padding:0}
.ln{display:grid;grid-template-columns:minmax(0,1fr) minmax(150px,36%);gap:6px 24px;align-items:center;padding:12px 0;border-top:1px solid var(--grid)}
.ln-main{min-width:0}
.ln-loc{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px}
.loc{font-weight:600;background:none;padding:0}
.snip{color:var(--ink)}
.snip.block{display:block;margin:4px 0 4px;padding:6px 10px;white-space:pre-wrap;line-height:1.5}
.ln-meta{font-size:13px;color:var(--ink2)}
.ln-cause{margin-right:8px}
.procs{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:12px;color:var(--ink2);overflow-wrap:anywhere}
.badge{display:inline-block;font-size:12px;line-height:1.5;border-radius:999px;padding:1px 10px;text-decoration:none;white-space:normal}
.badge.fix{background:var(--tint);color:var(--tint-ink);font-weight:600}
.badge.keep{border:1px solid var(--axis);color:var(--ink2)}
.badge.unk{border:1px solid var(--axis);color:var(--ink)}
.badge.warn{background:var(--warn-bg);color:var(--warn);font-weight:600}
.cards{display:grid;gap:16px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:22px 24px;border-top:3px solid var(--s1)}
.card-top{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
.card h3{font-size:18px;margin:0;max-width:30em}
.save{display:flex;align-items:baseline;gap:4px;flex-wrap:wrap;justify-content:flex-end}
.save-n{font-size:34px;font-weight:600;line-height:1;letter-spacing:-.02em}
.save-u{font-size:13px;color:var(--ink2)}
.save-l{font-size:13px;color:var(--ink2);order:-1;margin-right:6px}
.card-gain{color:var(--good);font-size:14px;margin:6px 0 10px;font-weight:600}
.card-sum{margin-bottom:10px}
.kv{display:grid;grid-template-columns:5.5em minmax(0,1fr);gap:4px 12px;margin:0 0 12px;font-size:14px}
.kv dt{color:var(--ink2)}
.kv dd{margin:0}
.where{background:var(--tile);border-radius:10px;padding:10px 14px;font-size:14px}
.where-h{font-size:12px;color:var(--ink2);font-weight:600;letter-spacing:.04em}
.where ul,.keep-group ul{margin:4px 0 0;padding-left:1.1em}
.where li,.keep-group li{margin:3px 0;overflow-wrap:anywhere}
.measured{font-size:14px;color:var(--ink2);margin:0 0 12px}
.more{font-size:13px;color:var(--ink2);margin-top:10px}
.keep-group{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:16px 22px;margin-bottom:12px}
.keep-group h3{font-size:16px;margin:0 0 4px}
.keep-group .why{color:var(--ink2);font-size:14px}
.keep-group .procs{display:block}
.keep-group.unknown{border-style:solid;border-left:3px solid var(--axis)}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:18px 22px;margin-bottom:12px}
.panel h3{font-size:17px;margin:0 0 2px;display:flex;flex-wrap:wrap;gap:4px 10px;align-items:center}
.panel h3 .muted{font-weight:400;font-size:14px}
.state{font-size:14px;color:var(--ink2);margin-bottom:10px}
.cmp{display:grid;grid-template-columns:minmax(0,21em) minmax(0,1fr);gap:4px 18px;align-items:center;padding:6px 0;border-top:1px solid var(--grid)}
.cmp-h{font-size:14px;min-width:0}
.cmp-h .snip{display:block;font-size:12px;color:var(--ink2);background:none;padding:0}
.cmp .fill{width:calc((100% - 9.5em) * var(--p))}
.hklist{list-style:none;margin:0;padding:0;display:grid;gap:10px}
.hk{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:14px 18px}
.hk.hot{border-left:3px solid var(--warn)}
.hk-top{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}
.hk-est{font-size:14px}
.hk-line{font-size:13px;margin-top:4px;overflow-wrap:anywhere}
.hk-badges{margin-top:8px;display:flex;flex-wrap:wrap;gap:6px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:0 0 16px}
.stats div{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:12px 16px}
.stats dt{font-size:12px;color:var(--ink2)}
.stats dd{margin:2px 0 0;font-size:20px;font-weight:600}
.callout{background:var(--warn-bg);border-left:3px solid var(--warn);border-radius:0 12px 12px 0;padding:12px 16px;margin-bottom:16px}
.callout .ff-title{color:var(--warn)}
.callout-intro{font-size:14px;color:var(--ink2);margin:0 0 10px}
.tl-step .step-h~.step-h{margin-top:10px}
#watch .lnlist,#watch .panel-h{background:var(--surface)}
#watch .panel-h{border:1px solid var(--border);border-bottom:0;border-radius:14px 14px 0 0;padding:14px 22px 6px;font-size:15px}
#watch .lnlist{border:1px solid var(--border);border-top:0;border-radius:0 0 14px 14px;padding:0 22px 6px}
.foot{margin-top:64px;border-top:1px solid var(--grid);padding-top:24px;font-size:14px}
.next{margin-bottom:16px}
.next .ff-title{color:var(--ink2)}
.next ol{margin:4px 0 0;padding-left:1.3em}
.warnbox ul{margin:6px 0 0;padding-left:1.2em;font-size:13px}
.method{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:12px 18px}
.method h3{font-size:14px;margin:14px 0 4px}
.method ul{margin:0;padding-left:1.2em;color:var(--ink2)}
.method li{margin:2px 0}
.snaps{margin:2px 0 0;padding-left:1.3em}
.stamp{color:var(--ink2);font-size:12px;margin-top:14px}
#tip{position:fixed;z-index:10;pointer-events:none;max-width:320px;background:var(--ink);color:var(--surface);font-size:13px;line-height:1.5;padding:6px 10px;border-radius:8px;box-shadow:0 4px 14px rgba(0,0,0,.2);white-space:pre-line}
@media (max-width:640px){
 .wrap{padding:18px 14px 56px}
 .hero{padding:22px 18px;border-radius:14px}
 .headline{font-size:23px}
 .tile-value{font-size:54px}
 .tl-row{grid-template-columns:minmax(0,1fr)}
 .tl-bar{grid-template-columns:7.5em minmax(0,1fr)}
 .ln{grid-template-columns:minmax(0,1fr)}
 .cmp{grid-template-columns:minmax(0,1fr)}
 .chart,.tabbox,.card,.keep-group,.panel{padding-left:16px;padding-right:16px}
 #watch .panel-h,#watch .lnlist{padding-left:16px;padding-right:16px}
 .kv{grid-template-columns:minmax(0,1fr)}
 .stack thead{display:none}
 .stack tr{display:block;padding:8px 0;border-bottom:1px solid var(--grid)}
 .stack td{display:block;position:relative;border:0;padding:2px 0 2px 5em}
 .stack td::before{content:attr(data-label);color:var(--ink2);position:absolute;left:0;top:2px}
 .stats dd{font-size:17px}
 .stack td.num{text-align:left}
 .stack .grp th{display:block;border:0}
 .step-rows li{grid-template-columns:minmax(0,1fr);gap:0}
 .kv dd{margin-bottom:6px}
 .save{justify-content:flex-start}
}
@media print{
 body{background:#fff}
 .theme-btn,.tabs,.toc,#tip,.tableview summary,.snap-pick{display:none!important}
 .tabpanel[hidden]{display:block!important}
 .js .tabpanel+.tabpanel{margin-top:22px}
 .js [role=tablist]~.tabpanel .panel-h{display:block}
 details>summary{list-style:none}
 details::details-content{content-visibility:visible;display:block}
 .card,.panel,.keep-group,.hk,.tl-row,.tl-step,.ln{break-inside:avoid}
 .hero,.chart,.tabbox,.card,.panel,.keep-group,.hk,.method{box-shadow:none}
}
@media (forced-colors:active){.fill{forced-color-adjust:none}}
"""

_THEME_HASH_JS = r"/(?:^#|&)theme=(light|dark)\b/"  # #theme=dark / #theme=light in the address forces a theme
_HEAD_JS = ("(function(){var d=document.documentElement;d.className+=' js';"
            "var m=" + _THEME_HASH_JS + ".exec(location.hash);if(m)d.setAttribute('data-theme',m[1]);})();")

_JS = r"""
(function(){
var d=document.documentElement,btn=document.getElementById('theme-btn');
var names={auto:'跟随系统',light:'浅色',dark:'深色'},order=['auto','light','dark'];
function setTheme(t){if(t==='auto')d.removeAttribute('data-theme');else d.setAttribute('data-theme',t);
 if(btn){btn.textContent='主题：'+names[t];btn.setAttribute('data-theme-mode',t);}}
function fromHash(){var m=@THEME_HASH@.exec(location.hash);return m?m[1]:null;}
var cur=fromHash()||'auto';setTheme(cur);
if(btn)btn.addEventListener('click',function(){cur=order[(order.indexOf(cur)+1)%order.length];setTheme(cur);});
window.addEventListener('hashchange',function(){var t=fromHash();if(t){cur=t;setTheme(t);}});

Array.prototype.forEach.call(document.querySelectorAll('[data-tabs]'),function(box){
 var tabs=Array.prototype.slice.call(box.querySelectorAll('[role=tab]'));
 if(!tabs.length)return;
 function select(i,focus){tabs.forEach(function(t,j){var on=i===j,p=document.getElementById(t.getAttribute('aria-controls'));
  t.setAttribute('aria-selected',on?'true':'false');t.tabIndex=on?0:-1;if(p)p.hidden=!on;});if(focus)tabs[i].focus();}
 tabs.forEach(function(t,i){t.addEventListener('click',function(){select(i,false);});
  t.addEventListener('keydown',function(e){var k=e.key,n=tabs.length,j=null;
   if(k==='ArrowRight')j=(i+1)%n;else if(k==='ArrowLeft')j=(i-1+n)%n;else if(k==='Home')j=0;else if(k==='End')j=n-1;
   if(j!==null){e.preventDefault();select(j,true);}});});
 select(0,false);
});

var pick=document.querySelector('[data-snap-pick]');
if(pick)pick.addEventListener('change',function(){Array.prototype.forEach.call(document.querySelectorAll('.snapview'),
 function(v){v.hidden=v.getAttribute('data-snap')!==pick.value;});});

var tip=document.getElementById('tip');
function place(x,y){var w=tip.offsetWidth,h=tip.offsetHeight,vw=window.innerWidth;
 var left=Math.min(Math.max(8,x+12),vw-w-8),top=y-h-12;if(top<8)top=y+18;
 tip.style.left=left+'px';tip.style.top=top+'px';}
function show(el,x,y){tip.textContent=el.getAttribute('data-tip');tip.hidden=false;place(x,y);}
function hide(){tip.hidden=true;}
document.addEventListener('pointermove',function(e){var el=e.target.closest&&e.target.closest('[data-tip]');
 if(el)show(el,e.clientX,e.clientY);else if(!tip.hidden&&document.activeElement&&!document.activeElement.hasAttribute('data-tip'))hide();});
document.addEventListener('pointerleave',hide);
document.addEventListener('focusin',function(e){var el=e.target.closest&&e.target.closest('[data-tip]');
 if(el){var r=el.getBoundingClientRect();show(el,r.left+Math.min(r.width/2,120),r.top);}else hide();});
document.addEventListener('focusout',function(){hide();});
document.addEventListener('keydown',function(e){if(e.key==='Escape')hide();});
window.addEventListener('scroll',hide,{passive:true});

var opened=[];
window.addEventListener('beforeprint',function(){opened=[];Array.prototype.forEach.call(document.querySelectorAll('details'),
 function(x){if(!x.open){x.open=true;opened.push(x);}});});
window.addEventListener('afterprint',function(){opened.forEach(function(x){x.open=false;});opened=[];});
})();
"""


def _page(title, header_meta, toc, body, footer):
    css = (":root{color-scheme:light;" + _vars(_LIGHT) + "}"
           "@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;" + _vars(_DARK) + "}}"
           ":root[data-theme=dark]{color-scheme:dark;" + _vars(_DARK) + "}" + _CSS)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="color-scheme" content="light dark">'
        "<title>{title}</title><script>{head_js}</script><style>{css}</style></head>"
        '<body><div class="wrap">'
        '<header class="top"><div><h1>{title}</h1><p class="meta">{meta}</p></div>'
        '<button type="button" class="theme-btn" id="theme-btn" aria-label="切换浅色或深色主题">主题：跟随系统</button>'
        "</header><main>{body_hero}{toc}{body_rest}</main>{footer}</div>"
        '<div id="tip" role="tooltip" hidden></div><script>{js}</script></body></html>\n'
    ).format(title=esc(title), head_js=_HEAD_JS, css=css, meta=header_meta, toc=toc, body_hero=body[0],
             body_rest=body[1], footer=footer, js=_JS.replace("@THEME_HASH@", _THEME_HASH_JS))


def render(snapshots, title=None):
    """Return the full HTML report for `snapshots` (oldest first; the last one is now)."""
    title = title if isinstance(title, str) and title.strip() else DEFAULT_TITLE
    raw = snapshots if isinstance(snapshots, list) else [snapshots]
    problems = []
    for i, s in enumerate(raw):
        try:
            errs = schema.validate(s)
        except Exception as exc:  # schema.validate must not take the report down with it
            errs = ["validate 出错：{}".format(type(exc).__name__)]
        label = _str(_dict(s).get("label")) or "快照 {}".format(i + 1)
        prefix = "「{}」".format(label) if len(raw) > 1 else ""
        for e in errs:
            if prefix + e not in problems:  # schema.validate repeats one message per missing key
                problems.append(prefix + e)
    snaps = [_norm(s, i) for i, s in enumerate(raw) if isinstance(s, dict)]
    if len(snaps) < len(raw):
        problems.append("有 {} 个快照不是对象，已略过".format(len(raw) - len(snaps)))
    if not snaps:
        body = ('<section class="hero"><h2 class="headline">没有可用的快照</h2><p class="hero-lead">'
                '给的输入里没有能读的快照。先跑 <code>scripts/spawn_audit.py doctor --out ~/spawn-audit-out</code> 生成一份。</p></section>', "")
        empty = {"label": "无", "created_at": None, "machine": {}, "tool_version": None}
        return _page(title, "没有快照", "", body, _footer([], empty, problems))

    now = snaps[-1]
    todos = _todos(now)
    sections = []
    builders = [("trend", "变化", lambda n: _trend(snaps, n)), ("lines", "从哪来", lambda n: _lines(snaps, now, n)),
                ("fix", "可以怎么改", lambda n: _fixes(todos, n)), ("keep", "不建议动的", lambda n: _keep(now, n)),
                ("shims", "垫片", lambda n: _shims(now, n)), ("hooks", "钩子", lambda n: _hooks(now, n)),
                ("watch", "后台", lambda n: _watch(now, n))]
    toc_items = []
    for sec_id, name, build in builders:
        out = build(len(sections) + 1)
        if out:
            sections.append(out)
            toc_items.append('<li><a href="#{}">{}</a></li>'.format(sec_id, name))
    missing = [name for key, name in (("shell_start", "shell 启动"), ("shims", "垫片"), ("hooks", "钩子"),
                                      ("watch", "后台观察")) if now[key] is None]
    if missing:
        sections.append('<p class="note">这份快照没有测：{}。</p>'.format("、".join(missing)))
    toc = '<nav aria-label="目录"><ul class="toc">{}</ul></nav>'.format("".join(toc_items)) if len(toc_items) > 1 else ""
    meta = esc(now["label"])
    if now["created_at"]:
        meta += " · " + esc(fmt_time(now["created_at"]))
    if len(snaps) > 1:
        meta += " · 共 {} 个快照".format(len(snaps))
    body = (_hero(snaps, now, todos), "".join(sections))
    return _page(title, meta, toc, body, _footer(snaps, now, problems))
