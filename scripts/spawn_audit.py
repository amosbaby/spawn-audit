#!/usr/bin/python3
"""spawn-audit: find which lines of shell start-up files and which tools make a Mac start many processes (every new
process is checked by the security software), and compare the result before and after a change.

Commands, the snapshot format and the privacy rules are described in docs/DESIGN.md.

Exit codes: 0 done; 1/2 from `compare` (only the no-terminal start differs / the terminal start differs);
3 the module for this command is not installed; 4 the measurement could not be done (missing file, a start that hung,
an error inside a module, an output file that cannot be written); 64 wrong command-line arguments; 130 interrupted
(Ctrl-C); 143 / 129 terminated by SIGTERM / SIGHUP (128 + the signal number). All three clean up the same way.
"""
import argparse
import datetime
import glob
import importlib
import json
import os
import signal
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sa  # noqa: E402
from sa import catalog, mask, schema, secretfiles  # noqa: E402

EXIT_OK, EXIT_NOT_INSTALLED, EXIT_FAILED, EXIT_USAGE, EXIT_INTERRUPTED = 0, 3, 4, 64, 130
HOME = os.path.expanduser("~")
DEFAULT_OUT = "./spawn-audit-out"
OPEN = "/usr/bin/open"  # macOS only; always the absolute path
NO_OPEN_ENV = "SPAWN_AUDIT_NO_OPEN"  # set to anything but "" or "0": do not open the report (tests, CI, unattended runs)

# module -> (functions it must provide, what the step is called in the output)
MODULES = {
    "shellstart": (("collect", "render_text"), "开一个 shell 时连带启动的程序"),
    "statecmp": (("compare", "render_text"), "两份配置启动后的最终状态对比"),
    "shims": (("collect", "render_text"), "命令经过版本管理器的垫片脚本（比如 pyenv 的 python3）时每调一次的开销"),
    "hooks": (("collect", "render_text"), "Claude Code 钩子每次触发要启动的程序"),
    "watch": (("collect", "render_text"), "后台哪些程序在频繁启动新进程"),
    "report": (("render",), "HTML 报告"),
}


def short(path):
    """A path for output: absolute, with the home directory written as ~."""
    return sa.tilde(os.path.abspath(path), HOME)


def err(text):
    print(text, file=sys.stderr)


class ModuleBroken(Exception):
    """sa.<name> exists but cannot be used (a mistake inside it, an import it needs that is missing, a function it
    must provide that is not there). Not the same as "not installed": that one is a result, this is an error.
    str() is the reason, with the home directory written as ~."""

    def __init__(self, name, why):
        super().__init__(why)
        self.name = name


def load(name):
    """Import sa.<name> only when a command needs it (a test swaps modules in through sys.modules, and doctor goes on
    with the other parts when one fails). None only when the module does not exist; a module that exists but cannot
    be imported, or lacks the functions docs/DESIGN.md promises, raises ModuleBroken."""
    try:
        mod = importlib.import_module("sa." + name)
    except ModuleNotFoundError as e:
        if e.name == "sa." + name:  # also what `sys.modules["sa.x"] = None` raises
            return None
        raise ModuleBroken(name, failure_text(e)) from None
    except Exception as e:  # noqa: BLE001 - whatever is wrong inside the module
        raise ModuleBroken(name, failure_text(e)) from None
    missing = [f for f in MODULES[name][0] if not callable(getattr(mod, f, None))]
    if missing:
        raise ModuleBroken(name, "缺 " + "、".join(missing))
    return mod


def not_installed(name):
    err(f"「{MODULES[name][1]}」这一项还没有安装（缺 scripts/sa/{name}.py 或它还没写完），这条命令现在用不了。")
    return EXIT_NOT_INSTALLED


def failure_text(exc):
    """A one-line reason for an error inside a module, with the home directory written as ~."""
    if isinstance(exc, ModuleBroken):
        return str(exc)
    text = sa.tilde_text(str(exc), HOME).splitlines()[0][:200] if str(exc) else ""
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def new_snapshot(label):
    now = datetime.datetime.now().astimezone()
    try:
        shellstart = load("shellstart")
    except ModuleBroken:  # the step that needs it reports the error; the snapshot is still written
        shellstart = None
    machine = shellstart.machine_info() if shellstart else {"os": "macOS", "arch": "?", "cores": 0, "mem_gb": 0, "zsh": None}
    return {"schema": schema.SCHEMA, "tool_version": sa.VERSION, "created_at": now.isoformat(timespec="seconds"),
            "label": label or now.strftime("%Y-%m-%d %H:%M"), "machine": machine}


class OutputError(Exception):
    """A file we were asked to write cannot be written. Said in one line, with the home directory written as ~; never a
    traceback (which would also carry the full path)."""

    def __init__(self, path, why):
        super().__init__(path, why)
        self.path, self.why = path, why

    def __str__(self):
        return f"输出位置写不了：{short(self.path)}（{self.why}）"


def write_file(path, text):
    """Write text to path, creating the directories above it. OutputError when that cannot be done."""
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as e:
        raise OutputError(path, e.strerror or type(e).__name__) from None


def check_out_dir(path):
    """doctor measures for minutes: find out before starting that the results can be put somewhere."""
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as e:
        raise OutputError(path, e.strerror or type(e).__name__) from None
    if not os.path.isdir(path) or not os.access(path, os.W_OK | os.X_OK):
        raise OutputError(path, "没有写权限")


def write_snapshot(path, snap):
    """Check the snapshot against the schema (problems are printed, the file is written anyway), then write it."""
    problems = schema.validate(snap)
    if problems:
        err("快照格式检查发现问题（仍然写入）：")
        for p in problems:
            err("  - " + p)
    write_file(path, json.dumps(snap, ensure_ascii=False, indent=1) + "\n")
    return problems


def open_report(path):
    """Open the report in the default browser with macOS `open`, which returns once the request is handed over (the
    browser is not waited for). None when that worked, otherwise a one-line reason. The one place that starts the
    browser: a test swaps this function out."""
    try:
        done = subprocess.run([OPEN, os.path.abspath(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=15)
    except Exception as e:  # noqa: BLE001 - no open, no permission, a timeout: all just "could not open"
        return failure_text(e)
    return None if done.returncode == 0 else f"open 退出码 {done.returncode}"


def show_report(path, no_open):
    """After a report was written: open it in the browser, unless --no-open or SPAWN_AUDIT_NO_OPEN says not to. A browser
    that cannot be opened never changes the exit code: one line on stderr with the path, so the user can open it."""
    if no_open or os.environ.get(NO_OPEN_ENV, "") not in ("", "0"):
        return
    why = open_report(path)
    if why is None:
        print("已用默认浏览器打开报告。")
    else:
        err(f"没能自动打开报告（{why}），请自己用浏览器打开：{short(path)}")


# ---------------------------------------------------------------- commands


def cmd_shell(args):
    mod = load("shellstart")
    if not mod:
        return not_installed("shellstart")
    try:
        section = mod.collect(rc=args.rc)
    except FileNotFoundError as e:
        err(str(e))
        return EXIT_FAILED
    except Exception as e:  # noqa: BLE001
        err("测量没做完：" + failure_text(e))
        return EXIT_FAILED
    print(mod.render_text(section))
    if args.json:
        snap = new_snapshot(args.label)
        snap["shell_start"] = section
        write_snapshot(args.json, snap)
        print(f"\n结果已写入 {short(args.json)}")
    if stuck_modes(section):
        if unreached_modes(section):
            err("没量完：" + NOT_REACHED + "。")
        if len(unreached_modes(section)) < len(stuck_modes(section)):
            err("没量完：" + HUNG + "。")
        return EXIT_FAILED
    return EXIT_OK


def cmd_compare(args):
    mod = load("statecmp")
    if not mod:
        return not_installed("statecmp")
    try:
        result = mod.compare(args.old_rc, args.new_rc)
    except FileNotFoundError as e:
        err(str(e))
        return EXIT_FAILED
    except Exception as e:  # noqa: BLE001
        err("比较没做完：" + failure_text(e))
        return EXIT_FAILED
    print(mod.render_text(result))
    return int(result.get("exit_code", EXIT_FAILED))


MAX_LINES = 80  # per call: enough to see the block around one line, too little to dump a whole config file


def cmd_lines(args):
    """Print a few lines of a config file with assignment values and long strings hidden (see sa/mask.py)."""
    first, last = args.first, args.last if args.last is not None else args.first
    if last < first or last - first + 1 > MAX_LINES:
        err(f"一次最多看 {MAX_LINES} 行，且末行不能小于首行。")
        return EXIT_USAGE
    # Decided by the file's name, before it is opened: a key file is never read, and only shell files are shown,
    # because the masking in sa/mask.py understands shell syntax and nothing else.
    if secretfiles.is_secret_file(args.file):
        err(f"不读 {short(args.file)}：按文件名看，它是存密钥的文件。")
        return EXIT_USAGE
    if not secretfiles.is_shell_file(args.file):
        err(f"不读 {short(args.file)}：这个命令只看 zsh 启动文件（.zshrc、.zprofile 等）、它们的备份，"
            "和 .zsh / .sh / .bash 文件。")
        return EXIT_USAGE
    try:
        with open(os.path.expanduser(args.file), encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")
    except OSError as e:
        err(f"读不了 {short(args.file)}：{e.strerror}")
        return EXIT_FAILED
    for n in range(first, min(last, len(lines)) + 1):
        print(f"{n:>5}  {mask.mask_line(lines[n - 1])}")
    return EXIT_OK


def run_section(name, key, json_path, **kwargs):
    mod = load(name)
    if not mod:
        return not_installed(name)
    try:
        section = mod.collect(**kwargs)
    except Exception as e:  # noqa: BLE001
        err("测量没做完：" + failure_text(e))
        return EXIT_FAILED
    print(mod.render_text(section))
    if json_path:
        snap = new_snapshot(None)
        snap[key] = section
        write_snapshot(json_path, snap)
        print(f"\n结果已写入 {short(json_path)}")
    return EXIT_OK


def cmd_shims(args):
    return run_section("shims", "shims", args.json)


def cmd_hooks(args):
    return run_section("hooks", "hooks", args.json)


def cmd_watch(args):
    kwargs = {"secs": args.secs}
    if args.root is not None:
        kwargs["root"] = args.root
    return run_section("watch", "watch", args.json, **kwargs)


def load_snapshots(paths):
    snaps = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                snaps.append(json.load(fh))
        except (OSError, ValueError) as e:
            raise ValueError(f"读不了快照 {short(path)}：{type(e).__name__}") from None
    return snaps


def cmd_report(args):
    mod = load("report")
    if not mod:
        return not_installed("report")
    try:
        snaps = load_snapshots(args.snapshots)
    except ValueError as e:
        err(str(e))
        return EXIT_FAILED
    for path, snap in zip(args.snapshots, snaps):
        problems = schema.validate(snap)
        if problems:
            err(f"{short(path)} 的格式有问题（仍然放进报告）：" + "；".join(problems[:5]))
    try:
        html = mod.render(snaps, title=args.title)
    except Exception as e:  # noqa: BLE001
        err("报告没生成：" + failure_text(e))
        return EXIT_FAILED
    if os.path.isdir(args.output):
        err(f"-o 要写一个文件，{short(args.output)} 是个目录（输出位置写不了）。")
        return EXIT_USAGE
    try:
        write_file(args.output, html)
    except OutputError as e:  # where the report goes is a command-line argument
        err(str(e))
        return EXIT_USAGE
    print(f"报告已写入 {short(args.output)}（{len(snaps)} 份快照，按给出的顺序排成时间线）")
    show_report(args.output, args.no_open)
    return EXIT_OK


def top_lines(section, n=3):
    """The n start-up lines that start the most processes in either way of starting a shell."""
    best = {}
    for m in section.get("modes", []):
        for r in m.get("by_line", []):
            key = (r["file"], r["line"])
            if r["count"] > best.get(key, {}).get("count", -1):
                best[key] = r
    return sorted(best.values(), key=lambda r: (-r["count"], r["file"], r["line"]))[:n]


def stuck_modes(section):
    """Ways of starting a shell whose measurement was cut off: the start never finished, or never reached the .zshrc."""
    return [m.get("mode") for m in (section or {}).get("modes", []) if m.get("incomplete") is True]


def unreached_modes(section):
    """The part of stuck_modes() whose start ended before the .zshrc was read (a start-up file ended the shell)."""
    return [m.get("mode") for m in (section or {}).get("modes", [])
            if m.get("incomplete") is True and m.get("rc_not_reached") is True]


NOT_REACHED = catalog.NOT_REACHED_WHY + "，数字只算到那一步，不能当作结果"
HUNG = "shell 启动卡住，超时被终止，数字只是卡住之前的"


def outside_lines(section):
    """file:line of the start-up lines whose recipe was withheld because they are not in the rc (shellstart.set_recipes),
    in the order they first appear."""
    seen = []
    for m in (section or {}).get("modes", []):
        for r in m.get("by_line", []):
            if r.get("outside_rc") is True:
                where = "{}:{}".format(r.get("file"), r.get("line"))
                if where not in seen:
                    seen.append(where)
    return seen


def outside_text(section, limit=3):
    """One sentence about those lines, or ''. compare swaps only the rc, so nothing else can be verified."""
    lines = outside_lines(section)
    if not lines:
        return ""
    rc = (section or {}).get("rc") or "~/.zshrc"
    shown = "；".join(lines[:limit]) + (f" 等 {len(lines)} 行" if len(lines) > limit else "")
    return (f"另有 {len(lines)} 行在 {rc} 以外的启动文件里（{shown}），原因认出来了，"
            f"但 compare 只能比较 {rc}，验证不了这些文件里的改动，所以不给改法。")


def other_user_files(section):
    """The user's own start-up files other than the rc (~/.zprofile, ~/.zshenv, ...) in which a measured line started
    processes, in the order they first appear. Files under /etc are the system's."""
    rc = (section or {}).get("rc") or "~/.zshrc"
    seen = []
    for m in (section or {}).get("modes", []):
        for r in m.get("by_line", []):
            f = r.get("file")
            if isinstance(f, str) and f != rc and not f.startswith(("/etc/", "/private/etc/")) and f not in seen:
                seen.append(f)
    return seen


def todo_summary(snap):
    """report.todo_summary(snap), the one place the to-do list is counted; None when the report module is not there or
    broken (then nobody can say how many)."""
    try:
        rep = load("report")
    except ModuleBroken:
        return None
    count = getattr(rep, "todo_summary", None) if rep else None
    return count(snap) if count else None


def todo_text(snap):
    """The sentence about the to-do list, the same one the first screen of the report says."""
    summary = todo_summary(snap)
    if summary is None:
        return "没能统计有几种改法：HTML 报告那一项没装或出错了。"
    text = summary["head"] + "。" + (summary["note"] + "。" if summary["note"] else "")
    return text + ("具体改法见上面对应的各步和报告。" if summary["recipes"] else "")


def conclusion(snap):
    section = snap.get("shell_start")
    if not section:
        return "没量到开 shell 的数据（这一步被跳过了）。" + todo_text(snap)
    totals = {m["mode"]: m["total"] for m in section.get("modes", [])}
    head = (f"开一个 shell：应用起的（没有终端）每次连带启动 {totals.get('notty', '?')} 个程序，"
            f"终端窗口里的每次 {totals.get('tty', '?')} 个。")
    if stuck_modes(section):
        said = []
        if unreached_modes(section):
            said.append(NOT_REACHED + "（先查是哪个启动文件里有 exit 或 exec）")
        if len(unreached_modes(section)) < len(stuck_modes(section)):
            said.append(HUNG + "（先查配置文件里会等待的命令，比如 sleep、等网络、等输入）")
        head = "这次没量完：" + "；".join(said) + "。" + head
    tops = top_lines(section)
    if tops:
        parts = []
        for r in tops:
            why = catalog.CAUSES.get(r.get("cause"), "原因没认出来")
            parts.append(f"{r['file']}:{r['line']}（{r['count']} 个，{why}）")
        head += "最多的几项来自：" + "；".join(parts) + "。"
    return head + todo_text(snap) + outside_text(section)


def _rows(items):
    return [r for r in items if isinstance(r, dict)] if isinstance(items, list) else []


# Recipes whose change is not made in the rc (hook-absolute-interpreter edits the hook's own settings file): they never
# call for backing up, editing or comparing the rc. Every other recipe does (pyenv-fast adds a PATH line to it).
NO_RC_RECIPES = {"hook-absolute-interpreter"}


def snapshot_recipes(snap):
    """The recipe codes found in the raw snapshot: on a start-up line in the rc (not outside it), on a shim that was
    measured, on a hook. For when the report module cannot count, and to tell which file a recipe changes."""
    found = []
    for m in _rows(((snap.get("shell_start") or {}).get("modes"))):
        found += [r["recipe"] for r in _rows(m.get("by_line")) if r.get("recipe") and not r.get("outside_rc")]
    found += [r["recipe"] for r in _rows(snap.get("shims")) if r.get("recipe") and r.get("procs") is not None]
    found += [r["recipe"] for r in _rows(snap.get("hooks")) if r.get("recipe")]
    return found


def has_todo(snap):
    """Whether anything in the snapshot is a to-do: a recipe on a start-up line in the rc, a shim or a hook. When the
    shared count is not available (report module missing or broken) the snapshot is looked at directly: not being able
    to count is not an answer of "nothing to do"."""
    summary = todo_summary(snap)
    if summary is None:
        return bool(snapshot_recipes(snap))
    return bool(summary["recipes"])


def rc_edit_called_for(snap):
    """Whether some recipe in the snapshot is carried out in the rc (so: back it up, edit it, compare it)."""
    return any(code not in NO_RC_RECIPES for code in snapshot_recipes(snap))


def next_steps(out_dir, report_path, rc="~/.zshrc", rc_found=True, todo=True, outside="", others=(), rc_todo=True):
    """rc: the .zshrc the measured shell really read (ZDOTDIR may put it elsewhere), as shell_start.rc shows it.
    todo: False when nothing carries a recipe -- then nobody is told to back up and edit a file.
    outside: outside_text(): said as a last step, never as a reason to back up, edit or compare the rc.
    others: other_user_files(): with no rc, the files besides the system's that the numbers come from.
    rc_todo: False when the to-dos are recipes that change some other file (a hook's settings): then the rc is left
    alone and nobody is told to back it up, edit it or compare it."""
    me = short(os.path.abspath(sys.argv[0])) if sys.argv and sys.argv[0].endswith(".py") else "spawn_audit.py"
    me = "/usr/bin/python3 " + me  # the way every document spells it; never a bare python3 (it may be a shim)
    today = datetime.datetime.now().strftime("%Y%m%d-%H%M")  # to the minute: two backups on one day do not collide
    lines = ["下一步："]
    if report_path:
        lines.append(f"  1. 打开报告看每一行该不该改、怎么改：{short(report_path)}")
    else:
        lines.append(f"  1. 报告没生成；数据在 {short(out_dir)} 下的 snapshot-*.json 里。")
    if not rc_found:
        lines += [
            f"  2. 没有找到 shell 配置文件（{rc}），没有要改的行；" + (
                f"上面的数字来自系统自带的启动文件和 {'、'.join(others[:3])}{' 等' if len(others) > 3 else ''}"
                f"（{rc} 以外的启动文件）。" if others else "上面的数字都来自系统自带的启动文件。"),
            f"  3. 以后加了配置再量：{me} doctor --out {short(out_dir)} --label 加配置后",
        ]
        return "\n".join(lines)
    if not todo:
        items = ["现在没有标了改法的地方，不用改任何文件。"]
        if outside:
            items.append(outside)
        items.append(f"以后装了新的命令行工具、改了 {rc} 或升级了版本管理器，再量一次："
                     f"{me} doctor --out {short(out_dir)} --label <说明>（同一个目录里的快照会排成时间线）。")
        lines += [f"  {i}. {text}" for i, text in enumerate(items, 2)]
        return "\n".join(lines)
    if not rc_todo:
        items = [f"报告里标了改法的是钩子，改的是钩子自己的配置文件，不是 {rc}：照报告里那一项的步骤做，不用备份、改或比较 {rc}。",
                 f"改完重新量钩子：{me} hooks（报告里说的那一项不再经过垫片就对了），或整个再量一次："
                 f"{me} doctor --out {short(out_dir)} --label 改后"]
        if outside:
            items.append(outside)
        lines += [f"  {i}. {text}" for i, text in enumerate(items, 2)]
        return "\n".join(lines)
    backup = f"{rc}.bak-{today}"
    lines += [
        f"  2. 动手前先备份：cp -p {rc} {backup}",
        f"  3. 按报告里的改法改 {rc}（标了「不用改」的行不要动）。",
        f"  4. 改完重新量：{me} doctor --out {short(out_dir)} --label 改后"
        "（同一个目录里的快照会排成时间线，报告里能看到改前改后）；只想快速看数字用 shell 命令。",
        f"  5. 确认行为没变：{me} compare {backup}" + ("" if rc == "~/.zshrc" else f" {rc}"),
        "     退出码 0 = 比较的这些项在两种方式下都一致（没比较的项在输出末尾列出）；1 = 只有应用起的 shell 不同（一般是有意只在终端里加载的东西）；"
        "2 = 终端里的行为变了，要回头检查或恢复备份"
        "（往 PATH 里加了目录时也是 2：只有 PATH 一项不同、且只多了你加的那个目录，就是预期的）。",
    ]
    if outside:
        lines.append("  6. " + outside)
    return "\n".join(lines)


def cmd_doctor(args):
    out_dir = args.out
    check_out_dir(out_dir)  # before anything is measured
    snap = new_snapshot(args.label)
    steps = [("shellstart", "shell_start", {}), ("shims", "shims", {}), ("hooks", "hooks", {})]
    if args.watch_secs and args.watch_secs > 0:
        steps.append(("watch", "watch", {"secs": args.watch_secs}))
    skipped, failed = [], False
    for i, (name, key, kwargs) in enumerate(steps, 1):
        title = MODULES[name][1]
        print(f"\n==== 第 {i} 步：{title}")
        try:
            mod = load(name)
            if not mod:
                print("（未安装，跳过）")
                skipped.append(f"{title}：未安装")
                continue
            section = mod.collect(**kwargs)
        except Exception as e:  # noqa: BLE001
            print("（出错，跳过：" + failure_text(e) + "）")
            skipped.append(f"{title}：出错（{failure_text(e)}）")
            failed = True  # a part that could not be measured is not the same as a part with nothing to report
            continue
        snap[key] = section
        print(mod.render_text(section))

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    snap_path = os.path.join(out_dir, f"snapshot-{stamp}.json")
    try:
        write_snapshot(snap_path, snap)
    except OutputError as e:  # what was measured is still printed below; only the file is missing
        err(str(e))
        skipped.append("这次的数据没存下来")
        failed = True
        snap_path = None

    report_path = None
    try:
        rep = load("report")
        if not snap_path:
            skipped.append("HTML 报告：没生成（这次的数据没存下来）")
        elif not rep:
            skipped.append("HTML 报告：未安装")
        else:
            paths = sorted(glob.glob(os.path.join(out_dir, "snapshot-*.json")))  # names sort by time -> a timeline
            snaps = load_snapshots(paths)
            html = rep.render(snaps, title=None)
            report_path = os.path.join(out_dir, "report.html")
            write_file(report_path, html)
    except Exception as e:  # noqa: BLE001
        skipped.append(f"HTML 报告：出错（{failure_text(e)}）")
        # a report that could not be drawn is not a failed measurement; one that could not be written, or a broken
        # module, is an error
        failed = failed or isinstance(e, (ModuleBroken, OutputError))
        report_path = None

    print("\n==== 结论")
    print(conclusion(snap))
    if snap_path:
        print(f"这次的数据：{short(snap_path)}")
    if report_path:
        print(f"报告：{short(report_path)}")
        show_report(report_path, args.no_open)
    if skipped:
        print("跳过了：" + "；".join(skipped) + ("。出错的那几部分没有结论，不等于没问题。" if failed else ""))
    print()
    ss = snap.get("shell_start") or {}
    print(next_steps(out_dir, report_path, ss.get("rc") or "~/.zshrc", ss.get("rc_found", True) is not False,
                     todo=has_todo(snap) or bool(stuck_modes(ss)), outside=outside_text(ss),
                     others=other_user_files(ss), rc_todo=bool(stuck_modes(ss)) or rc_edit_called_for(snap)))
    return EXIT_FAILED if stuck_modes(ss) or failed else EXIT_OK


# ---------------------------------------------------------------- arguments


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        err(f"参数不对：{message}")
        sys.exit(EXIT_USAGE)


def positive_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("要一个正整数") from None
    if value <= 0:
        raise argparse.ArgumentTypeError("要一个正整数")
    return value


def non_negative_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("要一个不小于 0 的整数") from None
    if value < 0:
        raise argparse.ArgumentTypeError("要一个不小于 0 的整数")
    return value


NO_OPEN_HELP = f"写完报告后不用默认浏览器打开它（环境变量 {NO_OPEN_ENV}=1 也一样）"


def build_parser():
    p = Parser(prog="spawn_audit.py", description="找出哪些配置让这台 Mac 频繁启动新进程（每个新进程安全软件都要检查一次），并验证改前改后行为一致。",
               epilog="退出码：0 正常；compare 另有 1 = 只有没有终端的 shell 不同、2 = 终端窗口里也不同；"
                      "3 = 这一部分没安装；4 = 没做完（超时、文件读不了、输出写不出去等）；64 = 参数不对；"
                      "130 = 被 Ctrl-C 中断；143 / 129 = 被 SIGTERM / SIGHUP 终止。")
    sub = p.add_subparsers(dest="command", metavar="命令")
    sub.required = True

    s = sub.add_parser("shell", help="开一个 shell 时连带启动了多少程序，分别来自配置文件的哪一行")
    s.add_argument("--rc", metavar="FILE", help="改测另一份配置（比如备份），代替 ~/.zshrc；其余启动文件照常")
    s.add_argument("--label", metavar="TEXT", help="这次测量的名字（写进 JSON，报告里显示）")
    s.add_argument("--json", metavar="FILE", help="把结果另存为快照 JSON")
    s.set_defaults(func=cmd_shell)

    s = sub.add_parser("compare", help="两份配置启动后的最终状态逐项对比（退出码 0 = 比较过的项一致）")
    s.add_argument("old_rc", metavar="OLD_RC", help="旧配置（比如改之前的备份）")
    s.add_argument("new_rc", metavar="NEW_RC", nargs="?", help="新配置，默认是现在的 ~/.zshrc")
    s.set_defaults(func=cmd_compare)

    s = sub.add_parser("shims", help="python3 这类命令经过版本管理器的垫片脚本时，每调一次要启动多少程序")
    s.add_argument("--json", metavar="FILE", help="把结果另存为快照 JSON")
    s.set_defaults(func=cmd_shims)

    s = sub.add_parser("hooks", help="Claude Code 钩子每次触发要启动多少程序（只读配置，不执行钩子）")
    s.add_argument("--json", metavar="FILE", help="把结果另存为快照 JSON")
    s.set_defaults(func=cmd_hooks)

    s = sub.add_parser("watch", help="观察一段时间，看后台哪些程序在频繁启动新进程")
    s.add_argument("--secs", type=positive_int, required=True, metavar="N", help="观察多少秒")
    s.add_argument("--root", type=positive_int, metavar="PID", help="只看这个进程和它的子孙")
    s.add_argument("--json", metavar="FILE", help="把结果另存为快照 JSON")
    s.set_defaults(func=cmd_watch)

    s = sub.add_parser("doctor", help="全套检查：测量、存快照、生成报告、告诉你下一步")
    s.add_argument("--out", metavar="DIR", default=DEFAULT_OUT, help=f"快照和报告放在哪个目录（默认 {DEFAULT_OUT}）")
    s.add_argument("--label", metavar="TEXT", help="这次测量的名字（比如「改前」「改后」）")
    s.add_argument("--watch-secs", type=non_negative_int, default=0, metavar="N", help="顺便观察后台 N 秒（默认 0 = 不看）")
    s.add_argument("--no-open", action="store_true", help=NO_OPEN_HELP)
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("lines", help="看配置文件的某几行（赋值的值和长串会被遮住，不会显示密钥）")
    s.add_argument("file", metavar="FILE", help="配置文件，比如 ~/.zshrc")
    s.add_argument("first", metavar="首行", type=positive_int, help="从第几行开始")
    s.add_argument("last", metavar="末行", type=positive_int, nargs="?", help=f"到第几行（不写就只看一行；一次最多 {MAX_LINES} 行）")
    s.set_defaults(func=cmd_lines)

    s = sub.add_parser("report", help="把几份快照按给出的顺序排成时间线，生成一个 HTML 文件")
    s.add_argument("snapshots", metavar="A.json", nargs="+", help="快照文件")
    s.add_argument("-o", dest="output", metavar="report.html", required=True, help="输出的 HTML 文件")
    s.add_argument("--title", metavar="T", help="报告标题")
    s.add_argument("--no-open", action="store_true", help=NO_OPEN_HELP)
    s.set_defaults(func=cmd_report)
    return p


PATH_ARGS = ("out", "json", "output", "rc", "old_rc", "new_rc", "file")


class Terminated(KeyboardInterrupt):
    """Raised by the SIGTERM / SIGHUP handler. A KeyboardInterrupt, so every place that cleans up after Ctrl-C (the
    measured shells' sessions, the temporary directories) cleans up after it too."""

    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


TERMINATING = (signal.SIGTERM, signal.SIGHUP)


def _terminate(signum, frame):
    for sig in TERMINATING:
        signal.signal(sig, signal.SIG_IGN)  # a second signal must not cut the clean-up short
    raise Terminated(signum)


def main(argv=None):
    args = build_parser().parse_args(argv)
    for name in PATH_ARGS:  # a quoted "~/x" reaches us unexpanded; never create a directory literally named "~"
        if getattr(args, name, None):
            setattr(args, name, os.path.expanduser(getattr(args, name)))
    if getattr(args, "snapshots", None):
        args.snapshots = [os.path.expanduser(p) for p in args.snapshots]
    saved = {}
    if threading.current_thread() is threading.main_thread():  # signal handlers can only be set there
        saved = {sig: signal.signal(sig, _terminate) for sig in TERMINATING}
    try:
        return args.func(args)
    except ModuleBroken as e:
        err(f"「{MODULES[e.name][1]}」这一项出错了，这条命令现在用不了：{e}")
        return EXIT_FAILED
    except OutputError as e:  # a measurement that cannot be saved; what was measured is on the screen
        err(str(e))
        return EXIT_FAILED
    except KeyboardInterrupt as e:
        ss = sys.modules.get("sa.shellstart")
        if ss is not None:
            ss.kill_all()  # the measured shells run in their own sessions: Ctrl-C does not reach them
        if isinstance(e, Terminated):
            err(f"已中断（收到 {signal.Signals(e.signum).name}），启动的 shell 已结束。")
            return 128 + e.signum
        err("已中断。")
        return EXIT_INTERRUPTED
    finally:
        for sig, previous in saved.items():
            signal.signal(sig, previous)


if __name__ == "__main__":
    sys.exit(main())
