import contextlib
import glob
import html
import importlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from support import private_hits  # noqa: E402
import spawn_audit  # noqa: E402
from sa import report as report_module, schema, shellstart, statecmp  # noqa: E402

SCRIPT = os.path.join(ROOT, "scripts", "spawn_audit.py")
FIX = os.path.join(ROOT, "tests", "fixtures", "cli")
HOME = os.path.expanduser("~")
MACHINE = {"os": "macOS 0", "arch": "arm64", "cores": 1, "mem_gb": 1, "zsh": "5.9"}


def section():
    with open(os.path.join(FIX, "shell_start.json"), encoding="utf-8") as fh:
        return json.load(fh)


def run(*argv, env=None):
    """The command line in this process. SPAWN_AUDIT_NO_OPEN=1 is always set, so no test that reaches doctor or report
    starts a browser; `env` is what a test of the opening itself changes on top of that."""
    out, errs = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, {spawn_audit.NO_OPEN_ENV: "1", **(env or {})}), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(errs):
        try:
            code = spawn_audit.main(list(argv))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), errs.getvalue()


@contextlib.contextmanager
def missing(*names):
    """Make `import sa.<name>` fail for the duration, as if the module were not installed."""
    saved = {n: sys.modules.get("sa." + n) for n in names}
    for n in names:
        sys.modules["sa." + n] = None
    try:
        yield
    finally:
        for n, mod in saved.items():
            if mod is None:
                sys.modules.pop("sa." + n, None)
            else:
                sys.modules["sa." + n] = mod


class FakeReport:
    calls = []
    todo_summary = staticmethod(report_module.todo_summary)  # the one counting function; not what is being faked

    @staticmethod
    def render(snapshots, title=None):
        FakeReport.calls.append([s.get("label") for s in snapshots])
        return "<!DOCTYPE html><html><body>%d</body></html>" % len(snapshots)


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sa-cli-test-")
        self.patches = [mock.patch.object(shellstart, "machine_info", return_value=dict(MACHINE))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_usage_errors_exit_64(self):
        self.assertEqual(run()[0], 64)
        self.assertEqual(run("nope")[0], 64)
        self.assertEqual(run("watch")[0], 64)  # --secs is required
        self.assertEqual(run("watch", "--secs", "0")[0], 64)
        self.assertEqual(run("doctor", "--watch-secs", "-1")[0], 64)
        self.assertEqual(run("report", "a.json")[0], 64)  # -o is required

    def test_not_installed_exit_3(self):
        for command, name in (("shims", "shims"), ("hooks", "hooks"), ("shell", "shellstart"), ("compare x", "statecmp")):
            with self.subTest(command=command), missing(name):
                code, _, errs = run(*command.split())
                self.assertEqual(code, 3)
                self.assertIn("还没有安装", errs)
        with missing("watch"):
            self.assertEqual(run("watch", "--secs", "1")[0], 3)
        with missing("report"):
            self.assertEqual(run("report", "a.json", "-o", os.path.join(self.tmp, "r.html"))[0], 3)

    def broken(self, name, error):
        """import_module that fails for sa.<name> with `error`, as a module with a mistake in it does."""
        real = importlib.import_module

        def fake(module, *a, **kw):
            if module == "sa." + name:
                raise error
            return real(module, *a, **kw)
        return mock.patch.object(spawn_audit.importlib, "import_module", side_effect=fake)

    def test_a_broken_module_is_an_error_not_a_missing_one(self):
        snap = os.path.join(self.tmp, "a.json")
        with open(snap, "w", encoding="utf-8") as fh:
            json.dump({"schema": 1, "tool_version": "0", "created_at": "x", "label": "一", "machine": MACHINE}, fh)
        for error in (SyntaxError("invalid syntax"), ModuleNotFoundError("No module named 'elsewhere'", name="elsewhere"),
                      ImportError("cannot import name 'x'")):
            with self.subTest(error=type(error).__name__), self.broken("report", error):
                code, _, errs = run("report", snap, "-o", os.path.join(self.tmp, "r.html"))
            self.assertEqual(code, 4)
            self.assertIn("出错", errs)
            self.assertIn(type(error).__name__, errs)
            self.assertNotIn("还没有安装", errs)

    def test_doctor_counts_a_broken_module_as_a_failed_part(self):
        for name in ("report", "shims"):
            with self.subTest(module=name), \
                    mock.patch.object(shellstart, "collect", return_value=section()), \
                    self.broken(name, SyntaxError("invalid syntax")), \
                    missing(*[n for n in ("shims", "hooks") if n != name]):
                code, out, errs = run("doctor", "--out", os.path.join(self.tmp, "o-" + name), "--label", "现在")
            self.assertEqual(code, 4, out + errs)
            self.assertIn("出错", out)
            self.assertIn("出错的那几部分没有结论，不等于没问题", out)
            self.assertNotIn(spawn_audit.MODULES[name][1] + "：未安装", out)
            self.assertIn(spawn_audit.MODULES[name][1] + "：出错（SyntaxError", out)
            self.assertEqual(len(glob.glob(os.path.join(self.tmp, "o-" + name, "snapshot-*.json"))), 1)  # still written

    def test_shell_prints_and_writes_snapshot(self):
        path = os.path.join(self.tmp, "sub", "s.json")
        with mock.patch.object(shellstart, "collect", return_value=section()) as collect:
            code, out, _ = run("shell", "--rc", "~/.zshrc.bak", "--label", "改前", "--json", path)
        self.assertEqual(code, 0)
        collect.assert_called_once_with(rc=os.path.expanduser("~/.zshrc.bak"))  # ~ is expanded once, in main()
        self.assertIn("应用起的 shell", out)
        with open(path, encoding="utf-8") as fh:
            snap = json.load(fh)
        self.assertEqual(schema.validate(snap), [])
        self.assertEqual(snap["label"], "改前")
        self.assertEqual(snap["shell_start"], section())
        self.assertNotIn(HOME, out)

    # fixture -> what the first screen of the report and the terminal conclusion both say about the to-do list
    TODO_SAYS = {
        "clean": ["没有需要改的"], "hooks-many": ["没有需要改的"], "watch-multi": ["没有需要改的"],
        "minimal": ["有 1 种改法，涉及 1 处", "另有 1 个进程没认出原因"],
        "timeline-1": ["有 5 种改法，涉及 7 处"], "timeline-2": ["有 3 种改法，涉及 5 处"],
        "timeline-3": ["有 2 种改法，涉及 4 处"], "timeline-4": ["有 1 种改法，涉及 1 处"],
        "unknown": ["没有已知需要改的，8 个进程没认出原因"],
    }

    def test_terminal_conclusion_and_report_first_screen_count_the_same(self):
        for name, says in self.TODO_SAYS.items():
            with open(os.path.join(ROOT, "tests", "fixtures", "report", name + ".json"), encoding="utf-8") as fh:
                snap = json.load(fh)
            hero = re.search(r'<section class="hero".*?</section>', report_module.render([snap]), re.S).group(0)
            hero = re.sub(r"<[^>]+>", " ", hero)
            for text in says:
                with self.subTest(fixture=name, says=text):
                    self.assertIn(text, spawn_audit.conclusion(snap))
                    self.assertIn(text, hero)

    def test_a_line_outside_the_rc_is_not_a_to_do_on_either_side(self):
        snap = {"schema": 1, "shell_start": self.outside_section(), "machine": MACHINE}
        for m in snap["shell_start"]["modes"]:
            m["by_line"][0]["recipe"] = "pyenv-init-static"  # even a snapshot that still carries one
        self.assertEqual(report_module.todo_summary(snap)["recipes"], [])
        self.assertNotIn("种改法", spawn_audit.conclusion(snap))
        self.assertFalse(spawn_audit.has_todo(snap))

    def read_only_dir(self):
        path = os.path.join(self.tmp, "ro")
        os.makedirs(path)
        os.chmod(path, 0o555)
        self.addCleanup(lambda: os.path.exists(path) and os.chmod(path, 0o755))  # so tearDown can remove it
        return path

    def assert_clean_output_error(self, errs):
        self.assertNotIn("Traceback", errs)
        self.assertIn("写不了", errs)
        self.assertNotIn(self.tmp, errs)  # the home directory (here: the temporary one) is written as ~
        self.assertIn("~", errs)

    def test_a_report_output_that_cannot_be_written_is_a_usage_error(self):
        snap = os.path.join(self.tmp, "a.json")
        with open(snap, "w", encoding="utf-8") as fh:
            json.dump({"schema": 1, "tool_version": "0", "created_at": "x", "label": "一", "machine": MACHINE}, fh)
        ro = self.read_only_dir()
        with mock.patch.dict(sys.modules, {"sa.report": FakeReport}), mock.patch.object(spawn_audit, "HOME", self.tmp):
            for output in (self.tmp, os.path.join(ro, "r.html"), os.path.join(snap, "r.html")):  # a dir, read-only, under a file
                with self.subTest(output=os.path.relpath(output, self.tmp)):
                    code, _, errs = run("report", snap, "-o", output)
                    self.assertEqual(code, 64)
                    self.assert_clean_output_error(errs)

    def test_a_snapshot_that_cannot_be_written_is_exit_4(self):
        ro = self.read_only_dir()
        with mock.patch.object(shellstart, "collect", return_value=section()), mock.patch.object(spawn_audit, "HOME", self.tmp):
            code, out, errs = run("shell", "--json", os.path.join(ro, "sub", "s.json"))
        self.assertEqual(code, 4)
        self.assert_clean_output_error(errs)
        self.assertIn("应用起的 shell", out)  # what was measured is still on the screen

    def test_doctor_checks_the_output_directory_before_measuring(self):
        ro = self.read_only_dir()
        with mock.patch.object(shellstart, "collect", return_value=section()) as collect, \
                mock.patch.object(spawn_audit, "HOME", self.tmp):
            for out_dir in (os.path.join(ro, "out"), ro):
                with self.subTest(out=os.path.relpath(out_dir, self.tmp)):
                    code, out, errs = run("doctor", "--out", out_dir)
                    self.assertEqual(code, 4)
                    self.assert_clean_output_error(errs)
                    self.assertNotIn("==== 第 1 步", out)
            collect.assert_not_called()

    def test_doctor_whose_snapshot_cannot_be_written_still_says_what_it_measured(self):
        boom = spawn_audit.OutputError(os.path.join(self.tmp, "o", "snapshot-x.json"), "No space left on device")
        with mock.patch.object(shellstart, "collect", return_value=section()), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}), \
                mock.patch.object(spawn_audit, "write_snapshot", side_effect=boom), mock.patch.object(spawn_audit, "HOME", self.tmp):
            code, out, errs = run("doctor", "--out", os.path.join(self.tmp, "o"))
        self.assertEqual(code, 4)
        self.assertIn("==== 结论", out)
        self.assertIn("应用起的（没有终端）每次连带启动 5 个程序", out)
        self.assertIn("写不了", errs + out)
        self.assertNotIn("Traceback", errs)

    def test_shell_missing_rc_exit_4(self):
        code, _, errs = run("shell", "--rc", "/nonexistent/rc")
        self.assertEqual(code, 4)
        self.assertIn("找不到", errs)

    def test_compare_exit_code_passthrough(self):
        for code in (0, 1, 2, 4):
            result = {"old": "a", "new": "b", "modes": [], "exit_code": code}
            with self.subTest(code=code), mock.patch.object(statecmp, "compare", return_value=result) as compare:
                self.assertEqual(run("compare", "old", "new")[0], code)
                compare.assert_called_once_with("old", "new")
        with mock.patch.object(statecmp, "compare", return_value={"old": "a", "new": "b", "modes": [], "exit_code": 0}) as c:
            run("compare", "old")
            c.assert_called_once_with("old", None)

    def test_compare_missing_file_exit_4(self):
        self.assertEqual(run("compare", "/nonexistent/old")[0], 4)

    def test_module_error_exit_4(self):
        with mock.patch.object(shellstart, "collect", side_effect=RuntimeError(HOME + "/x broke")):
            code, out, errs = run("shell")
        self.assertEqual(code, 4)
        self.assertNotIn(HOME, errs)
        self.assertIn("~/x broke", errs)

    def test_watch_passes_secs_and_root(self):
        fake = mock.Mock()
        fake.collect.return_value = {"secs": 1, "total_new": 0, "seen": 0, "by_parent": []}
        fake.render_text.return_value = "后台"
        with mock.patch.object(spawn_audit, "load", return_value=fake):
            self.assertEqual(run("watch", "--secs", "5", "--root", "123")[0], 0)
            fake.collect.assert_called_with(secs=5, root=123)
            self.assertEqual(run("watch", "--secs", "5")[0], 0)
            fake.collect.assert_called_with(secs=5)

    def test_doctor_with_missing_modules(self):
        out_dir = os.path.join(self.tmp, "out")
        os.makedirs(out_dir)
        older = {"schema": 1, "tool_version": "0.1.0", "created_at": "2000-01-01T00:00:00+08:00", "label": "很早以前",
                 "machine": MACHINE}
        with open(os.path.join(out_dir, "snapshot-20000101-000000.json"), "w", encoding="utf-8") as fh:
            json.dump(older, fh)
        FakeReport.calls = []
        with mock.patch.object(shellstart, "collect", return_value=section()), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, _ = run("doctor", "--out", out_dir, "--label", "现在")
        self.assertEqual(code, 0)
        snaps = sorted(glob.glob(os.path.join(out_dir, "snapshot-*.json")))
        self.assertEqual(len(snaps), 2)
        with open(snaps[-1], encoding="utf-8") as fh:
            snap = json.load(fh)
        self.assertEqual(schema.validate(snap), [])
        self.assertIn("shell_start", snap)
        self.assertNotIn("shims", snap)
        self.assertEqual(FakeReport.calls, [["很早以前", "现在"]])  # file names sort by time -> timeline
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "report.html")))
        self.assertIn("跳过了：", out)
        self.assertIn("未安装", out)
        self.assertIn("应用起的（没有终端）每次连带启动 5 个程序，终端窗口里的每次 11 个", out)
        # nothing in this snapshot carries a recipe: nobody is told to back up and edit a file
        self.assertIn("现在没有标了改法的地方，不用改任何文件", out)
        self.assertNotIn("cp -p", out)
        self.assertNotIn("后台哪些程序", out)  # --watch-secs 0: no watch step
        self.assertNotIn(HOME, out)

    def test_doctor_with_something_to_change_says_how(self):
        sec = section()
        sec["modes"][0]["by_line"][0].update(cause="nvm-auto-use", recipe="nvm-no-use")
        with mock.patch.object(shellstart, "collect", return_value=sec), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "todo"), "--label", "现在")
        self.assertEqual(code, 0)
        self.assertIn("cp -p ~/.zshrc ~/.zshrc.bak-", out)
        self.assertIn("compare ~/.zshrc.bak-", out)
        self.assertNotIn("不用改任何文件", out)

    def outside_section(self, also_rc_recipe=False):
        """A snapshot whose only fixable-looking line is in ~/.zprofile (a file compare does not swap)."""
        sec = section()
        for m in sec["modes"]:
            m["by_line"][0].update(file="~/.zprofile", line=2, cause="pyenv-init", recipe=None, outside_rc=True)
        if also_rc_recipe:
            sec["modes"][0]["by_line"][1].update(cause="nvm-auto-use", recipe="nvm-no-use")
        return sec

    def test_a_line_outside_the_rc_is_never_a_reason_to_edit_the_rc(self):
        with mock.patch.object(shellstart, "collect", return_value=self.outside_section()), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "o"), "--label", "现在")
        self.assertEqual(code, 0)
        self.assertNotIn("cp -p", out)  # nothing to back up, edit or compare
        self.assertNotIn("compare ~/.zshrc.bak", out)
        self.assertIn("不用改任何文件", out)
        conclusion, steps = out.split("==== 结论\n", 1)[1].split("下一步：", 1)
        for text in (conclusion, steps):
            self.assertIn("~/.zprofile:2", text)
            self.assertIn("compare 只能比较 ~/.zshrc", text)
            self.assertIn("不给改法", text)
        self.assertNotIn("种改法", conclusion)

    def test_without_the_report_module_the_next_steps_still_see_a_recipe_in_the_snapshot(self):
        # the shared count is not there (module missing or broken): "nothing to change" is not the answer then
        sec = section()
        sec["modes"][0]["by_line"][1].update(cause="nvm-auto-use", recipe="nvm-no-use")
        for gone in (lambda: missing("report"), lambda: self.broken("report", SyntaxError("invalid syntax"))):
            with mock.patch.object(shellstart, "collect", return_value=sec), missing("shims", "hooks"), gone():
                code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "o%d" % id(gone)), "--label", "现在")
            conclusion, steps = out.split("==== 结论\n", 1)[1].split("下一步：", 1)
            self.assertIn("没能统计有几种改法", conclusion)
            self.assertNotIn("现在没有标了改法的地方", steps)
            self.assertIn("动手前先备份", steps)  # the rc has a line with a recipe
            self.assertIn("compare ~/.zshrc.bak", steps)

    def test_without_the_report_module_a_snapshot_with_nothing_to_do_says_so(self):
        for gone in (lambda: missing("report"), lambda: self.broken("report", SyntaxError("invalid syntax"))):
            with mock.patch.object(shellstart, "collect", return_value=self.outside_section()), \
                    missing("shims", "hooks"), gone():
                code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "p%d" % id(gone)), "--label", "现在")
            steps = out.split("下一步：", 1)[1]
            self.assertIn("现在没有标了改法的地方", steps)  # a line outside the rc, a hook or shim without a recipe: none
            self.assertNotIn("动手前先备份", steps)

    def test_outside_lines_are_said_next_to_a_real_todo(self):
        with mock.patch.object(shellstart, "collect", return_value=self.outside_section(True)), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "o"), "--label", "现在")
        self.assertEqual(code, 0)
        self.assertIn("cp -p ~/.zshrc ~/.zshrc.bak-", out)  # the rc line with a recipe: the usual steps
        conclusion, steps = out.split("==== 结论\n", 1)[1].split("下一步：", 1)
        self.assertIn("有 1 种改法，涉及 1 处", conclusion)
        for text in (conclusion, steps):
            self.assertIn("~/.zprofile:2", text)
            self.assertIn("不给改法", text)

    def test_doctor_with_a_part_that_failed_exits_4(self):
        from sa import shims

        def boom(**_):
            raise shims.LoginPathError("没拿到登录 shell 的 PATH：超时。这一步不下结论。")

        with mock.patch.object(shellstart, "collect", return_value=section()), \
                mock.patch.object(shims, "collect", side_effect=boom), missing("hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "boom"), "--label", "现在")
        self.assertEqual(code, 4)  # a part that could not be measured is not "nothing to report"
        self.assertIn("没拿到登录 shell 的 PATH", out)
        self.assertIn("出错的那几部分没有结论，不等于没问题", out)
        self.assertEqual(len(glob.glob(os.path.join(self.tmp, "boom", "snapshot-*.json"))), 1)  # still written

    def test_doctor_watch_step(self):
        fake_watch = mock.Mock()
        fake_watch.collect.return_value = {"secs": 3, "total_new": 0, "seen": 0, "by_parent": []}
        fake_watch.render_text.return_value = "后台没有动静"
        with mock.patch.object(shellstart, "collect", return_value=section()), missing("shims", "hooks", "report"), \
                mock.patch.dict(sys.modules, {"sa.watch": fake_watch}):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "o"), "--watch-secs", "3")
        self.assertEqual(code, 0)
        fake_watch.collect.assert_called_once_with(secs=3)
        self.assertIn("后台没有动静", out)
        self.assertIn("HTML 报告：未安装", out)

    def stuck_section(self):
        sec = section()
        sec["modes"][1]["incomplete"] = True
        return sec

    def test_shell_incomplete_exit_4(self):
        path = os.path.join(self.tmp, "s.json")
        with mock.patch.object(shellstart, "collect", return_value=self.stuck_section()):
            code, out, errs = run("shell", "--json", path)
        self.assertEqual(code, 4)
        self.assertIn("没量完", out)
        self.assertIn("没量完", errs)
        with open(path, encoding="utf-8") as fh:
            self.assertIs(json.load(fh)["shell_start"]["modes"][1]["incomplete"], True)  # still written

    def test_shell_that_never_reached_the_rc_exit_4_and_says_so(self):
        sec = section()
        sec["modes"][0].update(incomplete=True, rc_not_reached=True)
        path = os.path.join(self.tmp, "s.json")
        with mock.patch.object(shellstart, "collect", return_value=sec):
            code, out, errs = run("shell", "--json", path)
        self.assertEqual(code, 4)
        self.assertIn("没有走到 .zshrc", out)
        self.assertIn("没有走到 .zshrc", errs)
        self.assertNotIn("卡住", errs)
        with mock.patch.object(shellstart, "collect", return_value=sec), missing("shims", "hooks", "report"):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "o"))
        self.assertEqual(code, 4)
        first = out.split("==== 结论\n", 1)[1].split("。", 1)[0]
        self.assertIn("没量完", first)
        self.assertIn("没有走到 .zshrc", first)

    def test_doctor_incomplete_exit_4_still_writes(self):
        out_dir = os.path.join(self.tmp, "o")
        FakeReport.calls = []
        with mock.patch.object(shellstart, "collect", return_value=self.stuck_section()), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, _ = run("doctor", "--out", out_dir)
        self.assertEqual(code, 4)
        self.assertEqual(len(glob.glob(os.path.join(out_dir, "snapshot-*.json"))), 1)
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "report.html")))
        first = out.split("==== 结论\n", 1)[1].split("。", 1)[0]
        self.assertIn("没量完", first)

    def test_next_steps_follow_the_rc_really_read(self):
        text = spawn_audit.next_steps(self.tmp, None, "~/.config/zsh/.zshrc")
        self.assertIn("cp -p ~/.config/zsh/.zshrc ~/.config/zsh/.zshrc.bak-", text)
        self.assertIn("compare ~/.config/zsh/.zshrc.bak-", text)
        self.assertNotIn("cp -p ~/.zshrc ", text)
        text = spawn_audit.next_steps(self.tmp, None, "~/.zshrc", rc_found=False)
        self.assertIn("没有找到 shell 配置文件", text)
        self.assertNotIn("cp -p", text)
        self.assertNotIn("compare", text)

    def test_doctor_without_rc(self):
        sec = section()
        sec["rc_found"] = False
        with mock.patch.object(shellstart, "collect", return_value=sec), missing("shims", "hooks", "report"):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "o"))
        self.assertEqual(code, 0)
        self.assertNotIn("cp -p", out)

    def test_without_an_rc_the_next_steps_name_the_other_user_files_the_numbers_come_from(self):
        # no .zshrc, but a .zprofile that starts processes: the numbers do not all come from the system's files
        sec = self.outside_section()
        sec["rc_found"] = False
        with mock.patch.object(shellstart, "collect", return_value=sec), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "o"), "--label", "现在")
        self.assertEqual(code, 0)
        conclusion, steps = out.split("==== 结论\n", 1)[1].split("下一步：", 1)
        self.assertIn("~/.zprofile:2", conclusion)
        self.assertIn("没有找到 shell 配置文件", steps)
        self.assertIn("~/.zprofile", steps)
        self.assertNotIn("都来自系统自带的启动文件", steps)
        self.assertNotIn("cp -p", steps)
        # nothing but the system's files measured: the old sentence is true and stays
        plain = section()
        plain["rc_found"] = False
        for m in plain["modes"]:
            m["by_line"] = [r for r in m["by_line"] if r["file"].startswith("/etc/")]
        with mock.patch.object(shellstart, "collect", return_value=plain), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            _, out, _ = run("doctor", "--out", os.path.join(self.tmp, "p"), "--label", "现在")
        self.assertIn("都来自系统自带的启动文件", out.split("下一步：", 1)[1])

    HOOK_ROW = {"event": "PreToolUse", "matcher": "Bash", "source": "~/.claude/settings.json", "script": "h.sh",
                "interpreter": "python3", "resolves_to": "/x/shim/python3", "via_shim": True, "est_procs": 12,
                "recipe": "hook-absolute-interpreter"}
    SHIM_ROW = {"cmd": "python3", "manager": "pyenv", "path": "~/.pyenv/shims/python3", "procs": 12, "ms": 300.0,
                "direct": {"path": "/x/py/bin/python3", "procs": 1, "ms": 10.0}, "resolved": None,
                "recipe": "pyenv-fast"}

    def doctor_with(self, name, rows):
        other = "shims" if name == "hooks" else "hooks"
        with mock.patch.object(shellstart, "collect", return_value=section()), \
                mock.patch.object(importlib.import_module("sa." + name), "collect", return_value=rows), \
                missing(other), mock.patch.dict(sys.modules, {"sa.report": report_module}):
            code, out, _ = run("doctor", "--out", os.path.join(self.tmp, "h-" + name), "--label", "现在")
        return out.split("==== 结论\n", 1)[1].split("下一步：", 1)

    def test_next_steps_for_a_hook_recipe_do_not_ask_for_an_rc_edit(self):
        # no line in the rc carries a recipe; a hook does, and its change is in the hook's own file: nothing to back
        # up, edit or compare in the rc
        conclusion, steps = self.doctor_with("hooks", [self.HOOK_ROW])
        self.assertIn("有 1 种改法", conclusion)
        self.assertNotIn("现在没有标了改法的地方", steps)  # there is one
        for text in ("cp -p", "compare", "按报告里的改法改 ~/.zshrc", "确认行为没变"):
            self.assertNotIn(text, steps)
        self.assertIn("钩子", steps)
        self.assertIn("hooks", steps)

    def test_next_steps_for_a_shim_recipe_still_edit_the_rc(self):
        # the shim's recipe (pyenv-fast) is a PATH line in the rc: that one does call for backup, edit and compare
        conclusion, steps = self.doctor_with("shims", [self.SHIM_ROW])
        self.assertIn("有 1 种改法", conclusion)
        for text in ("cp -p ~/.zshrc", "compare ~/.zshrc.bak"):
            self.assertIn(text, steps)

    def test_the_wording_around_compare_exit_0_claims_only_what_was_compared(self):
        steps = spawn_audit.next_steps(self.tmp, None)
        self.assertNotIn("两种方式都一致", steps)
        self.assertIn("比较的这些项", steps)
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertNotIn("完全一致", readme)
        self.assertIn("hash", readme[readme.index("| `compare OLD_RC"):].split("\n", 1)[0])
        self.assertIn("sched", readme[readme.index("| `compare OLD_RC"):].split("\n", 1)[0])

    def test_interrupt_kills_measured_shells(self):
        with mock.patch.object(shellstart, "collect", side_effect=KeyboardInterrupt), \
                mock.patch.object(shellstart, "kill_all") as kill_all:
            code, _, errs = run("shell")
        self.assertEqual(code, 130)
        kill_all.assert_called_once_with()
        self.assertIn("已中断", errs)

    def test_report(self):
        paths = []
        for i, label in enumerate(("一", "二")):
            path = os.path.join(self.tmp, f"{i}.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schema": 1, "tool_version": "0", "created_at": "x", "label": label, "machine": MACHINE}, fh)
            paths.append(path)
        FakeReport.calls = []
        out_html = os.path.join(self.tmp, "r", "report.html")
        with mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, _ = run("report", paths[1], paths[0], "-o", out_html, "--title", "T")
            self.assertEqual(code, 0)
            self.assertEqual(FakeReport.calls, [["二", "一"]])  # the order given on the command line
            self.assertTrue(os.path.isfile(out_html))
            self.assertEqual(run("report", os.path.join(self.tmp, "missing.json"), "-o", out_html)[0], 4)


class OpenReportTest(unittest.TestCase):
    """doctor and report open the report they wrote in the default browser. Nothing here starts a browser: the opening
    function is replaced, or the subprocess it calls is."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sa-open-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patch = mock.patch.object(shellstart, "machine_info", return_value=dict(MACHINE))
        patch.start()
        self.addCleanup(patch.stop)
        self.snap = os.path.join(self.tmp, "a.json")
        with open(self.snap, "w", encoding="utf-8") as fh:
            json.dump({"schema": 1, "tool_version": "0", "created_at": "x", "label": "一", "machine": MACHINE}, fh)
        self.html = os.path.join(self.tmp, "r.html")

    def report(self, *extra, env=None, snap=None):
        with mock.patch.dict(sys.modules, {"sa.report": FakeReport}), \
                mock.patch.object(spawn_audit, "open_report", return_value=None) as opened:
            result = run("report", snap or self.snap, "-o", self.html, *extra, env=env)
        return opened, result

    def doctor(self, *extra, env=None):
        out_dir = os.path.join(self.tmp, "doc")
        with mock.patch.object(shellstart, "collect", return_value=section()), missing("shims", "hooks"), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}), \
                mock.patch.object(spawn_audit, "open_report", return_value=None) as opened:
            result = run("doctor", "--out", out_dir, "--label", "现在", *extra, env=env)
        return opened, result, out_dir

    def test_report_opens_the_file_it_wrote(self):
        opened, (code, out, errs) = self.report(env={spawn_audit.NO_OPEN_ENV: ""})
        self.assertEqual(code, 0, errs)
        opened.assert_called_once_with(self.html)
        self.assertIn("已用默认浏览器打开报告", out)
        self.assertIn("报告已写入", out)

    def test_doctor_opens_the_report_it_wrote(self):
        opened, (code, out, errs), out_dir = self.doctor(env={spawn_audit.NO_OPEN_ENV: ""})
        self.assertEqual(code, 0, out + errs)
        opened.assert_called_once_with(os.path.join(out_dir, "report.html"))
        self.assertIn("已用默认浏览器打开报告", out)
        self.assertIn("报告：", out)

    def test_no_open_flag_opens_nothing_and_still_prints_the_path(self):
        opened, (code, out, _) = self.report("--no-open", env={spawn_audit.NO_OPEN_ENV: ""})
        self.assertEqual(code, 0)
        opened.assert_not_called()
        self.assertIn("报告已写入", out)
        self.assertNotIn("浏览器", out)
        opened, (code, out, _), _ = self.doctor("--no-open", env={spawn_audit.NO_OPEN_ENV: ""})
        self.assertEqual(code, 0)
        opened.assert_not_called()
        self.assertIn("报告：", out)
        self.assertNotIn("已用默认浏览器", out)

    def test_environment_variable_opens_nothing(self):
        for value in ("1", "true"):
            with self.subTest(value=value):
                opened, (code, out, _) = self.report(env={spawn_audit.NO_OPEN_ENV: value})
                self.assertEqual(code, 0)
                opened.assert_not_called()
                self.assertIn("报告已写入", out)
                opened, (code, out, _), _ = self.doctor(env={spawn_audit.NO_OPEN_ENV: value})
                self.assertEqual(code, 0)
                opened.assert_not_called()
                self.assertIn("报告：", out)
        opened, (code, _, _) = self.report(env={spawn_audit.NO_OPEN_ENV: "0"})  # "0" is not a request to keep it shut
        opened.assert_called_once_with(self.html)

    def test_nothing_is_opened_when_no_report_was_written(self):
        # report: a snapshot that cannot be read, -o that is a directory, a report module that is missing or broken
        opened, (code, _, _) = self.report(env={spawn_audit.NO_OPEN_ENV: ""}, snap=os.path.join(self.tmp, "none.json"))
        self.assertEqual(code, 4)
        opened.assert_not_called()
        with mock.patch.object(spawn_audit, "open_report") as opened:
            self.assertEqual(run("report", self.snap, "-o", self.tmp, env={spawn_audit.NO_OPEN_ENV: ""})[0], 64)
            with missing("report"):
                self.assertEqual(run("report", self.snap, "-o", self.html, env={spawn_audit.NO_OPEN_ENV: ""})[0], 3)
        opened.assert_not_called()
        # doctor: the report module is missing or broken, or the snapshot could not be written
        out_dir = os.path.join(self.tmp, "doc2")
        boom = spawn_audit.OutputError(os.path.join(out_dir, "snapshot-x.json"), "No space left on device")
        for name, gone in (("missing", missing("report")), ("write-failed", mock.patch.object(spawn_audit, "write_snapshot", side_effect=boom))):
            with self.subTest(case=name), mock.patch.object(shellstart, "collect", return_value=section()), \
                    missing("shims", "hooks"), gone, mock.patch.object(spawn_audit, "open_report") as opened:
                run("doctor", "--out", out_dir, env={spawn_audit.NO_OPEN_ENV: ""})
            opened.assert_not_called()
        with mock.patch.object(shellstart, "collect", return_value=section()), missing("shims", "hooks"), \
                mock.patch.object(spawn_audit, "open_report") as opened, \
                mock.patch.object(FakeReport, "render", side_effect=ValueError("boom")), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            run("doctor", "--out", out_dir, env={spawn_audit.NO_OPEN_ENV: ""})
        opened.assert_not_called()

    def test_a_failed_opening_does_not_change_the_exit_code(self):
        env = {spawn_audit.NO_OPEN_ENV: ""}
        with mock.patch.dict(sys.modules, {"sa.report": FakeReport}), \
                mock.patch.object(spawn_audit, "open_report", return_value="open 退出码 1"):
            code, out, errs = run("report", self.snap, "-o", self.html, env=env)
        self.assertEqual(code, 0)
        self.assertIn("没能自动打开报告", errs)
        self.assertIn("open 退出码 1", errs)
        self.assertIn(os.path.basename(self.html), errs)
        self.assertEqual(len(errs.strip().splitlines()), 1)
        self.assertNotIn("已用默认浏览器", out)
        failing = mock.patch.object(spawn_audit, "open_report", return_value="OSError: no open")
        with mock.patch.object(shellstart, "collect", return_value=section()), missing("shims", "hooks"), failing, \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            code, out, errs = run("doctor", "--out", os.path.join(self.tmp, "d3"), "--label", "现在", env=env)
        with mock.patch.object(shellstart, "collect", return_value=section()), missing("shims", "hooks"), \
                mock.patch.object(spawn_audit, "open_report", return_value=None), \
                mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            same, _, _ = run("doctor", "--out", os.path.join(self.tmp, "d4"), "--label", "现在", env=env)
        self.assertEqual(code, same)
        self.assertIn("没能自动打开报告", errs)
        self.assertNotIn("已用默认浏览器", out)

    def test_open_report_runs_open_with_the_absolute_path_and_reports_failures(self):
        rel = os.path.relpath(self.html)
        with mock.patch.object(spawn_audit.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as called:
            self.assertIsNone(spawn_audit.open_report(rel))
        self.assertEqual(called.call_args[0][0], ["/usr/bin/open", os.path.abspath(rel)])
        self.assertNotIn("shell", called.call_args[1])
        with mock.patch.object(spawn_audit.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            self.assertIn("退出码 1", spawn_audit.open_report(self.html))
        for error in (FileNotFoundError(2, "No such file or directory"), subprocess.TimeoutExpired("open", 15)):
            with self.subTest(error=type(error).__name__), mock.patch.object(spawn_audit.subprocess, "run", side_effect=error):
                self.assertIn(type(error).__name__, spawn_audit.open_report(self.html))

    def test_show_report_through_the_real_function_with_a_fake_subprocess(self):
        err_out = io.StringIO()
        with mock.patch.dict(os.environ, {spawn_audit.NO_OPEN_ENV: ""}), \
                mock.patch.object(spawn_audit.subprocess, "run", side_effect=FileNotFoundError(2, "No such file")), \
                contextlib.redirect_stderr(err_out):
            spawn_audit.show_report(self.html, False)
        self.assertIn("没能自动打开报告", err_out.getvalue())
        self.assertIn("r.html", err_out.getvalue())


class CliLiveTest(unittest.TestCase):
    """Runs the real command (real shells) on this machine."""

    def call(self, *args):
        env = dict(os.environ, **{spawn_audit.NO_OPEN_ENV: "1"})  # no browser, whatever command a test adds
        return subprocess.run([SCRIPT, *args], capture_output=True, text=True, timeout=600, cwd=ROOT, env=env)

    def test_entry_point(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            self.assertEqual(fh.readline().strip(), "#!/usr/bin/python3")
        self.assertTrue(os.access(SCRIPT, os.X_OK))

    def test_shell_json(self):
        tmp = tempfile.mkdtemp(prefix="sa-cli-live-")
        try:
            path = os.path.join(tmp, "s.json")
            p = self.call("shell", "--json", path)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertEqual(schema.validate(json.loads(text)), [])
            self.assertEqual(private_hits(p.stdout + text), [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_compare_self(self):
        if not os.path.isfile(os.path.join(HOME, ".zshrc")):
            self.skipTest("no ~/.zshrc")
        p = self.call("compare", "~/.zshrc".replace("~", HOME), os.path.join(HOME, ".zshrc"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("退出码 0", p.stdout)



class SignalCleanupTest(unittest.TestCase):
    """SIGTERM and SIGHUP (a closed terminal, a tool that gave up waiting) are handled like Ctrl-C: the measured shell,
    everything it started and the temporary directory are gone, and the exit code is 128 + the signal number.
    Real shells, but the home directory is a temporary one."""

    HANG = "/bin/sleep 60 &\nprint -r -- $! $$ >> %s\nwait\n"

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sa-signal-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home, self.scratch = os.path.join(self.tmp, "home"), os.path.join(self.tmp, "tmp")
        os.makedirs(self.home)
        os.makedirs(self.scratch)
        self.pids = os.path.join(self.tmp, "pids")
        self.rc = os.path.join(self.home, "hang.zsh")
        with open(self.rc, "w") as fh:
            fh.write(self.HANG % self.pids)

    def recorded(self):
        try:
            with open(self.pids) as fh:
                return [int(x) for x in fh.read().split()]
        except OSError:
            return []

    def signalled(self, argv, signum):
        env = dict(os.environ, HOME=self.home, TMPDIR=self.scratch, **{spawn_audit.NO_OPEN_ENV: "1"})
        child = subprocess.Popen([sys.executable, SCRIPT, *argv], env=env, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.PIPE, universal_newlines=True)
        try:
            deadline = time.monotonic() + 30
            while len(self.recorded()) < 2 and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertGreaterEqual(len(self.recorded()), 2, "the measured shell never started")
            self.assertTrue(os.listdir(self.scratch))  # the wrapper directory exists while the shell runs
            child.send_signal(signum)
            _, errs = child.communicate(timeout=30)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
        return child.returncode, errs

    def assert_cleaned_up(self):
        pids = self.recorded()
        deadline = time.monotonic() + 3.0
        while any(self.alive(p) for p in pids) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual([p for p in pids if self.alive(p)], [])
        self.assertEqual(os.listdir(self.scratch), [])

    @staticmethod
    def alive(pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def test_sigterm_and_sighup(self):
        for argv, signum, code in ((["shell", "--rc", self.rc], signal.SIGTERM, 143),
                                   (["compare", self.rc, self.rc], signal.SIGHUP, 129),
                                   (["shell", "--rc", self.rc], signal.SIGHUP, 129),
                                   (["compare", self.rc, self.rc], signal.SIGTERM, 143)):
            with self.subTest(command=argv[0], signal=signum.name):
                if os.path.exists(self.pids):
                    os.remove(self.pids)
                got, errs = self.signalled(argv, signum)
                self.assertEqual(got, code, errs)
                self.assertIn("已中断", errs)
                self.assert_cleaned_up()


class LinesCommandTest(unittest.TestCase):
    """`lines` shows a config file a few lines at a time with values hidden."""

    def run_cli(self, *argv):
        """The command line, in this process (a Python start per case is what made these tests slow)."""
        code, out, errs = run(*argv)
        return subprocess.CompletedProcess(argv, code, out, errs)

    def test_masks_values_and_numbers_lines(self):
        with tempfile.TemporaryDirectory() as d:
            rc = os.path.join(d, "zshrc.bak-test")
            with open(rc, "w", encoding="utf-8") as f:
                f.write("# note\nexport FOO_API_KEY=abc123secretvalue\neval \"$(starship init zsh)\"\n")
            r = self.run_cli("lines", rc, "2", "3")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("abc123secretvalue", r.stdout)
        self.assertIn("FOO_API_KEY=", r.stdout)
        self.assertIn("starship init zsh", r.stdout)
        self.assertEqual([line.split()[0] for line in r.stdout.splitlines()], ["2", "3"])

    def test_refuses_a_whole_file(self):
        with tempfile.TemporaryDirectory() as d:
            rc = os.path.join(d, ".zshrc")
            open(rc, "w").close()
            self.assertEqual(self.run_cli("lines", rc, "1", "500").returncode, 64)

    def test_missing_file(self):
        self.assertEqual(self.run_cli("lines", "/nonexistent/.zshrc", "1").returncode, 4)

    def test_key_files_and_non_shell_files_are_refused_before_they_are_opened(self):
        marker = "SYNTHETIC-CONTENT-9f3a"
        with tempfile.TemporaryDirectory() as d:
            names = [".env", ".env.local", "id_rsa", "credentials.json", "secrets.yaml", "server.pem", ".npmrc",
                     ".npm_token", "settings.json", "notes.txt", "rc"]
            for name in names:
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(marker + "\n")
            os.symlink(os.path.join(d, ".npm_token"), os.path.join(d, "innocent.zsh"))  # a link to a key file
            for name in names + ["innocent.zsh"]:
                r = self.run_cli("lines", os.path.join(d, name), "1")
                self.assertEqual(r.returncode, 64, name)
                self.assertNotIn(marker, r.stdout + r.stderr, name)
            for name in (".zshrc.bak-20260101-x", "aliases.zsh", ".zprofile", "plugin.bash"):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write("setopt autocd\n")
                self.assertEqual(self.run_cli("lines", os.path.join(d, name), "1").returncode, 0, name)

    def test_a_link_with_a_shell_name_to_a_file_that_is_not_one_is_refused(self):
        marker = "SYNTHETIC-CONTENT-4c1e"
        with tempfile.TemporaryDirectory() as d:
            for target in ("settings.json", "notes.txt"):
                with open(os.path.join(d, target), "w", encoding="utf-8") as f:
                    f.write('{"k": "%s"}\n' % marker)
                os.symlink(os.path.join(d, target), os.path.join(d, target + ".zsh"))
                os.symlink(os.path.join(d, target), os.path.join(d, ".zshrc-" + target))
                for link in (target + ".zsh", ".zshrc-" + target):
                    r = self.run_cli("lines", os.path.join(d, link), "1")
                    self.assertEqual(r.returncode, 64, link)
                    self.assertNotIn(marker, r.stdout + r.stderr, link)
            # a dotfiles setup: ~/.zshrc is a link to a file that is itself a start-up file (named with or without the dot)
            for target in ("zshrc", ".zshrc", "aliases.zsh"):
                with open(os.path.join(d, target), "w", encoding="utf-8") as f:
                    f.write("setopt autocd\n")
                os.symlink(os.path.join(d, target), os.path.join(d, "link-" + target + ".zsh"))
                self.assertEqual(self.run_cli("lines", os.path.join(d, "link-" + target + ".zsh"), "1").returncode, 0, target)

    def test_a_start_up_file_name_is_taken_whatever_it_points_to(self):
        """zsh reads ~/.zshrc itself, so a link with that name is a start-up file even when the dotfiles repository calls
        the real file something else. Any other name has to be a shell file on both ends."""
        with tempfile.TemporaryDirectory() as d:
            for target in ("dot_zshrc", "config", "zsh-config.txt"):
                with open(os.path.join(d, target), "w", encoding="utf-8") as f:
                    f.write("setopt autocd\n")
                for name in (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout"):
                    link = os.path.join(d, name)
                    os.symlink(os.path.join(d, target), link)
                    self.assertEqual(self.run_cli("lines", link, "1").returncode, 0, (name, target))
                    os.unlink(link)
            with open(os.path.join(d, "settings.json"), "w", encoding="utf-8") as f:
                f.write('{"k": "FIXTURE_VALUE"}\n')
            os.symlink(os.path.join(d, "settings.json"), os.path.join(d, "innocent.zsh"))
            r = self.run_cli("lines", os.path.join(d, "innocent.zsh"), "1")  # another name: both ends must be shell files
            self.assertEqual(r.returncode, 64)
            self.assertNotIn("FIXTURE_VALUE", r.stdout + r.stderr)

    def test_a_start_up_file_name_does_not_open_a_secret_file(self):
        with tempfile.TemporaryDirectory() as d:
            for target in ("credentials.json", "id_rsa", "notes.pem", "api_token.txt", ".env.production"):
                with open(os.path.join(d, target), "w", encoding="utf-8") as f:
                    f.write("FIXTURE_SECRET=1\n")
                link = os.path.join(d, ".zshrc")
                os.symlink(os.path.join(d, target), link)
                r = self.run_cli("lines", link, "1")
                self.assertEqual(r.returncode, 64, target)
                self.assertNotIn("FIXTURE_SECRET", r.stdout + r.stderr, target)
                os.unlink(link)

    def test_is_shell_file_checks_both_names(self):
        from sa import secretfiles
        with tempfile.TemporaryDirectory() as d:
            os.symlink(os.path.join(d, "settings.json"), os.path.join(d, "innocent.zsh"))
            self.assertFalse(secretfiles.is_shell_file(os.path.join(d, "innocent.zsh")))  # dangling or not
            self.assertTrue(secretfiles.is_shell_file(os.path.join(d, "plain.zsh")))  # a file that does not exist yet
            self.assertFalse(secretfiles.is_shell_file(os.path.join(d, "settings.json")))
            os.symlink(os.path.join(d, "dot_zshrc"), os.path.join(d, ".zshrc"))
            self.assertTrue(secretfiles.is_shell_file(os.path.join(d, ".zshrc")))  # zsh reads that name itself
            os.symlink(os.path.join(d, "dot_zshrc"), os.path.join(d, ".zshrc.bak-1"))
            self.assertFalse(secretfiles.is_shell_file(os.path.join(d, ".zshrc.bak-1")))  # a backup link: the target has to look like one
            os.symlink(os.path.join(d, "api_token.txt"), os.path.join(d, ".zlogin"))
            self.assertFalse(secretfiles.is_shell_file(os.path.join(d, ".zlogin")))


def report_fixture(name):
    with open(os.path.join(ROOT, "tests", "fixtures", "report", name + ".json"), encoding="utf-8") as fh:
        return json.load(fh)


def visible_text(page):
    """A report page without tags, scripts and styles, entities decoded (roughly what a reader sees)."""
    page = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.S)
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", page)))


class SkillContractTest(unittest.TestCase):
    """SKILL.md sends the agent looking for exact phrases in the tool's output ("if the output says X, do Y"). This is
    the list of those phrases and the outputs that must contain them: change the wording of one and the agent's steps
    quietly stop working. Keep it in step with SKILL.md both ways: when a quoted phrase in SKILL.md changes, change it
    here too (and the other way round). SKILL.md itself is not parsed; this table is written by hand."""

    @classmethod
    def setUpClass(cls):
        from sa import hooks, shims
        cls.tmp = tempfile.mkdtemp(prefix="sa-contract-")
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        rich = section()  # one start-up section that has every kind of line the agent is told about
        notty, tty = rich["modes"]
        notty["by_line"][0].update(cause="nvm-auto-use", recipe="nvm-no-use")
        notty["by_line"][1].update(cause=None, recipe=None)
        notty["by_line"].append({"file": "~/.zprofile", "line": 2, "text": "eval \"$(pyenv init -)\"", "procs": {"pyenv": 1},
                                 "count": 1, "cause": "pyenv-init", "recipe": None, "outside_rc": True})
        notty["total"] += 1
        notty["by_name"]["pyenv"] = 1
        tty["trace_broken"] = {"file": "~/.zshrc", "line": 30}
        stuck, unreached, norc = section(), section(), section()
        stuck["modes"][1]["incomplete"] = True
        unreached["modes"][0].update(incomplete=True, rc_not_reached=True)
        norc["rc_found"] = False

        def with_section(sec, name="timeline-4"):
            snap = report_fixture(name)
            snap["shell_start"] = sec
            return snap

        shim_row = {"cmd": "python3", "manager": "pyenv", "path": "~/.pyenv/shims/python3", "procs": 0, "ms": 0,
                    "error": "没量成：调用失败（退出码 1）", "recipe": None, "direct": None}
        hook_rows = [
            {"event": "Stop", "matcher": "", "source": "settings", "script": "a.sh", "interpreter": None, "resolves_to": None,
             "via_shim": False, "est_procs": None, "recipe": None},
            {"event": "Stop", "matcher": "", "source": "settings", "script": "b.sh", "interpreter": "python3",
             "resolves_to": "~/.pyenv/shims/python3", "via_shim": True, "est_procs": None,
             "note": "没量（路径来自钩子，不执行）", "recipe": "pyenv-fast"}]
        timeline = report_fixture("timeline-1")
        measured_hooks = report_fixture("hooks-many")  # one hook with an interpreter that was not measured
        row = next(h for h in measured_hooks["hooks"] if h["interpreter"])
        row["est_procs"], row["note"] = None, hook_rows[1]["note"]
        snap_path = os.path.join(cls.tmp, "a.json")
        with open(snap_path, "w", encoding="utf-8") as fh:
            json.dump({"schema": 1, "tool_version": "0", "created_at": "x", "label": "一", "machine": MACHINE}, fh)

        def login_error():
            with mock.patch.object(shims.subprocess, "Popen", side_effect=OSError(2, "No such file")):
                try:
                    shims.login_info()
                except shims.LoginPathError as e:
                    return str(e)

        def doctor_with_failed_shims():
            def boom(**_):
                raise shims.LoginPathError(login_error())
            with mock.patch.object(shellstart, "collect", return_value=section()), \
                    mock.patch.object(shims, "collect", side_effect=boom), missing("hooks"), \
                    mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
                return run("doctor", "--out", os.path.join(cls.tmp, "doctor"), "--label", "现在")[1]

        compare_result = {"old": "o", "new": "n", "exit_code": 4, "modes": [
            {"mode": "notty", "secs": 0.1, "same": False, "sections": [], "error": statecmp.FAILURE["exited"].format(side="旧", secs=90)}]}
        unreached_result = {"old": "o", "new": "n", "exit_code": 4, "modes": [
            {"mode": "notty", "secs": 0.1, "same": False, "sections": [],
             "error": statecmp.FAILURE["unreached"].format(side="旧、新", secs=90)}]}
        volatile_result = {"old": "o", "new": "n", "exit_code": 0, "modes": [
            {"mode": "notty", "secs": 0.1, "same": True, "sections": [], "error": None,
             "volatile": [{"key": "params", "title": "其余参数", "names": ["STAMP"]}]}]}
        with open(os.path.join(ROOT, "assets", "pyenv-fast", "check.py"), encoding="utf-8") as fh:
            check_py = fh.read()
        real_import = importlib.import_module

        def fake_import(name, *a, **kw):
            if name == "sa.report":
                raise SyntaxError("invalid syntax")
            return real_import(name, *a, **kw)

        with mock.patch.object(spawn_audit.importlib, "import_module", side_effect=fake_import):
            broken_module = run("report", snap_path, "-o", os.path.join(cls.tmp, "r.html"))[2]
        with mock.patch.dict(sys.modules, {"sa.report": FakeReport}):
            directory = run("report", snap_path, "-o", cls.tmp)[2]
        outside_snap = {"schema": 1, "shell_start": rich, "machine": MACHINE}

        cls.out = {
            "shell": shellstart.render_text(rich),
            "shell-stuck": shellstart.render_text(stuck),
            "shell-unreached": shellstart.render_text(unreached),
            "shell-no-rc": shellstart.render_text(norc),
            "conclusion-stuck": spawn_audit.conclusion(with_section(stuck)),
            "conclusion-unreached": spawn_audit.conclusion(with_section(unreached)),
            "conclusion-todo": spawn_audit.conclusion(timeline),
            "conclusion-unknown": spawn_audit.conclusion(report_fixture("minimal")),
            "conclusion-clean": spawn_audit.conclusion(report_fixture("clean")),
            "conclusion-outside": spawn_audit.conclusion(outside_snap),
            "next-steps": spawn_audit.next_steps(cls.tmp, os.path.join(cls.tmp, "report.html")),
            "next-steps-none": spawn_audit.next_steps(cls.tmp, None, todo=False, outside=spawn_audit.outside_text(rich)),
            "next-steps-no-rc": spawn_audit.next_steps(cls.tmp, None, rc_found=False),
            "report": visible_text(report_module.render([with_section(rich, "timeline-1")])),
            "report-todo": visible_text(report_module.render([timeline])),
            "report-stuck": visible_text(report_module.render([with_section(stuck)])),
            "report-unreached": visible_text(report_module.render([with_section(unreached)])),
            "report-no-rc": visible_text(report_module.render([with_section(norc)])),
            "report-unknown": visible_text(report_module.render([report_fixture("minimal")])),
            "report-clean": visible_text(report_module.render([report_fixture("clean")])),
            "shims": shims.render_text([shim_row, timeline["shims"][0]]),
            "shims-report": visible_text(report_module.render([dict(report_fixture("timeline-4"), shims=[shim_row])])),
            "hooks": hooks.render_text(hook_rows),
            "hooks-report": visible_text(report_module.render([measured_hooks])),
            "doctor-skipped": doctor_with_failed_shims(),
            "login-error": login_error(),
            "compare-exited": statecmp.render_text(compare_result),
            "compare-unreached": statecmp.render_text(unreached_result),
            "compare-volatile": statecmp.render_text(volatile_result),
            "report-directory": directory,
            "report-broken-module": broken_module,
            "check-py": check_py,
        }

    # phrase -> the outputs that must contain it. Where SKILL.md quotes a phrase with "…" or N, M, U in it, the
    # pattern below is a regular expression with the same shape.
    TABLE = [
        # step 2: has the measurement finished?
        ("这次没量完", ["conclusion-stuck", "conclusion-unreached", "report-stuck", "report-unreached"]),
        ("没量完：", ["shell-stuck", "shell-unreached"]),
        ("没有走到 .zshrc", ["shell-unreached", "conclusion-unreached", "report-unreached", "compare-unreached"]),
        ("跳过了：", ["doctor-skipped"]),
        ("没拿到登录 shell 的 PATH", ["doctor-skipped", "login-error"]),
        ("没有找到 shell 配置文件", ["shell-no-rc", "next-steps-no-rc", "report-no-rc"]),
        ("这份配置改了跟踪设置", ["shell", "report"]),
        ("没对到具体行", ["shell", "report"]),
        # what to do about each line
        ("改法：", ["shell"]),
        ("可选改法：", ["shims", "hooks"]),
        ("原因：没认出来", ["shell"]),
        ("没认出用的是哪个解释器", ["hooks"]),
        ("没量（路径来自钩子，不执行）", ["hooks", "hooks-report"]),
        ("没量成", ["shims", "shims-report"]),
        ("最该先改", ["report-todo"]),
        ("不用改", ["shell", "next-steps"]),
        # a line outside the rc: no recipe, and the sentence says why
        ("不给改法：这一行不在 ~/.zshrc 里，而 compare 只能比较 ~/.zshrc", ["shell"]),
        ("compare 只能比较 ~/.zshrc，验证不了这些文件里的改动，所以不给改法", ["conclusion-outside", "next-steps-none"]),
        ("~/.zprofile:2", ["conclusion-outside", "next-steps-none"]),
        # the to-do count, said by the terminal conclusion and the first screen of the report alike
        (r"有 \d+ 种改法，涉及 \d+ 处", ["conclusion-todo", "report-todo"]),
        (r"另有 \d+ 个进程没认出原因", ["conclusion-unknown", "report-unknown"]),
        ("没有需要改的", ["conclusion-clean", "report-clean"]),
        # the other commands
        ("探针的输出没送回来", ["compare-exited"]),
        ("没法比较（每次启动都会变", ["compare-volatile"]),
        ("输出位置写不了", ["report-directory"]),
        ("这一项出错了", ["report-broken-module"]),
        # step 5: check.py names the missing links in English
        ("no fast link for:", ["check-py"]),
    ]

    def test_every_phrase_is_in_the_outputs_that_must_say_it(self):
        for phrase, where in self.TABLE:
            for name in where:
                with self.subTest(phrase=phrase, output=name):
                    self.assertTrue(re.search(phrase, self.out[name]) if "\\d" in phrase else phrase in self.out[name],
                                    "%r is not in the %s output:\n%s" % (phrase, name, self.out[name][:1500]))

    def test_the_old_wording_is_gone(self):
        for name, text in self.out.items():
            with self.subTest(output=name):
                self.assertNotIn("没能对应", text)  # the terminal used to say this where the report said 没对到具体行


if __name__ == "__main__":
    unittest.main()
