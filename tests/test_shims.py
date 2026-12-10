import json
import os
import pty
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from sa import schema, shims


def write(path, text="#!/bin/sh\n", mode=0o755):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, mode)


class FakeHome(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sa-shims-test-"))
        self.home = os.path.join(self.tmp, "home")
        self.pyshims = os.path.join(self.home, ".pyenv", "shims")
        for n in ("python3", "python", "pip", "python3-config"):
            write(os.path.join(self.pyshims, n))
        write(os.path.join(self.home, ".rbenv", "shims", "ruby"))
        self.fast = os.path.join(self.home, ".local", "pyenv-fast", "bin")
        write(os.path.join(self.fast, "python3"))
        self.real = os.path.join(self.home, ".pyenv", "versions", "3.12.2", "bin", "python3")
        write(self.real)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def fake_cost(path, env=None, cwd=None):
    return {"procs": 84 if "/shims/" in path else 1, "ms": 400.0 if "/shims/" in path else 30.0}


class ShimsTest(FakeHome):
    def collect(self, path_list):
        with mock.patch.object(shims, "measure_interpreter", side_effect=fake_cost), \
                mock.patch.object(shims, "real_interpreter", side_effect=lambda s, e, c: self.real if "pyenv" in s else None):
            return shims.collect(home_dir=self.home, path_list=path_list)

    def test_finds_only_interpreter_shims(self):
        found = [(m, c) for m, _, c, _ in shims.find_shims(self.home)]
        self.assertEqual(found, [("pyenv", "python3"), ("pyenv", "python"), ("rbenv", "ruby")])

    def test_active_shim_gets_recipe(self):
        rows = self.collect([self.pyshims, self.fast])
        self.assertEqual(schema.validate_section("shims", rows), [])
        py3 = rows[0]
        self.assertEqual(py3["path"], "~/.pyenv/shims/python3")
        self.assertEqual((py3["procs"], py3["ms"]), (84, 400.0))
        self.assertEqual(py3["direct"], {"path": "~/.pyenv/versions/3.12.2/bin/python3", "procs": 1, "ms": 30.0})
        self.assertTrue(py3["active"])
        self.assertEqual(py3["resolved"]["path"], "~/.pyenv/shims/python3")
        self.assertEqual(py3["recipe"], "pyenv-fast")
        ruby = rows[2]
        self.assertIsNone(ruby["direct"])
        self.assertIsNone(ruby["resolved"])  # no ruby anywhere on this PATH
        self.assertFalse(ruby["active"])
        self.assertIsNone(ruby["recipe"])

    def test_fast_path_ahead_means_not_active(self):
        rows = self.collect([self.fast, self.pyshims, "/usr/bin"])
        py3 = rows[0]
        self.assertFalse(py3["active"])
        self.assertEqual(py3["resolved"], {"path": "~/.local/pyenv-fast/bin/python3", "procs": 1, "ms": 30.0})
        self.assertIsNone(py3["recipe"])
        self.assertEqual(schema.validate_section("shims", rows), [])

    def test_no_home_in_output(self):
        rows = self.collect([self.pyshims])
        self.assertNotIn(self.home, json.dumps(rows))
        self.assertNotIn(self.home, shims.render_text(rows))

    def test_non_pyenv_active_has_no_recipe(self):
        rows = self.collect([os.path.join(self.home, ".rbenv", "shims")])
        ruby = [r for r in rows if r["cmd"] == "ruby"][0]
        self.assertTrue(ruby["active"])
        self.assertIsNone(ruby["recipe"])

    def test_render_text(self):
        rows = self.collect([self.pyshims])
        text = shims.render_text(rows)
        self.assertIn("垫片（", text)  # explained on first use
        self.assertIn("84 个进程", text)
        self.assertIn("pyenv-fast", text)
        self.assertIn("没找到", shims.render_text([]))

    def test_failed_shim_gets_no_conclusion(self):
        def broken(path, env=None, cwd=None):
            if "/shims/" in path:
                return {"procs": 5, "ms": 40.0, "error": "没量成：调用失败（退出码 1）"}
            return fake_cost(path)
        with mock.patch.object(shims, "measure_interpreter", side_effect=broken), \
                mock.patch.object(shims, "real_interpreter", return_value=self.real):
            rows = shims.collect(home_dir=self.home, path_list=[self.pyshims])
        py3 = rows[0]
        self.assertEqual(py3["error"], "没量成：调用失败（退出码 1）")
        self.assertIsNone(py3["recipe"])
        self.assertIsNone(py3["direct"])
        self.assertIn("不下结论", shims.render_text(rows))

    def test_roots_from_login_shell(self):
        elsewhere = os.path.join(self.tmp, "opt", "pyenv")
        write(os.path.join(elsewhere, "shims", "python3"))
        real = os.path.join(elsewhere, "versions", "3.11.9", "bin", "python3")
        write(real)
        roots = {"PYENV_ROOT": elsewhere}
        with mock.patch.object(shims, "measure_interpreter", side_effect=fake_cost), \
                mock.patch.object(shims, "real_interpreter", return_value=real):
            rows = shims.collect(home_dir=self.home, path_list=[os.path.join(elsewhere, "shims")], roots=roots)
        py = [r for r in rows if r["manager"] == "pyenv"]
        self.assertEqual([r["path"] for r in py], [os.path.join(elsewhere, "shims", "python3")])
        self.assertTrue(py[0]["active"])
        self.assertEqual(py[0]["recipe"], "pyenv-fast")
        self.assertTrue(shims.in_shim_dir(os.path.join(elsewhere, "shims", "python3"), self.home, roots))
        self.assertIn(os.path.dirname(real), shims.trusted_dirs(self.home, [], roots))

    def test_trust(self):
        trusted = shims.trusted_dirs(self.home, ["/usr/bin", "relative/bin", "."], {})
        self.assertNotIn("relative/bin", trusted)
        self.assertNotIn(".", trusted)
        self.assertTrue(shims.is_trusted("/usr/bin/python3", trusted))
        self.assertTrue(shims.is_trusted(self.real, trusted))  # an installed pyenv version
        self.assertTrue(shims.is_trusted(os.path.join(self.fast, "python3"), trusted))
        self.assertFalse(shims.is_trusted("python3", trusted))
        proj = os.path.join(self.tmp, "proj")
        write(os.path.join(proj, "bin", "python3"))
        self.assertFalse(shims.is_trusted(os.path.join(proj, "bin", "python3"), trusted))
        # even a trusted directory does not help when the file sits inside the project
        inside = shims.trusted_dirs(self.home, [os.path.join(proj, "bin")], {})
        self.assertFalse(shims.is_trusted(os.path.join(proj, "bin", "python3"), inside, [proj]))
        # nor a link in a trusted directory pointing into the project
        os.symlink(os.path.join(proj, "bin", "python3"), os.path.join(self.fast, "python9"))
        self.assertFalse(shims.is_trusted(os.path.join(self.fast, "python9"), trusted, [proj]))

    def test_a_program_of_the_current_project_is_never_run(self):
        proj = os.path.join(self.tmp, "proj")
        marker = os.path.join(proj, "RAN")
        write(os.path.join(proj, "bin", "python3"), '#!/bin/sh\necho ran >> "%s"\n' % marker)
        path_list = [os.path.join(proj, "bin"), self.pyshims]  # e.g. `export PATH="$PWD/bin:$PATH"` in a start-up file
        with mock.patch.object(shims, "real_interpreter", return_value=None):
            rows = shims.collect(home_dir=self.home, path_list=path_list, cwd=proj)
            self.assertFalse(os.path.exists(marker))
            py3 = rows[0]
            self.assertEqual(py3["resolved"]["error"], "没量：不在可信目录里")
            old = os.getcwd()
            os.chdir(proj)  # the default is the directory the tool is run from
            try:
                shims.collect(home_dir=self.home, path_list=path_list)
            finally:
                os.chdir(old)
        self.assertFalse(os.path.exists(marker))

    def test_untrusted_roots_are_shared_with_hooks(self):
        proj = os.path.join(self.tmp, "proj")
        os.makedirs(proj)
        plugins = os.path.join(self.home, ".claude", "plugins")
        self.assertEqual(shims.untrusted_roots(self.home, proj), [plugins, proj])
        self.assertEqual(shims.untrusted_roots(self.home, self.home), [plugins])  # in ~: no project
        self.assertEqual(shims.untrusted_roots(self.home, self.tmp), [plugins])  # above ~: no project
        from sa import hooks
        self.assertIs(hooks.shims, shims)  # one implementation: hooks calls shims.untrusted_roots

    def test_which_ignores_relative_entries(self):
        old = os.getcwd()
        proj = os.path.join(self.tmp, "proj")
        write(os.path.join(proj, "bin", "python3"))
        os.chdir(proj)
        try:
            self.assertIsNone(shims.which("python3", ["bin", "."]))
        finally:
            os.chdir(old)

    def test_family_and_tilde(self):
        self.assertEqual(shims.family("/x/python3.12"), "python")
        self.assertEqual(shims.family("node"), "node")
        self.assertEqual(shims.family("bash"), "shell")
        self.assertIsNone(shims.family("weird"))
        self.assertEqual(shims.tilde("/h/u/x", "/h/u"), "~/x")
        self.assertEqual(shims.tilde("/h/ux", "/h/u"), "/h/ux")


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class LoginPathTest(unittest.TestCase):
    """Runs the real /bin/zsh, but with HOME pointing at start-up files written here."""

    def setUp(self):
        shims._login_cache = None
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sa-login-test-"))

    def tearDown(self):
        shims._login_cache = None
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ask(self, zshrc, zlogout="", timeout=10.0):
        write(os.path.join(self.tmp, ".zshrc"), zshrc, 0o644)
        write(os.path.join(self.tmp, ".zlogout"), zlogout, 0o644)
        env = {"HOME": self.tmp, "USER": "nobody", "LOGNAME": "nobody", "SHELL": "/bin/zsh", "PATH": shims.CLEAN_PATH}
        with mock.patch.object(shims, "clean_env", return_value=env):
            return shims.login_info(timeout=timeout)

    def test_noise_around_the_answer_is_ignored(self):
        info = self.ask("echo welcome; echo PATH=/not/this\nexport PATH=/a/bin:/b/bin:rel\n"
                        "export PYENV_ROOT=/opt/pyenv ASDF_DATA_DIR=relative\n",
                        zlogout="echo PATH=/not/this/either\n")
        self.assertEqual(info["path"], ["/a/bin", "/b/bin", "rel"])  # which() later ignores the relative entry
        self.assertEqual(info["roots"], {"PYENV_ROOT": "/opt/pyenv"})  # relative values are dropped

    def test_background_job_holding_stdout_does_not_block(self):
        t0 = time.monotonic()
        info = self.ask("(/bin/sleep 8; echo late) &!\nexport PATH=/a/bin\n")
        self.assertEqual(info["path"], ["/a/bin"])
        self.assertLess(time.monotonic() - t0, 6)

    def test_stuck_start_up_file_raises_instead_of_guessing(self):
        with self.assertRaises(shims.LoginPathError) as cm:
            self.ask("/bin/sleep 5\n", timeout=1.0)
        self.assertIn("没拿到登录 shell 的 PATH", str(cm.exception))

    def test_stuck_start_up_file_is_given_up_on_at_once(self):
        t0 = time.monotonic()
        with self.assertRaises(shims.LoginPathError):
            self.ask("/bin/sleep 5\n", timeout=1.0)
        self.assertLess(time.monotonic() - t0, 3)  # not the timeout plus a wait for the shell to leave by itself

    def test_timeout_kills_the_shell_and_everything_it_started(self):
        pids = os.path.join(self.tmp, "pids")
        with self.assertRaises(shims.LoginPathError):
            self.ask("/bin/sleep 30 &\nprint -r -- $! $$ >> '%s'\n/bin/sleep 30\n" % pids, timeout=1.5)
        with open(pids) as fh:
            recorded = [int(x) for x in fh.read().split()]
        self.assertEqual(len(recorded), 2)
        deadline = time.monotonic() + 3.0
        while any(pid_alive(p) for p in recorded) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual([p for p in recorded if pid_alive(p)], [])

    def test_a_leftover_background_job_is_cleaned_up_after_a_normal_answer(self):
        pids = os.path.join(self.tmp, "pids")
        info = self.ask("(/bin/sleep 30; echo late) &\nprint -r -- $! >> '%s'\nexport PATH=/a/bin\n" % pids)
        self.assertEqual(info["path"], ["/a/bin"])
        with open(pids) as fh:
            recorded = [int(x) for x in fh.read().split()]
        deadline = time.monotonic() + 3.0
        while any(pid_alive(p) for p in recorded) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual([p for p in recorded if pid_alive(p)], [])

    def test_ctrl_c_kills_the_shell_and_everything_it_started(self):
        pids = os.path.join(self.tmp, "pids")

        def interrupted(proc, end_mark, timeout):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if os.path.exists(pids):
                    with open(pids) as fh:
                        if len(fh.read().split()) >= 2:
                            break
                time.sleep(0.05)
            raise KeyboardInterrupt

        with mock.patch.object(shims, "_read_until", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.ask("/bin/sleep 30 &\nprint -r -- $! $$ >> '%s'\n/bin/sleep 30\n" % pids, timeout=20)
        with open(pids) as fh:
            recorded = [int(x) for x in fh.read().split()]
        deadline = time.monotonic() + 3.0
        while any(pid_alive(p) for p in recorded) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual([p for p in recorded if pid_alive(p)], [])

    def test_the_login_shell_starts_in_the_home_directory(self):
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.makedirs(elsewhere)
        old = os.getcwd()
        os.chdir(elsewhere)  # where the tool happens to be run from, e.g. a repository
        try:
            info = self.ask('export PATH="$PWD/bin:$PATH"\n')
        finally:
            os.chdir(old)
        self.assertEqual(info["path"][0], os.path.join(self.tmp, "bin"))

    def test_the_login_shell_has_no_controlling_terminal(self):
        # run from a terminal, a login shell that was not given a session of its own finds it through /dev/tty, sets
        # $TTY, and takes the branches that only a terminal start takes
        write(os.path.join(self.tmp, ".zshrc"), '[[ -n $TTY ]] && export PATH="/tty-only-dir:$PATH"\n', 0o644)
        code = ("import sys, tempfile; sys.path.insert(0, sys.argv[1]); from sa import shims; "
                "print('FIRST=' + shims.login_info()['path'][0])")
        env = dict(os.environ, HOME=self.tmp)
        pid, fd = pty.fork()
        if pid == 0:  # the child has a controlling terminal, as a process started from a terminal window has
            os.execve(sys.executable, [sys.executable, "-c", code, os.path.join(ROOT, "scripts")], env)
        out = b""
        while True:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        os.waitpid(pid, 0)
        first = re.search(rb"FIRST=(\S+)", out)
        self.assertTrue(first, out)
        self.assertNotEqual(first.group(1), b"/tty-only-dir")

    def test_missing_zsh_raises(self):
        with mock.patch.object(shims.subprocess, "Popen", side_effect=OSError(2, "No such file")):
            with self.assertRaises(shims.LoginPathError):
                shims.login_info()

    def test_cached_and_clean_environment(self):
        real_popen = subprocess.Popen
        calls = []

        def spy(*a, **kw):
            calls.append((a, kw))
            return real_popen(*a, **kw)
        with mock.patch.object(shims.subprocess, "Popen", side_effect=spy):
            first = self.ask("export PATH=/a/bin\n")
            self.assertEqual(shims.login_info(), first)
        self.assertEqual(len(calls), 1)
        argv, kw = calls[0][0][0], calls[0][1]
        self.assertEqual(argv[:2], ["/bin/zsh", "-lic"])
        self.assertEqual(set(kw["env"]), {"HOME", "USER", "LOGNAME", "SHELL", "PATH"})
        self.assertEqual(kw["stdin"], subprocess.DEVNULL)

    def test_collect_gives_no_conclusion_without_login_path(self):
        with mock.patch.object(shims, "_ask_login_shell", side_effect=shims.LoginPathError("没拿到登录 shell 的 PATH")):
            with self.assertRaises(shims.LoginPathError):
                shims.collect(home_dir=self.tmp)


class LiveFakeShimTest(FakeHome):
    """Starts real processes, but through a shim written here: independent of this machine's configuration."""

    def test_counts_processes_through_a_shim(self):
        write(os.path.join(self.pyshims, "python3"),
              "#!/bin/bash\n/bin/sleep 0.2\n/bin/sleep 0.2\nexec /usr/bin/python3 \"$@\"\n")
        os.remove(os.path.join(self.pyshims, "python"))
        shutil.rmtree(os.path.join(self.home, ".rbenv"))
        rows = shims.collect(home_dir=self.home, path_list=[self.pyshims, "/usr/bin", "/bin"])
        self.assertEqual(schema.validate_section("shims", rows), [])
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertGreaterEqual(r["procs"], 3)  # the shim's bash and its two sleeps
        self.assertIsNotNone(r["direct"])
        self.assertLess(r["direct"]["procs"], r["procs"])
        self.assertTrue(r["active"])
        self.assertEqual(r["recipe"], "pyenv-fast")


def assert_private(test, text):
    """Neither the home directory nor the user name, as a word of its own, appears in text."""
    user = pwd.getpwuid(os.getuid()).pw_name
    test.assertNotIn(os.path.expanduser("~"), text)
    test.assertNotIn("/Users/" + user, text)
    test.assertIsNone(re.search(r"(?<![A-Za-z0-9_.-])%s(?![A-Za-z0-9_-])" % re.escape(user), text))


class LiveShimsTest(unittest.TestCase):
    """This machine's shims, as they are."""

    def test_collect(self):
        rows = shims.collect()
        self.assertEqual(schema.validate_section("shims", rows), [])
        text = json.dumps(rows, ensure_ascii=False) + shims.render_text(rows)
        assert_private(self, text)
        for r in rows:
            if r["manager"] == "pyenv" and r["direct"]:
                self.assertGreater(r["procs"], r["direct"]["procs"])


if __name__ == "__main__":
    unittest.main()
