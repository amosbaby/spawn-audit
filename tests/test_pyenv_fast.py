"""assets/pyenv-fast: install.sh into a fake HOME with a fake pyenv tree, then the installed fast path itself.
Nothing here touches the real ~/.local/pyenv-fast or ~/.pyenv; the Live test installs into a temporary directory
and only reads ~/.pyenv."""
import importlib.util
import os
import pwd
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
ASSETS = os.path.join(ROOT, "assets", "pyenv-fast")
INSTALL = os.path.join(ASSETS, "install.sh")

SHIM = "#!/bin/sh\necho \"SHIM ${0##*/} $*\"\n"


def interp(tag):
    return "#!/bin/sh\necho \"%s ${0##*/} $PYENV_VERSION\"\n" % tag


def write(path, text, mode=0o755):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, mode)


def tree(d):
    out = {}
    for base, dirs, files in os.walk(d):
        for n in sorted(dirs + files):
            p = os.path.join(base, n)
            rel = os.path.relpath(p, d)
            if os.path.islink(p):
                out[rel] = "-> " + os.readlink(p)
            elif os.path.isfile(p):
                with open(p, "rb") as fh:
                    out[rel] = (fh.read(), os.stat(p).st_mode & 0o777)
    return out


class FakePyenv(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sa-pyfast-"))
        self.home = os.path.join(self.tmp, "home")
        self.root = os.path.join(self.home, ".pyenv")
        self.fast = os.path.join(self.tmp, "fast")
        for v in ("3.9.1", "3.12.9", "3.12.10"):
            write(os.path.join(self.root, "versions", v, "bin", "python3"), interp("REAL-" + v))
        write(os.path.join(self.root, "versions", "3.12.10", "bin", "python3.12"), interp("REAL-3.12.10"))
        write(os.path.join(self.root, "versions", "3.12.10", "bin", "python"), interp("REAL-3.12.10"))
        for n in ("python", "python3", "python3.9", "python3.12", "python3-config", "python3.12-config", "pip", "pip3", "idle3"):
            write(os.path.join(self.root, "shims", n), SHIM)
        write(os.path.join(self.root, "version"), "3.12.10\n", 0o644)
        self.env = {"HOME": self.home, "PYENV_ROOT": self.root, "PYENV_FAST_DIR": self.fast,
                    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def install(self):
        r = subprocess.run(["/bin/bash", INSTALL], env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def run_fast(self, name, args=("-c", "pass"), cwd=None, **extra):
        env = dict(self.env, PATH=os.path.join(self.fast, "bin") + ":" + os.path.join(self.root, "shims") + ":/usr/bin:/bin")
        env.update(extra)
        r = subprocess.run([os.path.join(self.fast, "bin", name)] + list(args), env=env, cwd=cwd or self.home,
                           capture_output=True, text=True, timeout=30)
        return r.stdout.strip()


class InstallTest(FakePyenv):
    def test_links_and_files(self):
        out = self.install()
        bin_ = os.path.join(self.fast, "bin")
        self.assertEqual(sorted(os.listdir(bin_)), ["python", "python3", "python3.12", "python3.9"])
        for n in ("python", "python3.12", "python3.9"):
            self.assertEqual(os.readlink(os.path.join(bin_, n)), "python3")  # relative
        self.assertEqual(os.stat(os.path.join(bin_, "python3")).st_mode & 0o777, 0o755)
        self.assertTrue(os.path.isfile(os.path.join(self.fast, "check.py")))
        with open(os.path.join(ASSETS, "python3"), "rb") as a, open(os.path.join(bin_, "python3"), "rb") as b:
            self.assertEqual(a.read(), b.read())
        self.assertIn('export PATH="$PYENV_FAST_DIR', out.replace(self.fast, "$PYENV_FAST_DIR"))
        self.assertIn("check.py", out)
        self.assertIn("卸载", out)
        self.assertIn("重新打开", out)

    def test_idempotent_and_no_rc_files(self):
        self.install()
        before = tree(self.tmp)
        out = self.install()
        self.assertEqual(tree(self.tmp), before)
        self.assertIn("没动", out)
        self.assertNotIn("备份", out)
        rc = [n for n in os.listdir(self.home) if n not in (".pyenv",)]
        self.assertEqual(rc, [], "install.sh must not create files in HOME")

    def test_backs_up_a_different_file(self):
        self.install()
        target = os.path.join(self.fast, "bin", "python3")
        with open(target, "a") as fh:
            fh.write("# local edit\n")
        out = self.install()
        backups = [n for n in os.listdir(os.path.join(self.fast, "bin")) if n.startswith("python3.bak-")]
        self.assertEqual(len(backups), 1, out)
        with open(os.path.join(ASSETS, "python3"), "rb") as a, open(target, "rb") as b:
            self.assertEqual(a.read(), b.read())

    def test_default_dir_prints_home_relative_line(self):
        env = dict(self.env)
        del env["PYENV_FAST_DIR"]
        r = subprocess.run(["/bin/bash", INSTALL], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('export PATH="$HOME/.local/pyenv-fast/bin:$PATH"', r.stdout)
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".local", "pyenv-fast", "bin", "python3")))
        self.assertNotIn(self.home, r.stdout)  # shown as ~

    def test_no_pyenv_fails(self):
        shutil.rmtree(self.root)
        r = subprocess.run(["/bin/bash", INSTALL], env=self.env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("pyenv", r.stderr)
        self.assertFalse(os.path.exists(self.fast))


class FastPathTest(FakePyenv):
    def setUp(self):
        super().setUp()
        self.install()
        self.proj = os.path.join(self.tmp, "proj")
        os.makedirs(os.path.join(self.proj, "sub"))

    def pin(self, text):
        write(os.path.join(self.proj, ".python-version"), text, 0o644)

    def test_global_version(self):
        self.assertEqual(self.run_fast("python3", cwd=self.proj), "REAL-3.12.10 python3 3.12.10")

    def test_python_version_file_nearest_up(self):
        self.pin("3.9.1\n")
        self.assertEqual(self.run_fast("python3", cwd=os.path.join(self.proj, "sub")), "REAL-3.9.1 python3 3.9.1")

    def test_env_beats_file(self):
        self.pin("3.9.1\n")
        self.assertEqual(self.run_fast("python3", cwd=self.proj, PYENV_VERSION="3.12.9"), "REAL-3.12.9 python3 3.12.9")

    def test_prefix_picks_newest(self):
        self.pin("3.12\n")
        self.assertEqual(self.run_fast("python3", cwd=self.proj), "REAL-3.12.10 python3 3.12.10")

    def test_versioned_name(self):
        self.assertEqual(self.run_fast("python3.12", cwd=self.proj), "REAL-3.12.10 python3.12 3.12.10")
        self.pin("3.9.1\n")  # 3.9.1 has no python3.12: the shim decides
        self.assertTrue(self.run_fast("python3.12", cwd=self.proj).startswith("SHIM python3.12"))

    def test_slow_cases_go_to_shim(self):
        for pin in ("system\n", "3.7\n", "3.9.1\n3.12.10\n", "../versions/3.9.1\n"):
            with self.subTest(pin=pin):
                self.pin(pin)
                self.assertTrue(self.run_fast("python3", cwd=self.proj).startswith("SHIM python3"))
        self.assertEqual(self.run_fast("python3", ("-m", "pip", "list"), cwd=self.home), "SHIM python3 -m pip list")
        self.assertTrue(self.run_fast("python3", cwd=self.home, PYENV_VERSION="system").startswith("SHIM"))
        os.remove(os.path.join(self.root, "version"))
        self.assertTrue(self.run_fast("python3", cwd=self.home).startswith("SHIM"))

    def test_shim_runs_without_fast_dir_on_path(self):
        # the shim must not find the fast path again (pyenv's `system` lookup would loop)
        write(os.path.join(self.root, "shims", "python3"), "#!/bin/sh\necho \"PATH=$PATH\"\n")
        out = self.run_fast("python3", cwd=self.home, PYENV_VERSION="system")
        self.assertNotIn(os.path.join(self.fast, "bin"), out)


class RootAndLinksTest(FakePyenv):
    """pyenv outside ~/.pyenv, callers without PYENV_ROOT, versions uninstalled after install."""

    def run_raw(self, name, env):
        r = subprocess.run([os.path.join(self.fast, "bin", name), "-c", "pass"], env=env, cwd=self.tmp,
                           capture_output=True, text=True, timeout=30)
        return r.returncode, (r.stdout + r.stderr).strip()

    def test_records_root_and_lists_files(self):
        out = self.install()
        with open(os.path.join(self.fast, "pyenv-root")) as fh:
            self.assertEqual(fh.read(), self.root + "\n")
        self.assertEqual(sorted(os.listdir(self.fast)), ["bin", "check.py", "pyenv-root"])
        for name in ("bin/python3", "check.py", "pyenv-root", "pyenv-init.saved", ".bak-"):
            self.assertIn(name, out)

    def test_caller_without_pyenv_root(self):
        moved = os.path.join(self.tmp, "elsewhere", "pyenv root")
        os.makedirs(os.path.dirname(moved))
        shutil.move(self.root, moved)
        self.root = moved
        self.env["PYENV_ROOT"] = moved
        self.install()
        other_home = os.path.join(self.tmp, "otherhome")
        os.makedirs(other_home)
        env = {"HOME": other_home, "PATH": os.path.join(self.fast, "bin") + ":" + os.path.join(moved, "shims") + ":/usr/bin:/bin"}
        self.assertEqual(self.run_raw("python3", env), (0, "REAL-3.12.10 python3 3.12.10"))
        # an older install without the record still works from the environment, as before
        os.remove(os.path.join(self.fast, "pyenv-root"))
        self.assertEqual(self.run_raw("python3", dict(env, PYENV_ROOT=moved)), (0, "REAL-3.12.10 python3 3.12.10"))

    def test_stale_link_falls_through_or_fails_cleanly(self):
        self.install()
        shutil.rmtree(os.path.join(self.root, "versions", "3.9.1"))
        os.remove(os.path.join(self.root, "shims", "python3.9"))
        later = os.path.join(self.tmp, "later")
        write(os.path.join(later, "python3.9"), "#!/bin/sh\necho LATER-PATH\n")
        path = [os.path.join(self.fast, "bin"), os.path.join(self.root, "shims")]
        env = dict(self.env, PATH=":".join(path + [later, "/usr/bin", "/bin"]), PYENV_VERSION="3.9.1")
        self.assertEqual(self.run_raw("python3.9", env), (0, "LATER-PATH"))
        env["PATH"] = ":".join(path + ["/usr/bin", "/bin"])
        self.assertEqual(self.run_raw("python3.9", env), (127, "python3.9: command not found"))
        out = self.install()
        self.assertIn("python3.9 对应的垫片已经没有了", out)

    def test_check_refuses_to_run_from_the_tool_folder(self):
        before = sorted(os.listdir(ASSETS))
        r = subprocess.run(["/usr/bin/python3", os.path.join(ASSETS, "check.py")], env=self.env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("run install.sh", r.stdout)
        self.assertEqual(sorted(os.listdir(ASSETS)), before)  # nothing (pyenv-init.saved) written there

    def test_check_without_versions_dir(self):
        self.install()
        shutil.rmtree(os.path.join(self.root, "versions"))
        r = subprocess.run(["/usr/bin/python3", os.path.join(self.fast, "check.py")], env=self.env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("no Python installed", r.stdout)

    def test_check_names_stale_links(self):
        self.install()
        os.remove(os.path.join(self.root, "shims", "python3.9"))
        r = subprocess.run(["/usr/bin/python3", os.path.join(self.fast, "check.py"), "1"], env=self.env,
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("links whose shim is gone: python3.9", r.stdout)
        self.assertNotEqual(r.returncode, 0)


class CheckLoginShellTest(unittest.TestCase):
    """check.py runs on its own (it is copied next to the fast path), so it carries its own login_path(); it must start
    the login shell the way the tool's shims step does: in the home directory, in a session of its own."""

    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="sa-pyfast-login-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        with open(os.path.join(self.home, ".zshrc"), "w") as fh:
            fh.write('export PATH="$PWD:$PATH"\n')
        user = pwd.getpwuid(os.getuid()).pw_name
        with mock.patch.dict(os.environ, {"HOME": self.home, "USER": user, "LOGNAME": user}):
            spec = importlib.util.spec_from_file_location("sa_check_under_test", os.path.join(ASSETS, "check.py"))
            self.check = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.check)

    def test_login_shell_starts_in_the_home_directory(self):
        elsewhere = os.path.join(self.home, "elsewhere")
        os.makedirs(elsewhere)
        old = os.getcwd()
        os.chdir(elsewhere)
        try:
            with mock.patch.dict(os.environ, {"HOME": self.home}):
                first = self.check.login_path().split(":")[0]
        finally:
            os.chdir(old)
        self.assertEqual(first, self.home)

    def test_login_shell_gets_a_session_of_its_own(self):
        seen = {}
        real_popen = subprocess.Popen

        def spy(*a, **kw):
            seen.update(kw)
            return real_popen(*a, **kw)
        with mock.patch.dict(os.environ, {"HOME": self.home}), mock.patch.object(self.check.subprocess, "Popen", spy):
            self.check.login_path()
        self.assertIs(seen.get("start_new_session"), True)
        self.assertEqual(seen.get("cwd"), self.home)

    def test_a_login_shell_that_does_not_finish_leaves_none_of_its_children_running(self):
        pids = os.path.join(self.home, "pids")
        with open(os.path.join(self.home, ".zshrc"), "w") as fh:
            fh.write("/bin/sleep 61 &\nprint -r -- $! $$ >> %s\nwait\n" % pids)  # a child, and the shell waits for it
        def alive(pid):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return False
            return True
        recorded = []

        def cleanup():
            for pid in recorded:
                if alive(pid):
                    os.kill(pid, signal.SIGKILL)
        self.addCleanup(cleanup)
        with mock.patch.dict(os.environ, {"HOME": self.home}):
            self.check.login_path(timeout=1.0)  # times out: the shell is still waiting
        with open(pids) as fh:
            recorded.extend(int(x) for x in fh.read().split())
        self.assertEqual(len(recorded), 2)
        deadline = time.monotonic() + 3.0
        while any(alive(p) for p in recorded) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual([p for p in recorded if alive(p)], [])


class LivePyenvFastTest(unittest.TestCase):
    """This machine's pyenv, read only: HOME, PYENV_ROOT and the install directory are all temporary; the temporary
    PYENV_ROOT links to the real shims and versions, so check.py compares the real shim with the fast path."""

    def test_check_all_cases_match(self):
        real = os.path.expanduser("~/.pyenv")
        if not os.path.isdir(os.path.join(real, "shims")) or not os.path.isdir(os.path.join(real, "versions")):
            self.skipTest("no pyenv in ~/.pyenv on this machine")
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="sa-pyfast-live-"))
        try:
            home, root, dest = (os.path.join(tmp, n) for n in ("home", "pyroot", "fast"))
            os.makedirs(home)
            os.makedirs(root)
            for n in ("shims", "versions", "version"):
                if os.path.exists(os.path.join(real, n)):
                    os.symlink(os.path.join(real, n), os.path.join(root, n))
            user = pwd.getpwuid(os.getuid()).pw_name
            env = {"HOME": home, "USER": user, "LOGNAME": user, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                   "PYENV_ROOT": root, "PYENV_FAST_DIR": dest}
            r = subprocess.run(["/bin/bash", INSTALL], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            # what install.sh records when run against the real pyenv: the real shims carry that root too, so both
            # sides then report the same interpreter paths (through the temporary links they would differ)
            with open(os.path.join(dest, "pyenv-root"), "w") as fh:
                fh.write(real + "\n")
            r = subprocess.run(["/usr/bin/python3", os.path.join(dest, "check.py"), "2"], env=env, capture_output=True,
                               stdin=subprocess.DEVNULL, text=True, timeout=900)
            self.assertIn("all cases match", r.stdout, r.stdout[-3000:])
            self.assertNotIn("DIFFERENT", r.stdout)
            self.assertNotIn("no fast link for", r.stdout)
            self.assertNotIn("links whose shim is gone", r.stdout)
            self.assertEqual(r.returncode, 0, r.stdout[-3000:])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
