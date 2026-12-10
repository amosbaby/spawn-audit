import json
import os
import pwd
import re
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from sa import proctrack, schema, watch

FIX = os.path.join(ROOT, "tests", "fixtures", "watch", "events.json")
SECRETS = ("FIXTURE_SECRET", "FIXTURE_TOKEN", "find-generic-password", "/secret/dir", "printenv", "--secret")


class FakeProcTable:
    """Plays back fixtures/watch/events.json through the proctrack interface; sleep() moves to the next poll."""

    def __init__(self, path=FIX):
        with open(path) as fh:
            data = json.load(fh)
        self.base = {int(p): v for p, v in data["base"].items()}
        self.polls = data["polls"]
        self.i = 0

    def _procs(self):
        cur = {p: (v[0], v[1], []) for p, v in self.base.items()}
        if self.i < len(self.polls):
            cur.update({int(p): tuple(v) for p, v in self.polls[self.i]["procs"].items()})
        return cur

    def pids(self):
        return set(self._procs())

    def info(self, pid):
        v = self._procs().get(pid)
        return {"name": v[0], "ppid": v[1]} if v else None

    def argv(self, pid):
        v = self._procs().get(pid)
        return list(v[2]) if v else []

    def clock(self):
        return self.polls[self.i]["t"] if self.i < len(self.polls) else 1e9

    def sleep(self, _):
        self.i += 1


def observed():
    pt = FakeProcTable()
    return watch.observe(80, interval=0.05, pt=pt, clock=pt.clock, sleep=pt.sleep)


class WatchTest(unittest.TestCase):
    def test_observe_rereads_name_after_exec(self):
        base, new = observed()
        self.assertEqual(set(base), {1, 500, 600, 601})
        self.assertEqual(new[700]["name"], "zsh")  # first seen as a fork still called barapp
        self.assertEqual(new[700]["flags"], "-ilc")
        self.assertIsNone(new[702]["flags"])
        self.assertEqual(sorted(new), [700, 701, 702, 800, 801, 900])

    def test_summarize(self):
        base, new = observed()
        s = watch.summarize(80, 10, base, new)
        self.assertEqual(schema.validate_section("watch", s), [])
        self.assertEqual((s["secs"], s["total_new"], s["seen"]), (80, 10, 6))
        barapp, zsh = s["by_parent"]
        self.assertEqual((barapp["name"], barapp["count"]), ("barapp", 5))
        self.assertEqual(barapp["top_children"], {"zsh": 3, "security": 1, "ls": 1})
        # the subshell 701 is not a second launch; 700 brought 701+702, 800 brought 801
        self.assertEqual(barapp["shells"], [{"flags": "-ilc", "times": 2, "procs_each": 2, "interval_s": 75.0}])
        self.assertEqual((zsh["name"], zsh["count"], zsh["shells"]), ("zsh", 1, []))

    def test_no_command_text_leaks(self):
        base, new = observed()
        s = watch.summarize(80, 10, base, new)
        out = json.dumps(s) + watch.render_text(s) + json.dumps(new)
        for secret in SECRETS:
            self.assertNotIn(secret, out)

    def test_root_and_exclude(self):
        base, new = observed()
        s = watch.summarize(80, 10, base, new, root=601)
        self.assertEqual([(r["name"], r["count"]) for r in s["by_parent"]], [("zsh", 1)])
        s = watch.summarize(80, 10, base, new, exclude={700})
        self.assertEqual(s["seen"], 3)  # 700 and its 701, 702 are left out

    def test_broken_chain(self):
        s = watch.summarize(1, 1, {1: {"name": "launchd", "ppid": 0}},
                            {50: {"name": "git", "ppid": 49, "t": 0.1, "flags": None}})
        self.assertEqual(s["by_parent"][0]["name"], watch.UNKNOWN)

    def test_estimate_total(self):
        self.assertEqual(watch.estimate_total(100, 150, [120, 130]), (49, True))
        # one wrap, seen as a drop between observed pids: counted up to the highest and from the lowest seen
        self.assertEqual(watch.estimate_total(99990, 105, [99995, 99999, 101]), (9 + 4, False))
        # back at the same pid after exactly one lap: nothing can be said beyond "not exact"
        self.assertEqual(watch.estimate_total(500, 500, []), (0, False))
        # two wraps: the count falls back to what was seen
        self.assertEqual(watch.estimate_total(500, 510, [90000, 200, 95000, 300]), (4, False))
        self.assertFalse(hasattr(watch, "PID_MAX"))  # no system limit is assumed

    def test_options_of_a_process_that_is_no_longer_the_shell(self):
        class Racing:
            """pid 10 is a fork called sh that execs mysql between the name check and the argv read."""
            def __init__(self):
                self.calls = 0

            def info(self, pid):
                self.calls += 1
                return {"name": "sh" if self.calls == 1 else "mysql", "ppid": 1}

            def argv(self, pid):
                return ["mysql", "-uroot", "-phunter2", "db"]
        self.assertIsNone(watch._shell_options(Racing(), 10, "sh"))

        class NotAShell(Racing):
            def info(self, pid):
                return {"name": "sh", "ppid": 1}
        self.assertIsNone(watch._shell_options(NotAShell(), 10, "sh"))

        class Login(NotAShell):
            def info(self, pid):
                return {"name": "zsh", "ppid": 1}

            def argv(self, pid):
                return ["-zsh", "-i"]
        self.assertEqual(watch._shell_options(Login(), 10, "zsh"), "-i")

    def test_orphans_are_not_put_under_launchd(self):
        pt = FakeProcTable(os.path.join(os.path.dirname(FIX), "orphan.json"))
        # 950 sits under launchd but in the group of a process that is gone; 960 leads its own group (a launchd job)
        base, new = watch.observe(1, interval=0.05, pt=pt, clock=pt.clock, sleep=pt.sleep,
                                  pgid=lambda p: 949 if p == 950 else p)
        self.assertTrue(new[950]["orphan"])
        self.assertFalse(new[960]["orphan"])
        s = watch.summarize(1, 2, base, new)
        names = {r["name"]: r["count"] for r in s["by_parent"]}
        self.assertEqual(names, {"launchd": 1, watch.UNKNOWN: 1})
        self.assertEqual(watch.UNKNOWN, "（父进程已退出，无法归并）")

    def test_unread_options_and_inexact_total_are_said(self):
        s = {"secs": 10, "total_new": 40, "seen": 4, "total_exact": False, "by_parent": [
            {"name": "app", "count": 4, "top_children": {"zsh": 4},
             "shells": [{"flags": "?", "times": 4, "procs_each": 0, "interval_s": 2.5}]}]}
        text = watch.render_text(s)
        self.assertIn("至少 40 个", text)
        self.assertIn("没读到选项", text)

    def test_shell_flags(self):
        self.assertEqual(watch.shell_flags(["zsh", "-ilc", "echo $SECRET"]), "-ilc")
        self.assertEqual(watch.shell_flags(["bash", "-l", "-c", "-not a flag"]), "-l -c")
        self.assertEqual(watch.shell_flags(["sh", "--login", "x"]), "--login")
        self.assertEqual(watch.shell_flags([]), "")
        # nothing after the script or the -c text is kept: it belongs to that script and may be a secret
        self.assertEqual(watch.shell_flags(["bash", "/x/tool", "--no-rehash", "-p", "hunter2"]), "")
        self.assertEqual(watch.shell_flags(["zsh", "-c", "-l", "cmd", "--token=abc", "-p"]), "-c -l")
        self.assertEqual(watch.shell_flags(["zsh", "-o", "promptsubst", "-x", "-l", "-i", "-c", "true"]), "-o -x -l -i -c")
        self.assertEqual(watch.shell_flags(["bash", "--rcfile", "/some/path", "-i"]), "")
        self.assertEqual(watch.shell_flags(["sh", "--password=abc", "-c", "x"]), "-c")
        # a cluster with letters that are no known option is not copied, and does not end the parsing
        self.assertEqual(watch.shell_flags(["bash", "-phunter2", "run.sh"]), "")
        self.assertEqual(watch.shell_flags(["zsh", "-y", "-i", "-c", "x"]), "-i -c")
        self.assertEqual(watch.shell_flags(["bash", "-O", "extglob", "-i"]), "-i")
        self.assertEqual(watch.shell_flags(["zsh", "-ii", "-c", "x"]), "-c")
        self.assertTrue(watch.reads_rc("-ilc"))
        self.assertTrue(watch.reads_rc("-l -i -c"))
        self.assertTrue(watch.reads_rc("--interactive"))
        self.assertFalse(watch.reads_rc("-c -l"))  # login but not interactive: ~/.zshrc is not read
        self.assertFalse(watch.reads_rc("--login"))
        self.assertFalse(watch.reads_rc("-c"))
        self.assertFalse(watch.reads_rc(""))
        self.assertFalse(watch.reads_rc("+i -c"))  # +i switches the option off
        self.assertIs(watch.reads_rc, schema.reads_rc)  # the report decides "interactive" with the same function

    def test_render_text(self):
        base, new = observed()
        text = watch.render_text(watch.summarize(80, 10, base, new))
        self.assertIn("60%", text)
        self.assertIn("漏掉", text)
        self.assertIn("spawn_audit.py shell", text)
        self.assertIn("barapp", text)
        self.assertIn("每 75 秒", text)
        quiet = watch.render_text({"secs": 5, "total_new": 0, "seen": 0, "by_parent": []})
        self.assertNotIn("spawn_audit.py shell", quiet)


class LiveWatchTest(unittest.TestCase):
    def test_pgid_reads_the_process_group(self):
        self.assertEqual(proctrack.pgid(os.getpid()), os.getpgrp())
        self.assertIsNone(proctrack.pgid(2 ** 30))

    def test_pgid_without_libproc_is_none(self):
        with mock.patch.object(proctrack, "lp", None):
            self.assertIsNone(proctrack.pgid(os.getpid()))

    def test_collect_machine(self):
        """20 processes started during the window must all be in the machine-wide total; being our own
        descendants, none of them may show up in the per-parent breakdown."""
        stop = threading.Event()
        started = []

        def spawn():
            time.sleep(0.3)
            for _ in range(20):
                p = subprocess.Popen(["/bin/sleep", "0.3"])
                started.append(p)
                time.sleep(0.03)
            stop.set()
        t = threading.Thread(target=spawn)
        t.start()
        real_observe, seen_new = watch.observe, {}

        def observe(*a, **kw):
            base, new = real_observe(*a, **kw)
            seen_new.update(new)
            return base, new
        try:
            with mock.patch.object(watch, "observe", side_effect=observe):
                s = watch.collect(secs=2.5)
        finally:
            t.join()
            for p in started:
                p.wait()
        self.assertTrue(stop.is_set())
        self.assertEqual(schema.validate_section("watch", s), [])
        if s.get("total_exact", True):
            self.assertGreaterEqual(s["total_new"], 20 + s["seen"])
        ours = {p.pid for p in started} & set(seen_new)
        self.assertGreaterEqual(len(ours), 15)  # each lives 0.3 s, polls are 0.05 s apart: the polling sees them
        self.assertLessEqual(s["seen"], len(seen_new) - len(ours))  # ...and the breakdown leaves them out
        out = json.dumps(s, ensure_ascii=False) + watch.render_text(s)
        user = pwd.getpwuid(os.getuid()).pw_name
        self.assertNotIn("/Users/" + user, out)
        self.assertIsNone(re.search(r"(?<![A-Za-z0-9_.-])%s(?![A-Za-z0-9_-])" % re.escape(user), out))

    def test_collect_root(self):
        p = subprocess.Popen(["/bin/sh", "-c", "/bin/sleep 0.4; /bin/sleep 0.4; /bin/sleep 0.4"])
        try:
            s = watch.collect(secs=1.5, root=p.pid)
        finally:
            p.wait()
        self.assertEqual(schema.validate_section("watch", s), [])
        self.assertGreaterEqual(s["seen"], 1)
        self.assertEqual(len(s["by_parent"]), 1)
        self.assertIn(s["by_parent"][0]["name"], ("sh", "bash"))  # macOS /bin/sh hands over to bash, same pid
        self.assertEqual(list(s["by_parent"][0]["top_children"]), ["sleep"])


if __name__ == "__main__":
    unittest.main()
