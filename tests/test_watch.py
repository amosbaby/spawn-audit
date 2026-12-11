import json
import os
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from support import private_hits  # noqa: E402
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


def rec(name, ppid, start, **extra):
    d = {"name": name, "ppid": ppid, "start": start}
    d.update(extra)
    return d


def merged(a, b):
    out = dict(a)
    out.update(b)
    return out


def kid(parent, start, t, name="sleep"):
    return {"name": name, "ppid": parent, "t": t, "flags": None, "orphan": False, "start": start}


# launchd <- git (an orphan's top) <- sh <- bash: the shape from a real case, built by hand
CHAIN_BASE = {1: rec("launchd", 0, 1.0), 100: rec("git", 1, 10.0), 200: rec("sh", 100, 20.0), 300: rec("bash", 200, 30.0)}


class AncestryTest(unittest.TestCase):
    def test_chain_is_walked_from_the_table_to_launchd(self):
        levels, broken = watch.ancestry(300, 40.0, CHAIN_BASE)
        self.assertIsNone(broken)
        self.assertEqual([(l["name"], l["pid"], l["start"]) for l in levels],
                         [("launchd", 1, 1.0), ("git", 100, 10.0), ("sh", 200, 20.0), ("bash", 300, 30.0)])
        # launchd is the top even when the table never listed pid 1
        table = {k: v for k, v in CHAIN_BASE.items() if k != 1}
        self.assertEqual([l["name"] for l in watch.ancestry(300, 40.0, table)[0]], ["launchd", "git", "sh", "bash"])

    def test_parent_missing_from_the_table_is_said_not_guessed(self):
        self.assertEqual(watch.ancestry(999, 40.0, CHAIN_BASE), ([], "exited"))
        table = merged(CHAIN_BASE, {300: rec("bash", 77, 30.0)})  # bash's own parent is not in the records
        levels, broken = watch.ancestry(300, 40.0, table)
        self.assertEqual((broken, [l["name"] for l in levels]), ("exited", ["bash"]))

    def test_reused_pid_does_not_join_the_wrong_chain(self):
        # 300 is recorded as started at 50, after its supposed child (40): a different process has the pid now
        table = merged(CHAIN_BASE, {300: rec("bash", 200, 50.0)})
        self.assertEqual(watch.ancestry(300, 40.0, table), ([], "reused"))
        # further up: sh (20) cannot have a parent (git) that started at 25
        table = merged(CHAIN_BASE, {100: rec("git", 1, 25.0)})
        levels, broken = watch.ancestry(300, 40.0, table)
        self.assertEqual((broken, [l["name"] for l in levels]), ("reused", ["sh", "bash"]))
        # a loop in stale records is cut too
        loop = {5: rec("a", 6, None), 6: rec("b", 5, None)}
        self.assertEqual(watch.ancestry(5, None, loop)[1], "reused")

    def test_unknown_start_times_are_not_held_against_the_link(self):
        table = {k: dict(v, start=None) for k, v in CHAIN_BASE.items()}
        levels, broken = watch.ancestry(300, None, table)
        self.assertIsNone(broken)
        self.assertEqual(len(levels), 4)


class ChainSummaryTest(unittest.TestCase):
    def summary(self, extra_base=None, new=None, **kw):
        base = merged(CHAIN_BASE, (extra_base or {}))
        if new is None:
            new = {1000 + k: kid(300, 40.0 + k, 0.5 + k) for k in range(6)}  # six sleeps started by bash 300
        return watch.summarize(10, 6, base, new, **kw)

    def test_grouped_by_chain_shape_with_counts_and_pids(self):
        base_more = {400: rec("bash", 1, 31.0), 500: rec("Terminal", 1, 5.0)}
        new = {1000 + k: kid(300, 40.0 + k, 0.5 + k) for k in range(6)}
        new.update({2000: kid(400, 60.0, 3.0, "ls"), 2001: kid(400, 61.0, 4.0, "ls")})
        new[3000] = kid(500, 62.0, 9.0, "zsh")
        s = watch.summarize(10, 9, merged(CHAIN_BASE, base_more), new)
        self.assertEqual(schema.validate_section("watch", s), [])
        shapes = [[l["name"] for l in c["levels"]] for c in s["chains"]]
        self.assertEqual(shapes, [["launchd", "git", "sh", "bash"], ["launchd", "bash"], ["launchd", "Terminal"]])
        top, second, third = s["chains"]
        self.assertEqual((top["count"], top["per_sec"], top["first_t"], top["last_t"]), (6, 0.6, 0.5, 5.5))
        self.assertEqual(top["children"], {"sleep": 6})
        self.assertEqual(top["levels"][-1], {"name": "bash", "n_pids": 1, "pids": [{"pid": 300, "start": 30.0}]})
        self.assertEqual([c["count"] for c in s["chains"]], [6, 2, 1])
        self.assertNotIn("chains_rest", s)

    def test_only_the_biggest_are_kept_and_the_rest_merged(self):
        base_more = {400: rec("bash", 1, 31.0), 500: rec("Terminal", 1, 5.0)}
        new = {1000 + k: kid(300, 40.0 + k, 0.5 + k) for k in range(6)}
        new.update({2000: kid(400, 60.0, 3.0, "ls"), 2001: kid(400, 61.0, 4.0, "ls"), 3000: kid(500, 62.0, 9.0, "zsh")})
        with mock.patch.object(watch, "TOP_CHAINS", 1):
            s = watch.summarize(10, 9, merged(CHAIN_BASE, base_more), new)
        self.assertEqual(len(s["chains"]), 1)
        self.assertEqual(s["chains_rest"], {"kinds": 2, "count": 3})
        self.assertEqual(schema.validate_section("watch", s), [])
        self.assertIn("另有 2 种链、共 3 个进程没列出", watch.render_text(s))

    def test_pids_per_level_are_listed_once_and_capped(self):
        base = dict(CHAIN_BASE)
        new = {}
        for k in range(8):  # eight different bash parents of the same shape, each starting one sleep
            base[400 + k] = rec("bash", 200, 31.0 + k)
            new[1000 + k] = kid(400 + k, 50.0 + k, 1.0 + k)
        new[1100] = kid(400, 59.0, 9.5)  # a second child of the first parent: the parent is listed once
        s = watch.summarize(10, 9, base, new)
        bash = s["chains"][0]["levels"][-1]
        self.assertEqual((bash["n_pids"], len(bash["pids"]), bash["pids"][0]["pid"]), (8, watch.CHAIN_PIDS, 400))
        self.assertIn("等共 8 个", watch.render_text(s))

    def test_orphan_hint_only_where_it_applies(self):
        base = merged(CHAIN_BASE, {400: rec("Finder", 1, 6.0), 410: rec("zsh", 1, 7.0), 420: rec("sh", 5000, 8.0)})
        new = {1000: kid(300, 40.0, 1.0), 1001: kid(400, 41.0, 2.0), 1002: kid(420, 42.0, 3.0)}
        s = watch.summarize(10, 3, base, new)
        by_top = {c["levels"][-1]["name"]: c for c in s["chains"]}
        self.assertTrue(by_top["bash"].get("orphan"))   # launchd -> git -> sh -> bash: the top below launchd is git
        self.assertNotIn("orphan", by_top["Finder"])      # launchd's own kind of child
        self.assertNotIn("orphan", by_top["sh"])          # its parent is gone: the chain says so, nothing is implied
        self.assertEqual(by_top["sh"]["broken"], "exited")
        text = watch.render_text(s)
        self.assertEqual(text.count("可能是遗留的孤儿进程"), 1)
        self.assertIn("再往上的父进程在被看到之前就退出了", text)
        # a bare shell straight under launchd is flagged too
        s2 = watch.summarize(10, 1, base, {1000: kid(410, 40.0, 1.0)})
        self.assertTrue(s2["chains"][0]["orphan"])
        # ... and nothing else is, when no chain has such a top
        s3 = watch.summarize(10, 1, base, {1000: kid(400, 40.0, 1.0)})
        self.assertNotIn("可能是遗留的孤儿进程", watch.render_text(s3))

    def test_orphan_that_was_already_reparented_has_no_known_parent(self):
        new = {1000: dict(kid(1, 40.0, 1.0), orphan=True)}  # seen under launchd, but in a dead process's group
        s = watch.summarize(10, 1, CHAIN_BASE, new)
        chain = s["chains"][0]
        self.assertEqual((chain["levels"], chain["broken"]), ([], "exited"))
        self.assertNotIn("orphan", chain)
        self.assertIn("（父进程已退出）", watch.render_text(s))
        self.assertEqual(schema.validate_section("watch", s), [])

    def test_alive_or_gone_is_said_per_pid(self):
        s = self.summary(alive=lambda pid, start: pid in (1, 300))
        levels = {l["name"]: l["pids"][0] for l in s["chains"][0]["levels"]}
        self.assertEqual({n: e["alive"] for n, e in levels.items()}, {"launchd": True, "git": False, "sh": False, "bash": True})
        text = watch.render_text(s)
        self.assertIn("pid 300", text)
        self.assertIn("还在运行", text)
        self.assertIn("已退出", text)
        self.assertEqual(schema.validate_section("watch", s), [])
        self.assertNotIn("alive", self.summary()["chains"][0]["levels"][0]["pids"][0])  # not asked: not claimed

    def test_text_shows_the_chain_top_down(self):
        text = watch.render_text(self.summary())
        self.assertIn("launchd → git → sh → bash", text)
        self.assertIn("起了：sleep×6", text)
        self.assertIn("约每秒 0.6 个", text)

    def test_reused_parent_is_a_separate_row_not_a_wrong_chain(self):
        base = merged(CHAIN_BASE, {300: rec("bash", 200, 90.0)})  # recorded start is later than the children's
        s = watch.summarize(10, 6, base, {1000: kid(300, 40.0, 1.0)})
        self.assertEqual((s["chains"][0]["levels"], s["chains"][0]["broken"]), ([], "reused"))
        self.assertIn("（pid 已被复用，到此为止）", watch.render_text(s))

    def test_no_command_line_reaches_the_chains(self):
        class Table(FakeProcTable):
            ARGV = ["bash", "/x/run.sh", "--password=hunter2", "-p", "FIXTURE_SECRET"]

            def __init__(self):
                self.i = 0
                self.polls = [{"t": 0.0, "procs": {}},
                              {"t": 1.0, "procs": {"300": ["bash", 200, self.ARGV], "301": ["sleep", 300, ["sleep", "--token=abc"]]}},
                              {"t": 2.0, "procs": {"300": ["bash", 200, self.ARGV], "301": ["sleep", 300, ["sleep", "--token=abc"]]}}]
                self.base = {1: ("launchd", 0), 200: ("sh", 1)}

            def start_time(self, pid):
                return {1: 1.0, 200: 20.0, 300: 30.0, 301: 31.0}.get(pid)

        pt = Table()
        base, new = watch.observe(2, interval=0.05, pt=pt, clock=pt.clock, sleep=pt.sleep)
        self.assertEqual(new[301]["start"], 31.0)
        self.assertEqual(base[200]["start"], 20.0)
        s = watch.summarize(2, 2, base, new)
        out = json.dumps(s) + watch.render_text(s) + json.dumps(base) + json.dumps(new)
        for secret in ("hunter2", "FIXTURE_SECRET", "run.sh", "--token", "--password"):
            self.assertNotIn(secret, out)
        self.assertIn(["launchd", "sh", "bash"], [[l["name"] for l in c["levels"]] for c in s["chains"]])

    def test_snapshot_shape_is_checked(self):
        s = self.summary()
        self.assertEqual(schema.validate_section("watch", s), [])
        old = {k: v for k, v in s.items() if k not in ("chains", "chains_rest")}  # a snapshot from before chains
        self.assertEqual(schema.validate_section("watch", old), [])
        s["chains"][0]["levels"][0]["pids"][0]["pid"] = "1"
        s["chains"][0]["broken"] = "gone"
        self.assertEqual(len(schema.validate_section("watch", s)), 2)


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
        self.assertEqual(private_hits(out), [])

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
        # the chain was written down while the parent was alive: its pid and name are in it
        parent = s["chains"][0]["levels"][-1]
        self.assertEqual(parent["pids"][0]["pid"], p.pid)
        self.assertEqual(parent["name"], s["by_parent"][0]["name"])
        self.assertIsNotNone(parent["pids"][0]["start"])
        self.assertIn("alive", parent["pids"][0])


if __name__ == "__main__":
    unittest.main()
