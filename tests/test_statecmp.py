import hashlib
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
from sa import shellstart, statecmp

FIX = os.path.join(ROOT, "tests", "fixtures", "statecmp")
HOME = os.path.expanduser("~")


def fixture(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return statecmp.parse_probe(fh.read())


def by_key(rows):
    return {r["key"]: r for r in rows}


class ParseAndDiffTest(unittest.TestCase):
    def setUp(self):
        self.old, self.new = fixture("old.txt"), fixture("new.txt")

    def test_parse_stops_at_end_marker(self):
        self.assertEqual(sorted(self.old), sorted(k for k, _ in statecmp.SECTIONS))
        self.assertNotIn("trailing noise after the end marker", json.dumps(self.old))

    def test_same_state_has_no_difference(self):
        rows = statecmp.compare_states(self.old, self.old)
        self.assertTrue(all(r["same"] for r in rows))

    def test_path_differences_are_listed_by_directory(self):
        row = statecmp.diff_section("path", ["/a:/b:/c"], ["/fast:/a:/b:/c"])
        self.assertFalse(row["same"])
        self.assertEqual((row["removed"], row["added"], row["reordered"]), ([], ["/fast（排第 1 位）"], False))
        row = statecmp.diff_section("path", ["/a:/b:/c"], ["/b:/a"])
        self.assertEqual((row["removed"], row["added"], row["reordered"]), (["/c"], [], True))
        text = statecmp.render_text({"old": "o", "new": "n", "exit_code": 2, "modes": [
            {"mode": "tty", "secs": 0.1, "error": None, "same": False, "sections": [row]}]})
        self.assertIn("少了 1 个：/c", text)
        self.assertIn("先后顺序变了", text)
        self.assertTrue(statecmp.diff_section("path", ["/a:/b"], ["/a:/b"])["same"])

    def test_fnm_multishell_path_is_not_a_difference(self):
        rows = by_key(statecmp.compare_states(self.old, self.new))
        self.assertTrue(rows["path"]["same"])

    def test_differences_are_names_only(self):
        rows = by_key(statecmp.compare_states(self.old, self.new))
        self.assertEqual(rows["exported"]["removed"], ["STARSHIP_SESSION_KEY", "STARSHIP_SHELL"])
        self.assertEqual(rows["values"]["changed"], ["EDITOR"])
        self.assertEqual(rows["values"]["removed"], [])  # one-sided names are reported under "exported" only
        self.assertEqual(rows["functions"]["removed"], ["prompt_starship_precmd"])
        self.assertEqual(rows["functions"]["changed"], ["mkcd"])
        self.assertEqual(rows["options"]["removed"], ["promptsubst"])
        self.assertEqual(rows["bindkeys"]["changed"], ['main "^R"'])  # keymap + key sequence, never the binding
        self.assertEqual(rows["bindkeys"]["removed"], ['main "^Xm"'])
        self.assertEqual(rows["widgets"]["removed"], ["fzf-history-widget"])
        self.assertEqual(rows["hooks"]["changed"], ["precmd"])
        self.assertTrue(rows["aliases"]["same"])
        self.assertTrue(rows["completions"]["same"])
        self.assertEqual(rows["prompts"]["changed"], ["PROMPT"])  # only which prompt changed, no text
        self.assertEqual(rows["process"]["changed"], ["umask"])
        self.assertTrue(rows["limits"]["same"])
        self.assertEqual(rows["zstyle"]["changed"], ["zstyle menu #a1b2c3"])
        self.assertEqual(rows["traps"]["removed"], ["trap EXIT"])
        self.assertEqual((rows["params"]["changed"], rows["params"]["added"]), (["HISTSIZE"], ["SA_EXTRA"]))
        self.assertNotIn("old_text", rows["prompts"])
        dumped = json.dumps(rows, ensure_ascii=False)
        for content in ("d2-changed", "f3-changed", "b1-changed", "b3", "h1-changed", "p1-changed", "u1-changed",
                        "z1-changed", "q1-changed"):  # digests
            self.assertNotIn(content, dumped)

    def test_exit_codes(self):
        def result(notty, tty, error=None):
            return {"modes": [{"mode": "notty", "same": notty, "error": error}, {"mode": "tty", "same": tty, "error": None}]}

        self.assertEqual(statecmp.exit_code(result(True, True)), 0)
        self.assertEqual(statecmp.exit_code(result(False, True)), 1)
        self.assertEqual(statecmp.exit_code(result(True, False)), 2)
        self.assertEqual(statecmp.exit_code(result(False, False)), 2)
        self.assertEqual(statecmp.exit_code(result(False, True, error="x")), 4)

    def test_render_text(self):
        rows = statecmp.compare_states(self.old, self.new)
        result = {"old": "~/.zshrc.bak", "new": "~/.zshrc", "exit_code": 1,
                  "modes": [{"mode": "notty", "same": False, "error": None, "secs": 1.0, "sections": rows},
                            {"mode": "tty", "same": True, "error": None, "secs": 1.0,
                             "sections": statecmp.compare_states(self.new, self.new)}]}
        text = statecmp.render_text(result)
        self.assertIn("少了 2 个：STARSHIP_SESSION_KEY，STARSHIP_SHELL", text)
        self.assertIn("【终端窗口里的 shell】全部一致", text)
        self.assertIn(statecmp.MEANING[1], text)
        for code in (0, 1, 2, 4):
            self.assertTrue(statecmp.MEANING[code])
        self.assertNotIn("f3-changed", text)

    def test_probe_writes_only_to_the_pipe(self):
        script = statecmp.probe_script(7)
        self.assertIn(">&7", script)
        self.assertIn(statecmp.END, script)
        # no redirection into a file: only the inherited fd and /dev/null (and the process substitution that digests
        # the traps: the shell's own `trap` output goes to that perl, whose output goes to the fd)
        for target in re.findall(r">\|?\s*([^&\s][^\s]*)", script):
            self.assertIn(target, ("/dev/null", ">(/usr/bin/perl"))
        self.assertEqual(script.count("/usr/bin/perl"), 2)  # all content is digested inside the shell: one perl for
        # the rows, one for the traps (a subshell does not have the shell's own EXIT trap to show)
        for raw in ("bindkey -L", "${(V)PROMPT}"):  # no binding or prompt text goes out as it is
            self.assertNotIn(raw, script)

    def test_exit_0_says_only_what_was_compared(self):
        self.assertNotIn("没有改变 shell 的行为", statecmp.MEANING[0])
        self.assertIn("比较的这些项", statecmp.MEANING[0])
        self.assertIn(statecmp.NOT_COMPARED, statecmp.MEANING[0])
        for name in ("commands", "zsh_scheduled_events"):  # left out whole, so an explicit `hash` or `sched` is not seen
            self.assertIn(name, statecmp.EXCLUDED)
        self.assertIn("hash", statecmp.NOT_COMPARED)
        self.assertIn("sched", statecmp.NOT_COMPARED)

    def test_exit_1_does_not_say_the_terminal_group_is_completely_identical(self):
        self.assertNotIn("完全一致", statecmp.MEANING[1])
        self.assertIn("比较的这些项", statecmp.MEANING[1])

    def test_a_section_the_probe_did_not_print_is_not_a_silent_same(self):
        whole = dict(self.old)
        partial = {k: v for k, v in self.old.items() if k != "traps"}
        with tempfile.TemporaryDirectory() as home, mock.patch.object(shellstart, "HOME", home):
            old = os.path.join(home, "old.zsh")
            open(old, "w").close()
            with mock.patch.object(statecmp, "state", side_effect=[(whole, None), (partial, None)] * 2):
                result = statecmp.compare(old, old)
        self.assertEqual(result["exit_code"], 4)
        self.assertIn("trap", result["modes"][0]["error"])

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            statecmp.compare("/nonexistent/rc")

    def test_default_new_rc_missing_says_so(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.object(shellstart, "HOME", home):
            old = os.path.join(home, "old.zsh")
            open(old, "w").close()
            with self.assertRaises(FileNotFoundError) as cm:
                statecmp.compare(old)
        self.assertIn("默认比较 ~/.zshrc，这台机器上没有这个文件", str(cm.exception))
        self.assertIn("第二个参数", str(cm.exception))


class StateCompareLiveTest(unittest.TestCase):
    """Starts real shells on this machine."""

    def check_private(self, result):
        text = json.dumps(result, ensure_ascii=False) + statecmp.render_text(result)
        self.assertEqual(private_hits(text), [])

    def test_same_file_is_identical(self):
        rc = os.path.join(HOME, ".zshrc")
        if not os.path.isfile(rc):
            self.skipTest("no ~/.zshrc")
        result = statecmp.compare(rc, rc)
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))
        terminal = {m["mode"]: by_key(m["sections"])["terminal"]["new_text"] for m in result["modes"]}
        self.assertEqual(terminal, {"notty": "无", "tty": "有"})
        self.check_private(result)


SYNTH = ("zqSynthBindSecret41", "synth-host-q7z", "zqSynthPromptSecret52", "zqSynthAliasSecret63",
         "zqSynthFuncSecret74", "zqSynthEnvSecret85")
OLD_RC = r"""
bindkey -s '^Xm' 'mysql -uroot -pzqSynthBindSecret41\n'
bindkey -M vicmd -s 'Q' 'zqSynthBindSecret41'
PROMPT='%n@synth-host-q7z zqSynthPromptSecret52 %~ %# '
RPROMPT='zqSynthPromptSecret52'
alias dbc=$'psql zqSynthAliasSecret63\nzqSynthAliasSecret63\tR\tx\tzqSynthAliasSecret63'
alias nul=$'a\0zqSynthAliasSecret63'
mkcd() { print -r -- zqSynthFuncSecret74 }
export SA_SYNTH_TOKEN=zqSynthEnvSecret85
export SA_SYNTH_KEEP=$'zqSynthEnvSecret85\nS\tvalues'
"""
NEW_RC = """
PROMPT='%~ %# '
export SA_SYNTH_KEEP=changed
mkcd() { print -r -- other }
"""
# Hangs: a background job (its own process group when job control is on) plus `wait`. Records both pids.
HANG_RC = """
/bin/sleep 60 &
print -r -- $! $$ >> {pids}
wait
"""


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class StateCompareLiveFakeRcTest(unittest.TestCase):
    """Starts real shells with rc files written here. The home directory is the real one: the user's own ~/.zshenv,
    ~/.zprofile and ~/.zlogin still run, as in a real compare (hence Live in the name)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="sa-statecmp-test-")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def rc(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def recorded_pids(self):
        path = os.path.join(self.dir, "pids")
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return [int(x) for x in fh.read().split()]

    def assert_all_gone(self, pids):
        self.assertTrue(pids)
        deadline = time.monotonic() + 3.0
        while any(alive(p) for p in pids) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual([p for p in pids if alive(p)], [])

    def test_no_value_reaches_the_output(self):
        result = statecmp.compare(self.rc("old.zsh", OLD_RC), self.rc("new.zsh", NEW_RC))
        text = json.dumps(result, ensure_ascii=False) + statecmp.render_text(result)
        for secret in SYNTH:
            self.assertNotIn(secret, text)
        self.assertEqual(result["exit_code"], 2, statecmp.render_text(result))
        for m in result["modes"]:
            rows = by_key(m["sections"])
            self.assertIn('main "^Xm"', rows["bindkeys"]["removed"])
            self.assertIn('vicmd "Q"', rows["bindkeys"]["removed"])
            self.assertEqual(rows["prompts"]["changed"], ["PROMPT", "RPROMPT"])
            self.assertEqual(rows["aliases"]["removed"], ["dbc", "nul"])
            self.assertEqual(rows["functions"]["changed"], ["mkcd"])
            self.assertEqual(rows["exported"]["removed"], ["SA_SYNTH_TOKEN"])
            self.assertEqual(rows["values"]["changed"], ["SA_SYNTH_KEEP"])
            self.assertTrue(rows["options"]["same"] and rows["hooks"]["same"] and rows["path"]["same"])

    def test_rc_that_exits_is_not_called_a_hang(self):
        result = statecmp.compare(self.rc("exit.zsh", "export PLAIN=1\nexit 0\n"), self.rc("new.zsh", NEW_RC))
        self.assertEqual(result["exit_code"], 4)
        text = statecmp.render_text(result)
        for m in result["modes"]:
            self.assertIn("用旧配置启动的 shell，探针的输出没送回来", m["error"])
            self.assertNotIn("用新配置", m["error"])
        self.assertNotIn("秒内没有结束", text)

    def test_timeout_kills_the_whole_session(self):
        rc = self.rc("hang.zsh", HANG_RC.format(pids=os.path.join(self.dir, "pids")))
        with mock.patch.object(statecmp, "START_SECS", 1.5):
            result = statecmp.compare(rc, self.rc("new.zsh", NEW_RC))  # only the old side hangs: it is what gets killed
        self.assertEqual(result["exit_code"], 4)
        for m in result["modes"]:
            self.assertIn("秒内没有结束", m["error"])
            self.assertIn("旧", m["error"])
            self.assertNotIn("新", m["error"])
        pids = self.recorded_pids()
        self.assertEqual(len(pids), 4)  # 2 modes x (job, shell)
        self.assert_all_gone(pids)

    def test_ctrl_c_kills_the_whole_session_and_removes_the_temp_dir(self):
        rc = self.rc("hang.zsh", HANG_RC.format(pids=os.path.join(self.dir, "pids")))
        tmp = os.path.join(self.dir, "tmp")
        os.mkdir(tmp)
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from sa import statecmp; "
                "statecmp.compare(sys.argv[2], sys.argv[2])")
        child = subprocess.Popen([sys.executable, "-c", code, os.path.join(ROOT, "scripts"), rc],
                                 env=dict(os.environ, TMPDIR=tmp), stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 20
            while not self.recorded_pids() and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertTrue(self.recorded_pids(), "the measured shell never started")
            self.assertTrue(os.listdir(tmp))  # the wrapper directory exists while the shell runs
            child.send_signal(signal.SIGINT)
            child.wait(timeout=20)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
        self.assert_all_gone(self.recorded_pids())
        self.assertEqual(os.listdir(tmp), [])


class StateCompareZdotdirTest(unittest.TestCase):
    """Start-up files that move ZDOTDIR must not take the start away from the wrapper (which swaps the rc in) and must
    see the ZDOTDIR they would see in a normal start. A synthetic home; both ways of starting."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sa-statecmp-home-")
        self.addCleanup(shutil.rmtree, self.home, True)
        patch = mock.patch.object(shellstart, "HOME", self.home)
        patch.start()
        self.addCleanup(patch.stop)

    def write(self, rel, text):
        path = os.path.join(self.home, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_a_zprofile_that_sets_zdotdir_does_not_hide_a_difference(self):
        self.write(".zprofile", "export ZDOTDIR=$HOME/zdot\n")
        self.write("zdot/.zshrc", "alias real=1\n")
        old = self.write("old.zsh", "alias old=1\nexport OLDVAR=1\n")
        new = self.write("new.zsh", "alias new=1\nexport NEWVAR=1\n")
        result = statecmp.compare(old, new)
        self.assertEqual(result["exit_code"], 2, statecmp.render_text(result))
        for m in result["modes"]:
            rows = by_key(m["sections"])
            self.assertEqual(rows["aliases"]["removed"], ["old"], m["mode"])
            self.assertEqual(rows["aliases"]["added"], ["new"], m["mode"])
            self.assertEqual(rows["exported"]["added"], ["NEWVAR"], m["mode"])

    def test_the_zprofile_of_a_moved_zdotdir_finds_its_own_files(self):
        self.write(".zshenv", "export ZDOTDIR=$HOME/.config/zsh\n")
        self.write(".config/zsh/.zprofile", 'source "$ZDOTDIR/env.zsh"\n')
        self.write(".config/zsh/env.zsh", "export FROMPROFILE=1\n")
        # env.zsh is only found if the .zprofile sees the ZDOTDIR the .zshenv chose; then the old rc defines nothing
        old = self.write("old.zsh", "[[ -n $FROMPROFILE ]] || alias missing=1\n")
        new = self.write("new.zsh", "\n")
        result = statecmp.compare(old, new)
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))


class StateCompareKindsTest(unittest.TestCase):
    """Every kind of state the probe compares: a difference in it must be found, in both ways of starting. A
    synthetic home, so the result does not depend on the machine's own start-up files."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sa-statecmp-home-")
        self.addCleanup(shutil.rmtree, self.home, True)
        patch = mock.patch.object(shellstart, "HOME", self.home)
        patch.start()
        self.addCleanup(patch.stop)

    def rc(self, name, text):
        path = os.path.join(self.home, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    SECRET = "zqSynthPlainSecret96"
    # one old and one new file that differ in every kind of state the probe looks at: one compare (four shell starts)
    # instead of one per kind, and each section has to name its own difference
    OLD = ("umask 022\nHISTSIZE=1000\nSA_PLAIN=" + SECRET + "\nSA_LIST=(a 'b c')\ntypeset -A SA_MAP=(k v)\n"
           "zstyle ':completion:*' menu no\ntrap 'echo bye' EXIT\nexport TERM=xterm-256color\n")
    NEW = ("umask 077\ncd /\nulimit -n 64\nHISTSIZE=1\nSA_PLAIN=other\nSA_NEW=1\nSA_LIST=(a b c)\n"
           "typeset -A SA_MAP=(k w)\nzstyle ':completion:*' menu select\ntrap 'echo other' EXIT\n"
           "trap 'echo " + SECRET + "' HUP\nexport TERM=dumb\n")

    def test_every_kind_of_state_is_compared_in_both_ways_of_starting(self):
        result = statecmp.compare(self.rc("old.zsh", self.OLD), self.rc("new.zsh", self.NEW))
        self.assertEqual(result["exit_code"], 2, statecmp.render_text(result))
        zstyle_name = "zstyle menu #" + hashlib.sha256(b"':completion:*'").hexdigest()[:6]
        expected = [  # (section, field, a name that must be listed there)
            ("process", "changed", "umask"), ("process", "changed", "cwd"),
            ("limits", "changed", "ulimit -n"),
            ("zstyle", "changed", zstyle_name),
            ("traps", "changed", "trap EXIT"), ("traps", "added", "trap HUP"),
            ("params", "changed", "HISTSIZE"), ("params", "changed", "SA_PLAIN"), ("params", "changed", "SA_LIST"),
            ("params", "changed", "SA_MAP"), ("params", "added", "SA_NEW"),
            ("values", "changed", "TERM"),
        ]
        for m in result["modes"]:
            self.assertIsNone(m["error"], m)
            rows = by_key(m["sections"])
            for key, field, name in expected:
                with self.subTest(mode=m["mode"], section=key, name=name):
                    self.assertFalse(rows[key]["same"])
                    self.assertIn(name, rows[key][field])
        text = json.dumps(result, ensure_ascii=False) + statecmp.render_text(result)
        self.assertNotIn(self.SECRET, text)  # no value reaches the output, whatever kind of state it was in
        self.assertNotIn(":completion", text)

    def test_zstyle_e_styles_under_one_pattern_are_told_apart(self):
        # `zstyle -L` prints an -e style as "zstyle -e PATTERN STYLE CODE": the flag is part of the name, the pattern
        # is only a digest, and two -e styles under one pattern are two items
        dg = hashlib.sha256(b":plugin:x").hexdigest()[:6]  # zsh prints a plain pattern without the quotes
        old = self.rc("old.zsh", "zstyle -e ':plugin:x' s1 'reply=(old)'\nzstyle -e ':plugin:x' s2 'reply=(y)'\n"
                                 "zstyle ':plugin:x' s3 plain\n")
        new = self.rc("new.zsh", "zstyle -e ':plugin:x' s1 'reply=(CHANGED)'\nzstyle -e ':plugin:x' s2 'reply=(y)'\n"
                                 "zstyle -e ':plugin:x' s3 'reply=(plain)'\n")
        result = statecmp.compare(old, new)
        self.assertEqual(result["exit_code"], 2, statecmp.render_text(result))
        for m in result["modes"]:
            self.assertIsNone(m["error"], m)
            row = by_key(m["sections"])["zstyle"]
            self.assertEqual(row["changed"], ["zstyle -e s1 #" + dg])  # s2 did not change, s1 did
            self.assertEqual(row["added"], ["zstyle -e s3 #" + dg])  # plain -> -e is a different item
            self.assertEqual(row["removed"], ["zstyle s3 #" + dg])
        text = json.dumps(result, ensure_ascii=False) + statecmp.render_text(result)
        self.assertNotIn("plugin", text)  # no pattern text in the output

    def test_a_start_up_file_that_takes_fd_3_to_9_gets_no_probe_output(self):
        # start-up files keep log files on these fds; the probe's pipe must not be any of them
        log = os.path.join(self.home, "debug.log")
        rc = self.rc("fds.zsh", "".join("exec %d>>$HOME/debug.log\n" % fd for fd in range(3, 10)) + "export EDITOR=vi\n")
        result = statecmp.compare(rc, rc)
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))
        with open(log) as fh:
            self.assertEqual(fh.read(), "")

    def test_nothing_came_back_does_not_blame_a_hang_or_one_cause(self):
        result = statecmp.compare(self.rc("exit.zsh", "exit 0\n"), self.rc("new.zsh", "\n"))
        self.assertEqual(result["exit_code"], 4)
        for m in result["modes"]:
            self.assertIn("探针的输出没送回来", m["error"])
            self.assertIn("exit", m["error"])  # the usual cause is still named, as a cause
            self.assertNotIn("用新配置", m["error"])

    def test_a_file_compared_with_itself_is_identical(self):
        rc = self.rc("all.zsh", "umask 077\ncd /\nulimit -n 64\nzstyle ':completion:*' menu select\n"
                                "trap 'echo bye' EXIT\ntrap 'echo hup' HUP\nHISTSIZE=7\nSA_LIST=(a 'b c')\n"
                                "typeset -A SA_MAP=(k v z y)\nexport TERM=dumb\n")
        result = statecmp.compare(rc, rc)
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))


    def test_a_file_with_compinit_is_identical_to_itself_with_and_without_a_dump(self):
        # compinit rebuilds the completion dump when it is missing or stale, and loads it otherwise: of two shells
        # started one after the other, one rebuilds and the other loads, and the two must still look the same
        os.mkdir(os.path.join(self.home, ".zfunc"))
        rc = self.rc("comp.zsh", "fpath=($HOME/.zfunc $fpath)\nautoload -Uz compinit && compinit\n")
        self.assertEqual([n for n in os.listdir(self.home) if n.startswith(".zcompdump")], [])
        result = statecmp.compare(rc, rc)  # no dump yet: the first start builds it, the next loads it
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))
        self.assertTrue([n for n in os.listdir(self.home) if n.startswith(".zcompdump")])
        result = statecmp.compare(rc, rc)  # the dump is there: every start loads it
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))
        with open(os.path.join(self.home, ".zfunc", "_sa_synth"), "w") as fh:
            fh.write("#compdef sa-synth\n_sa_synth() {}\n")
        result = statecmp.compare(rc, rc)  # fpath gained a completion file: the dump is stale
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))


class StateCompareVolatileTest(unittest.TestCase):
    """A start-up file that stores something that changes on every start (a time, a random number) in a variable: the
    two sides differ even for the same file. The tool starts the old file once more to tell, and sets those aside."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sa-statecmp-volatile-")
        self.addCleanup(shutil.rmtree, self.home, True)
        patch = mock.patch.object(shellstart, "HOME", self.home)
        patch.start()
        self.addCleanup(patch.stop)

    def rc(self, name, text):
        path = os.path.join(self.home, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    STAMPS = "zmodload zsh/datetime\nPLAIN_STAMP=$EPOCHREALTIME\nexport EXPORTED_RAND=$RANDOM$RANDOM\n"

    def volatile(self, mode):
        return {v["key"]: v["names"] for v in mode["volatile"]}

    def test_values_that_change_on_every_start_do_not_make_a_file_differ_from_itself(self):
        rc = self.rc("a.zsh", self.STAMPS + "export STABLE=1\n")
        with mock.patch.object(statecmp, "state", wraps=statecmp.state) as state:
            result = statecmp.compare(rc, rc)
        self.assertEqual(state.call_count, 6)  # per way of starting: old, new, and the old one once more
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))
        for m in result["modes"]:
            self.assertEqual(self.volatile(m), {"params": ["PLAIN_STAMP"], "values": ["EXPORTED_RAND"]})
        text = statecmp.render_text(result)
        self.assertIn("每次启动都会变", text)
        self.assertIn("PLAIN_STAMP", text)  # listed by name, once per way of starting
        self.assertIn("EXPORTED_RAND", text)
        self.assertIn("没有计入结论", text)
        self.assertIn("没法比较", text)
        self.assertEqual(private_hits(json.dumps(result, ensure_ascii=False) + text), [])

    def test_a_stable_difference_is_still_found_and_a_removed_volatile_one_is_a_difference(self):
        old = self.rc("old.zsh", self.STAMPS + "export STABLE=1\nPLAIN_STABLE=1\n")
        new = self.rc("new.zsh", "zmodload zsh/datetime\nexport EXPORTED_RAND=$RANDOM$RANDOM\nexport STABLE=2\nPLAIN_STABLE=2\n")
        result = statecmp.compare(old, new)
        self.assertEqual(result["exit_code"], 2, statecmp.render_text(result))
        for m in result["modes"]:
            rows = by_key(m["sections"])
            self.assertEqual(rows["values"]["changed"], ["STABLE"])  # EXPORTED_RAND is set aside, STABLE is not
            self.assertEqual(rows["params"]["changed"], ["PLAIN_STABLE"])
            self.assertEqual(rows["params"]["removed"], ["PLAIN_STAMP"])  # gone on one side: a difference as before
            self.assertEqual(self.volatile(m), {"values": ["EXPORTED_RAND"]})

    def test_no_volatile_name_means_no_extra_start(self):
        rc = self.rc("a.zsh", "export STABLE=1\nPLAIN_STABLE=1\n")
        other = self.rc("b.zsh", "export STABLE=2\nPLAIN_STABLE=1\n")
        with mock.patch.object(statecmp, "state", wraps=statecmp.state) as state:
            self.assertEqual(statecmp.compare(rc, rc)["exit_code"], 0)
            self.assertEqual(state.call_count, 4)  # nothing differs: no second start of the old file
        with mock.patch.object(statecmp, "state", wraps=statecmp.state) as state:
            result = statecmp.compare(rc, other)
            self.assertEqual(state.call_count, 6)  # a difference: the old file is started once more to check it
        self.assertEqual(result["exit_code"], 2)
        for m in result["modes"]:
            self.assertEqual(m["volatile"], [])
            self.assertEqual(by_key(m["sections"])["values"]["changed"], ["STABLE"])

    def test_an_extra_start_that_fails_is_an_unfinished_compare_not_a_swallowed_difference(self):
        old, new = fixture("old.txt"), fixture("new.txt")
        answers = [(old, None), (new, None), (None, "timeout")] * 2
        with tempfile.TemporaryDirectory() as home, mock.patch.object(shellstart, "HOME", home):
            a, b = (os.path.join(home, n) for n in ("a.zsh", "b.zsh"))
            for path in (a, b):
                open(path, "w").close()
            with mock.patch.object(statecmp, "state", side_effect=answers):
                result = statecmp.compare(a, b)
        self.assertEqual(result["exit_code"], 4)
        for m in result["modes"]:
            self.assertIn("旧", m["error"])
            self.assertIn("再启动一次", m["error"])
            self.assertEqual(m["sections"], [])


class StateCompareNoRcsTest(unittest.TestCase):
    """A start-up file that stops zsh reading any later file (`setopt no_rcs` in ~/.zshenv) means the file being
    compared was never read: the compare is not finished, and says no difference it did not measure. A synthetic home."""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sa-statecmp-norcs-")
        self.addCleanup(shutil.rmtree, self.home, True)
        patch = mock.patch.object(shellstart, "HOME", self.home)
        patch.start()
        self.addCleanup(patch.stop)

    def rc(self, name, text):
        path = os.path.join(self.home, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def assert_unfinished(self, result):
        self.assertEqual(result["exit_code"], 4, statecmp.render_text(result))
        text = json.dumps(result, ensure_ascii=False) + statecmp.render_text(result)
        for m in result["modes"]:
            self.assertEqual(m["sections"], [])  # no difference is written down
            self.assertIn("没有走到 .zshrc", m["error"])
            self.assertIn("旧", m["error"])
            self.assertIn("新", m["error"])
        self.assertNotIn("ZDOTDIR", text)
        self.assertNotIn("spawn-audit-", text)  # the wrapper's temporary directory is never in the output
        self.assertNotIn("变了", text)

    def test_a_file_that_zsh_never_reads_is_an_unfinished_compare(self):
        self.rc(".zshenv", "setopt no_rcs\n")
        rc = self.rc("a.zsh", "export A=1\n")
        self.assert_unfinished(statecmp.compare(rc, rc))
        self.assert_unfinished(statecmp.compare(rc, self.rc("b.zsh", "export A=2\n")))

    def test_a_normal_start_is_not_affected_and_leaks_no_wrapper_path(self):
        self.rc(".zshenv", "export FROM_ZSHENV=1\n")
        rc = self.rc("a.zsh", "export A=1\n")
        result = statecmp.compare(rc, rc)
        self.assertEqual(result["exit_code"], 0, statecmp.render_text(result))
        result = statecmp.compare(rc, self.rc("b.zsh", "export A=2\n"))
        self.assertEqual(result["exit_code"], 2, statecmp.render_text(result))
        text = json.dumps(result, ensure_ascii=False) + statecmp.render_text(result)
        self.assertNotIn("spawn-audit-", text)
        self.assertNotIn("ZDOTDIR", text)


if __name__ == "__main__":
    unittest.main()
