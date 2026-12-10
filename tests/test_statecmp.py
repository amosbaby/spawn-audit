import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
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


def private_bits():
    bits = [HOME, "/Users/", pwd.getpwuid(os.getuid()).pw_name]
    host = socket.gethostname().split(".")[0]
    if len(host) > 3:
        bits.append(host)
    return bits


class StateCompareLiveTest(unittest.TestCase):
    """Starts real shells on this machine."""

    def check_private(self, result):
        text = json.dumps(result, ensure_ascii=False) + statecmp.render_text(result)
        for bit in private_bits():
            self.assertNotIn(bit, text)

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


class StateCompareFakeRcTest(unittest.TestCase):
    """Starts real shells with rc files written here (the user's own ~/.zshenv etc. still run, as in a real compare)."""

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
            result = statecmp.compare(rc, rc)
        self.assertEqual(result["exit_code"], 4)
        for m in result["modes"]:
            self.assertIn("秒内没有结束", m["error"])
        pids = self.recorded_pids()
        self.assertEqual(len(pids), 8)  # 2 modes x 2 starts x (job, shell)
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

    def assert_found(self, old_text, new_text, key, expect, field="changed"):
        """compare two rc files; both modes must report `expect` in `field` of section `key`, and exit non-zero."""
        result = statecmp.compare(self.rc("old.zsh", old_text), self.rc("new.zsh", new_text))
        self.assertEqual(result["exit_code"], 2, statecmp.render_text(result))
        for m in result["modes"]:
            self.assertIsNone(m["error"], m)
            row = by_key(m["sections"])[key]
            self.assertFalse(row["same"], (m["mode"], key))
            self.assertIn(expect, row[field], (m["mode"], key))
        return result

    def test_umask(self):
        self.assert_found("umask 022\n", "umask 077\n", "process", "umask")

    def test_working_directory(self):
        self.assert_found("\n", "cd /\n", "process", "cwd")

    def test_resource_limits(self):
        self.assert_found("\n", "ulimit -n 64\n", "limits", "ulimit -n")

    def test_zstyle(self):
        result = self.assert_found("zstyle ':completion:*' menu no\n", "zstyle ':completion:*' menu select\n",
                                   "zstyle", "zstyle menu #" + hashlib.sha256(b"':completion:*'").hexdigest()[:6])
        self.assertNotIn(":completion", json.dumps(result, ensure_ascii=False) + statecmp.render_text(result))

    def test_exit_trap(self):
        self.assert_found("\n", "trap 'echo bye' EXIT\n", "traps", "trap EXIT", field="added")
        self.assert_found("trap 'echo bye' EXIT\n", "trap 'echo other' EXIT\n", "traps", "trap EXIT")
        self.assert_found("\n", "trap 'echo hup' HUP\n", "traps", "trap HUP", field="added")

    def test_unexported_parameters(self):
        self.assert_found("HISTSIZE=1000\n", "HISTSIZE=1\n", "params", "HISTSIZE")
        self.assert_found("\n", "SA_PLAIN=1\n", "params", "SA_PLAIN", field="added")
        self.assert_found("SA_LIST=(a 'b c')\n", "SA_LIST=(a b c)\n", "params", "SA_LIST")
        self.assert_found("typeset -A SA_MAP=(k v)\n", "typeset -A SA_MAP=(k w)\n", "params", "SA_MAP")

    def test_term_is_compared(self):
        self.assert_found("export TERM=xterm-256color\n", "export TERM=dumb\n", "values", "TERM")

    def test_no_value_reaches_the_output(self):
        secret = "zqSynthPlainSecret96"
        result = self.assert_found("SA_PLAIN=" + secret + "\n", "SA_PLAIN=other\ntrap 'echo " + secret + "' EXIT\n",
                                   "params", "SA_PLAIN")
        self.assertNotIn(secret, json.dumps(result, ensure_ascii=False) + statecmp.render_text(result))

    def test_a_start_up_file_that_takes_fd_3_to_9_gets_no_probe_output(self):
        # start-up files keep log files on these fds; the probe's pipe must not be one of them
        log = os.path.join(self.home, "debug.log")
        for fd in range(3, 10):
            with self.subTest(fd=fd):
                rc = self.rc("fd%d.zsh" % fd, "exec %d>>$HOME/debug.log\nexport EDITOR=vi\n" % fd)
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


if __name__ == "__main__":
    unittest.main()
