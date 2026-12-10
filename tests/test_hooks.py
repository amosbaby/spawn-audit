import json
import os
import pwd
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from sa import hooks, schema, shims

FIX = os.path.join(ROOT, "tests", "fixtures", "hooks")
SECRETS = ("sk-fixture-not-a-real-secret", "FIXTURE_TOKEN_123", "FAKE_API_KEY", "permissions", "localhost:1", "--token")


def put(src, dst, mode=0o644):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(os.path.join(FIX, src), dst)
    os.chmod(dst, mode)


def exe(path, text="#!/bin/sh\nexit 0\n"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, 0o755)


def jdump(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        json.dump(obj, fh)


class FakeClaude(unittest.TestCase):
    """A fake HOME: user settings, one marketplace plugin on and one off, org-synced plugins, a pyenv shim dir,
    a fast-path dir and a plain bin dir with stand-in interpreters (each a two-line sh script)."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sa-hooks-test-"))
        h = self.home = os.path.join(self.tmp, "home")
        self.cwd = os.path.join(self.tmp, "project")
        os.makedirs(self.cwd)
        put("settings.json", os.path.join(h, ".claude", "settings.json"))
        put("guard.py", os.path.join(h, ".claude", "hooks", "guard.py"))
        put("run.js", os.path.join(h, ".claude", "hooks", "run.js"), 0o755)
        plugins = os.path.join(h, ".claude", "plugins")
        for name in ("wrapper", "off"):
            d = os.path.join(plugins, "cache", "market", name, "1.0.0")
            put("plugin-hooks.json", os.path.join(d, "hooks", "hooks.json"))
            put("pywrap.sh", os.path.join(d, "hooks", "pywrap.sh"), 0o755)
        jdump(os.path.join(plugins, "installed_plugins.json"), {"version": 2, "plugins": {
            n + "@market": [{"scope": "user", "installPath": os.path.join(plugins, "cache", "market", n, "1.0.0")}]
            for n in ("wrapper", "off")}})
        org = os.path.join(plugins, "synced", "org1")
        jdump(os.path.join(org, "manifest.json"), {"plugins": [
            {"name": "req", "installationPreference": "required", "generation": 2},
            {"name": "picked", "installationPreference": "auto_install"},
            {"name": "avail", "installationPreference": "available"}]})
        for sub in ("req~g2", "req", "picked", "avail"):
            put("plugin-hooks.json", os.path.join(org, sub, "hooks", "hooks.json"))
            put("pywrap.sh", os.path.join(org, sub, "hooks", "pywrap.sh"), 0o755)
        self.shimdir = os.path.join(h, ".pyenv", "shims")
        self.fastdir = os.path.join(h, ".local", "pyenv-fast", "bin")
        self.bindir = os.path.join(self.tmp, "bin")
        for d in (self.shimdir, self.fastdir):
            for n in ("python3", "python3.12"):
                exe(os.path.join(d, n))
        exe(os.path.join(self.bindir, "node"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def collect(self, path_list, measure=True):
        def fake(path, env=None, cwd=None):
            return {"procs": 84 if "/shims/" in path else 1, "ms": 1.0}
        if measure:
            with mock.patch.object(shims, "measure_interpreter", side_effect=fake):
                return hooks.collect(home_dir=self.home, cwd=self.cwd, path_list=path_list)
        return hooks.collect(home_dir=self.home, cwd=self.cwd, path_list=path_list)

    def by_script(self, rows, script, source=None):
        return [r for r in rows if r["script"] == script and (source is None or r["source"] == source)]


class HooksTest(FakeClaude):
    def test_through_shims(self):
        rows = self.collect([self.shimdir, self.bindir, "/usr/bin", "/bin"])
        self.assertEqual(schema.validate_section("hooks", rows), [])
        guard = self.by_script(rows, "guard.py")[0]
        self.assertEqual((guard["event"], guard["matcher"], guard["source"]), ("PreToolUse", "Bash", "settings"))
        self.assertEqual(guard["interpreter"], "python3")
        self.assertEqual(guard["resolves_to"], "~/.pyenv/shims/python3")
        self.assertTrue(guard["via_shim"])
        self.assertEqual(guard["est_procs"], 84)
        self.assertEqual(guard["recipe"], "hook-absolute-interpreter")
        # the wrapper tries python3.13 first; 3.12 is the first name present; plugin -> fast path, not an edit
        wrap = self.by_script(rows, "pywrap.sh", "plugin:wrapper")
        self.assertEqual(len(wrap), 1)  # two entries differing only by their `if` are one row
        self.assertEqual(wrap[0]["interpreter"], "python3.12")
        self.assertEqual(wrap[0]["resolves_to"], "~/.pyenv/shims/python3.12")
        self.assertEqual(wrap[0]["matcher"], "Edit|Write")
        self.assertTrue(wrap[0]["via_shim"])
        self.assertEqual(wrap[0]["recipe"], "pyenv-fast")

    def test_fast_path_ahead(self):
        rows = self.collect([self.fastdir, self.shimdir, self.bindir, "/bin"])  # /bin: the plugin runs `bash ...`
        wrap = self.by_script(rows, "pywrap.sh", "plugin:wrapper")[0]
        self.assertEqual(wrap["resolves_to"], "~/.local/pyenv-fast/bin/python3.12")
        self.assertFalse(wrap["via_shim"])
        self.assertIsNone(wrap["recipe"])
        self.assertEqual(wrap["est_procs"], 1)

    def test_other_rows(self):
        rows = self.collect([self.shimdir, self.bindir, "/bin"])
        stop = [r for r in rows if r["event"] == "Stop"][0]
        self.assertEqual((stop["script"], stop["interpreter"], stop["resolves_to"], stop["via_shim"]),
                         ("python3", "python3", "/usr/bin/python3", False))
        start = [r for r in rows if r["event"] == "SessionStart"][0]
        self.assertEqual((start["script"], start["interpreter"], start["resolves_to"], start["est_procs"]),
                         ("sh", None, None, None))
        js = self.by_script(rows, "run.js")[0]
        self.assertIsNone(js["matcher"])  # "" counts as no matcher
        self.assertEqual((js["interpreter"], js["resolves_to"]), ("node", os.path.join(self.bindir, "node")))
        self.assertEqual(len([r for r in rows if r["event"] == "PreToolUse"]), 1)  # the prompt hook is skipped

    def test_which_plugins(self):
        sources = {r["source"] for r in self.collect([self.shimdir])}
        self.assertEqual(sources, {"settings", "plugin:wrapper", "plugin:req"})

    def test_project_settings_and_enable_override(self):
        jdump(os.path.join(self.cwd, ".claude", "settings.json"), {"hooks": {"Stop": [{"hooks": [
            {"type": "command", "command": "python3.12 -c pass"}]}]}, "enabledPlugins": {"avail@synced": True}})
        jdump(os.path.join(self.cwd, ".claude", "settings.local.json"), {"enabledPlugins": {"wrapper@market": False}})
        rows = self.collect([self.shimdir])
        sources = {r["source"] for r in rows}
        self.assertEqual(sources, {"settings", "project", "plugin:req", "plugin:avail"})
        proj = [r for r in rows if r["source"] == "project"][0]
        # a hook in the repository's shared settings is someone else's file, like a plugin's: the fast path, not an edit
        self.assertTrue(proj["via_shim"])
        self.assertEqual(proj["recipe"], "pyenv-fast")
        self.assertEqual(self.by_script(rows, "guard.py", "settings")[0]["recipe"], "hook-absolute-interpreter")  # the user's own file

    def test_privacy(self):
        rows = self.collect([self.shimdir])
        out = json.dumps(rows, ensure_ascii=False) + hooks.render_text(rows)
        for s in SECRETS:
            self.assertNotIn(s, out)
        self.assertNotIn(self.tmp, out.replace(self.bindir, "<bin>"))  # only the test's own bin dir is outside ~

    def test_only_two_keys_are_kept(self):
        kept = hooks._load_keys(os.path.join(self.home, ".claude", "settings.json"))
        self.assertEqual(sorted(kept), ["enabledPlugins", "hooks"])

    def test_render_text(self):
        text = hooks.render_text(self.collect([self.shimdir]))
        self.assertIn("钩子（", text)
        self.assertIn("垫片（", text)
        self.assertIn("推断", text)
        self.assertIn("登录 shell 的 PATH", text)
        self.assertIn("重启", text)


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sa-hooks-scan-"))
        self.bin = os.path.join(self.tmp, "bin")
        for n in ("python3", "python3.12", "node", "perl"):
            exe(os.path.join(self.bin, n))
        self.path = [self.bin, "/bin", "/usr/bin"]
        exe(os.path.join(self.tmp, "x.py"), "pass\n")  # `script` names only files that exist

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def parse(self, cmd):
        return hooks.parse_command(cmd, self.tmp, None, self.tmp, self.path)

    def scan(self, text, name="s.sh"):
        p = os.path.join(self.tmp, name)
        exe(p, text)
        return self.parse(p)[1:]

    def py(self, name="python3"):
        return (name, os.path.join(self.bin, name))

    def test_case_patterns_and_comments_do_not_count(self):
        with open(os.path.join(FIX, "pywrap.sh")) as fh:
            self.assertEqual(self.scan(fh.read()), self.py("python3.12"))

    def test_shebangs(self):
        self.assertEqual(self.scan("#!/usr/bin/env node\n"), ("node", os.path.join(self.bin, "node")))
        self.assertEqual(self.scan("#!/usr/bin/env -S python3 -u\n"), self.py())
        self.assertEqual(self.scan("#!/bin/sh\necho hi\n"), ("sh", "/bin/sh"))
        self.assertEqual(self.scan("echo no shebang\n"), ("sh", "/bin/sh"))
        self.assertEqual(self.scan("#!/bin/bash\nX=1 python3 - <<'PY'\nimport os\nPY\n"), self.py())

    def test_shell_c_is_read(self):
        self.assertEqual(self.parse("bash -c 'python3 ~/x.py'"), ("x.py",) + self.py())
        self.assertEqual(self.parse('sh -c "python3 $HOME/x.py"'), ("x.py",) + self.py())
        self.assertEqual(self.parse("/bin/zsh -o pipefail -c 'node x.js | cat'")[1:],
                         ("node", os.path.join(self.bin, "node")))
        self.assertEqual(self.parse("bash -c 'cat x'")[1:], ("bash", "/bin/bash"))

    def test_env_with_or_without_path(self):
        self.assertEqual(self.parse("/usr/bin/env python3 ~/x.py"), ("x.py",) + self.py())
        self.assertEqual(self.parse("env -u FOO A=1 python3 ~/x.py"), ("x.py",) + self.py())
        self.assertEqual(self.parse("/usr/bin/env -S 'python3 -u' ~/x.py")[1:], self.py())

    def test_wrapper_scripts_are_followed(self):
        exe(os.path.join(self.tmp, "inner.sh"), '#!/bin/sh\npython3 "$@"\n')
        exe(os.path.join(self.tmp, "outer.sh"), '#!/bin/bash\nexec "$(dirname "$0")/inner.sh" "$@"\n')
        self.assertEqual(self.parse(os.path.join(self.tmp, "outer.sh")), ("outer.sh",) + self.py())
        self.assertEqual(self.parse("bash ~/outer.sh")[1:], self.py())
        exe(os.path.join(self.tmp, "called.sh"), '#!/bin/sh\n"$HOME/inner.sh"\necho done\n')
        self.assertEqual(self.parse("~/called.sh")[1:], self.py())

    def test_echo_printf_and_comments_never_count(self):
        body = '#!/bin/bash\necho "perl is not needed here"\nprintf "%s\\n" python3 >&2\n# python3 old.py\n: node\n'
        self.assertEqual(self.scan(body, "notify.sh"), ("bash", "/bin/bash"))
        self.assertEqual(self.parse("echo python3; printf node"), ("sh", None, None))

    def test_unknown_gives_no_interpreter(self):
        for cmd in ('"$TOOL" hook', 'eval "$X"', '"$(brew --prefix)/bin/python3" x.py', "source ~/vars.sh; python9 x",
                    "if [ -n \"$X\" ]; then curl -s http://localhost:1; fi", "uvscript run"):
            self.assertIsNone(self.parse(cmd)[1], cmd)
        exe(os.path.join(self.tmp, "vague.sh"), '#!/bin/bash\n"$RUNNER" "$@"\n')
        self.assertEqual(self.parse("~/vague.sh"), ("vague.sh", None, None))  # not "bash, so no shim"
        # a function is not followed; calling one leaves the answer open instead of "just the shell"
        self.assertEqual(self.scan('#!/bin/sh\nrun() { exec python3 "$@"; }\nrun x.py\n'), (None, None))

    def test_if_and_test_are_answered_without_running(self):
        absol = os.path.join(self.bin, "python3.12")
        cmd = 'if [ -x %s ]; then %s a.py; else python3 a.py; fi' % (absol, absol)
        self.assertEqual(self.parse(cmd)[1:], self.py("python3.12"))
        cmd = 'if [ -x /nonexistent/python3 ]; then /nonexistent/python3 a.py; else python3 a.py; fi'
        self.assertEqual(self.parse(cmd)[1:], self.py())
        cmd = 'command -v python3.13 >/dev/null && exec python3.13 x || exec python3 x'
        self.assertEqual(self.parse(cmd)[1:], self.py())
        # a function body runs only when called
        self.assertEqual(self.scan('#!/bin/sh\nprobe() { exec "$@"; }\nexec node x.js\n'),
                         ("node", os.path.join(self.bin, "node")))

    def test_inline_shell_with_absolute_interpreter(self):
        script = os.path.join(self.tmp, "guard.py")
        exe(script, "pass\n")
        cmd = ('f="$HOME/guard.py"; test -f "$f" || exit 0; p=%s/python3; test -x "$p" || p=python3; '
               'exec "$p" -I "$f"' % self.bin)
        self.assertEqual(self.parse(cmd), ("guard.py",) + self.py())

    def test_first_word_is_shown_only_when_it_is_a_program(self):
        self.assertEqual(self.parse("if command -v sometool >/dev/null; then sometool hook; fi"), ("sh", None, None))
        self.assertEqual(self.parse("sometool-hunter2 hook --flag")[0], hooks.UNKNOWN_CMD)
        self.assertEqual(self.parse("node -e 0")[0], "node")
        self.assertEqual(self.parse("/usr/bin/true")[0], "true")

    def test_secret_files_are_never_opened(self):
        p = os.path.join(self.tmp, ".env")
        exe(p, "#!/usr/bin/env node\n")
        q = os.path.join(self.tmp, "deploy-token.sh")
        exe(q, "#!/usr/bin/env node\n")
        exe(os.path.join(self.tmp, "w.sh"), '#!/bin/sh\nsh "$HOME/deploy-token.sh"\n')
        real_open, opened = open, []

        def spy(path, *a, **kw):
            opened.append(os.path.realpath(path) if isinstance(path, str) else path)
            return real_open(path, *a, **kw)
        with mock.patch("builtins.open", side_effect=spy):
            got = [self.parse(p), self.parse(q), self.parse("~/w.sh")]
        self.assertNotIn(p, opened)
        self.assertNotIn(q, opened)
        self.assertIn(os.path.join(self.tmp, "w.sh"), opened)  # the spy does see what is read
        self.assertTrue(all(g[1] is None for g in got), got)


class RecipeFormsTest(unittest.TestCase):
    """Every form in references/recipes.md, section hook-absolute-interpreter, as the user would write it."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sa-hooks-recipe-"))
        self.home = os.path.join(self.tmp, "home")
        self.shims = os.path.join(self.home, ".pyenv", "shims")
        exe(os.path.join(self.shims, "python3"))
        self.abs = os.path.join(self.home, ".pyenv", "versions", "3.12.2", "bin", "python3")
        exe(self.abs)
        put("guard.py", os.path.join(self.home, ".claude", "hooks", "my_hook.py"))
        put(os.path.join("recipes", "wrapper.sh"), os.path.join(self.home, ".claude", "hooks", "wrapper.sh"), 0o755)
        with open(os.path.join(FIX, "recipes", "forms.json")) as fh:
            forms = json.load(fh)
        jdump(os.path.join(self.home, ".claude", "settings.json"), {"hooks": {
            name: [{"hooks": [{"type": "command", "command": cmd}]}] for name, cmd in forms.items()}})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def rows(self):
        def fake(path, env=None, cwd=None):
            return {"procs": 84 if "/shims/" in path else 1, "ms": 1.0}
        with mock.patch.object(shims, "measure_interpreter", side_effect=fake):
            rows = hooks.collect(home_dir=self.home, cwd=self.home, path_list=[self.shims, "/usr/bin", "/bin"])
        self.assertEqual(schema.validate_section("hooks", rows), [])
        return {r["event"]: r for r in rows}

    def test_fixed_forms_skip_the_shim(self):
        rows = self.rows()
        self.assertTrue(rows["before"]["via_shim"])
        self.assertEqual(rows["before"]["recipe"], "hook-absolute-interpreter")
        for form in ("inline", "wrapper"):
            self.assertEqual(rows[form]["resolves_to"], "~/.pyenv/versions/3.12.2/bin/python3", form)
            self.assertFalse(rows[form]["via_shim"], form)
            self.assertIsNone(rows[form]["recipe"], form)
        self.assertEqual((rows["system"]["resolves_to"], rows["system"]["via_shim"]), ("/usr/bin/python3", False))

    def test_fallback_when_the_version_is_gone(self):
        os.remove(self.abs)
        rows = self.rows()
        for form in ("inline", "wrapper"):
            self.assertEqual(rows[form]["resolves_to"], "~/.pyenv/shims/python3", form)
            self.assertTrue(rows[form]["via_shim"], form)

    def test_fixtures_match_the_doc(self):
        with open(os.path.join(ROOT, "references", "recipes.md"), encoding="utf-8") as fh:
            doc = fh.read()
        section = doc.split("## hook-absolute-interpreter", 1)[1].split("\n## ", 1)[0]
        blocks = re.findall(r"```(\w+)\n(.*?)```", section, re.S)
        commands = [json.loads(b)["command"] for lang, b in blocks if lang == "json"]
        scripts = [b for lang, b in blocks if lang == "bash"]
        with open(os.path.join(FIX, "recipes", "forms.json")) as fh:
            forms = json.load(fh)
        with open(os.path.join(FIX, "recipes", "wrapper.sh")) as fh:
            wrapper = fh.read()
        self.assertEqual(commands, [forms["before"], forms["inline"]])
        self.assertEqual(scripts, [wrapper])
        self.assertIn("/usr/bin/python3", section)


class LiveFakeHooksTest(FakeClaude):
    """Real measurement in a fake HOME. Every stand-in program logs how it was called; the only calls allowed are
    the no-op measurement calls of interpreters in trusted directories."""

    def setUp(self):
        super().setUp()
        self.log = os.path.join(self.home, "calls.log")
        logger = '#!/bin/sh\necho "$0 $*" >> "$HOME/calls.log"\n'
        for d in (self.shimdir, self.fastdir):
            for n in ("python3", "python3.12"):
                exe(os.path.join(d, n), logger)
        exe(os.path.join(self.bindir, "node"), logger)
        self.marker = os.path.join(self.tmp, "MARKER")
        marker = '#!/bin/sh\necho "$0" >> "%s"\n' % self.marker
        # a project's own interpreter, named three ways: in the hook text, in a script's body, and found on PATH
        exe(os.path.join(self.cwd, "tools", "python3"), marker)
        exe(os.path.join(self.cwd, "tools", "node"), marker)
        exe(os.path.join(self.cwd, "bin", "python3"), marker)
        exe(os.path.join(self.home, ".claude", "hooks", "body.sh"),
            '#!/bin/sh\nexec "$CLAUDE_PROJECT_DIR/tools/node" x.js\n')
        # and a plugin's own interpreter
        plug = os.path.join(self.home, ".claude", "plugins", "cache", "market", "wrapper", "1.0.0")
        exe(os.path.join(plug, "bin", "python3"), marker)
        jdump(os.path.join(plug, "hooks", "hooks.json"), {"hooks": {"Stop": [{"hooks": [
            {"type": "command", "command": '"${CLAUDE_PLUGIN_ROOT}/bin/python3" x.py'}]}]}})
        jdump(os.path.join(self.cwd, ".claude", "settings.json"), {"hooks": {"PreToolUse": [{"hooks": [
            {"type": "command", "command": "./tools/python3 x.py"},
            {"type": "command", "command": "$HOME/.claude/hooks/body.sh"},
            {"type": "command", "command": "python3 y.py"}]}]}})

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as fh:
            return fh.read().splitlines()

    def test_hooks_are_not_executed(self):
        path = [os.path.join(self.cwd, "bin"), self.shimdir, self.bindir, "/usr/bin", "/bin"]
        rows = self.collect(path, measure=False)
        self.assertEqual(schema.validate_section("hooks", rows), [])
        self.assertFalse(os.path.exists(self.marker), "a program named by a hook or found in the project ran")
        for marker in ("WRAPPER_RAN", "GUARD_RAN", "RUNJS_RAN"):
            self.assertFalse(os.path.exists(os.path.join(self.home, marker)), marker)
        calls = self.calls()
        self.assertTrue(calls)  # the trusted interpreters were measured...
        for c in calls:          # ...and only with their no-op arguments
            self.assertTrue(c.endswith((" -c pass", " -e 0")), c)
            self.assertTrue(c.startswith((self.shimdir, self.bindir)), c)
        proj = [r for r in rows if r["source"] == "project"]
        self.assertEqual(len(proj), 3)
        for r in proj:
            self.assertIsNone(r["est_procs"], r)
            self.assertEqual(r["note"], "没量（路径来自钩子，不执行）")
        plug = [r for r in rows if r["source"] == "plugin:wrapper"]
        self.assertEqual([(r["est_procs"], r.get("note")) for r in plug], [(None, "没量（路径来自钩子，不执行）")])
        self.assertIn("没量（路径来自钩子，不执行）", hooks.render_text(rows))


class LiveHooksTest(unittest.TestCase):
    """This machine's hooks, as they are."""

    def test_collect(self):
        rows = hooks.collect()
        self.assertEqual(schema.validate_section("hooks", rows), [])
        out = json.dumps(rows, ensure_ascii=False) + hooks.render_text(rows)
        user = pwd.getpwuid(os.getuid()).pw_name
        self.assertNotIn("/Users/" + user, out)
        self.assertIsNone(re.search(r"(?<![A-Za-z0-9_.-])%s(?![A-Za-z0-9_-])" % re.escape(user), out))


if __name__ == "__main__":
    unittest.main()
