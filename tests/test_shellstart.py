import contextlib
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections import Counter
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from support import private_hits  # noqa: E402
from sa import catalog, proctrack, schema, shellstart

FIX_DIR = os.path.join(ROOT, "tests", "fixtures", "shellstart")
FIX = os.path.join(FIX_DIR, "fake_run.json")
RC_DIR = os.path.join(FIX_DIR, "rc")
HOME = os.path.expanduser("~")
USER = pwd.getpwuid(os.getuid()).pw_name


def load_fixture():
    with open(FIX, encoding="utf-8") as fh:
        data = json.load(fh)
    parser = shellstart.TraceParser(data["wrapper_dir"])
    for chunk in data["chunks"]:
        parser.feed(chunk.encode("utf-8"))
    seen = {int(k): v for k, v in data["seen"].items()}
    return data, parser, seen


def as_refs(lines):
    return {f"{p}:{n}": dict(c) for (p, n), c in lines.items()}


class TraceParsingTest(unittest.TestCase):
    def test_top_frame_skips_zsh_and_wrapper(self):
        w = "/tmp/sa-wrap"
        self.assertEqual(shellstart.top_frame("zsh:0", "/etc/zshrc:8", w), ("/etc/zshrc", 8))
        self.assertEqual(shellstart.top_frame(f"{w}/.zshrc:6\x1fzsh:0", "/h/.zshrc:44", w), ("/h/.zshrc", 44))
        # eval and sourced files push frames; the outermost real one is the start-up line
        self.assertEqual(shellstart.top_frame(f"/h/.zshrc:44\x1f{w}/.zshrc:6\x1fzsh:0", "/h/.zshrc:3", w), ("/h/.zshrc", 44))
        self.assertIsNone(shellstart.top_frame("zsh:0", f"{w}/.zshrc:6", w))
        self.assertIsNone(shellstart.top_frame("", "zsh:1", w))
        self.assertIsNone(shellstart.top_frame("", "garbage", w))

    def test_parser_reads_records_split_across_reads(self):
        data, parser, _ = load_fixture()
        tops = [(pid, top) for _, pid, top, _ in parser.events]
        self.assertIn((100, ("/home/u/.zshrc", 20)), tops)  # this record was split between the two chunks
        self.assertIn((105, ("/home/u/.zshrc", 20)), tops)  # a subshell's record, under the line that started it
        self.assertIn((100, None), tops)  # our wrapper's own line
        self.assertEqual(len(parser.events), 6)
        self.assertEqual([c[0] for c in parser.checkpoints], ["zshenv", "zprofile", "zshrc", "end"])
        self.assertEqual(parser.rc, ("/home/u/.zshrc", True))

    def test_parser_keeps_no_text(self):
        _, parser, _ = load_fixture()
        dumped = json.dumps([parser.events, parser.checkpoints, parser.rc])
        for bit in ("FIXTURE_TOKEN", "fixture-secret", "nvm.sh"):
            self.assertNotIn(bit, dumped)

    def test_reader_keeps_up_with_a_flood(self):
        # zsh writes one record per command; if nobody read the pipe while it fills, the shell would block
        r, w = os.pipe()
        parser, stop = shellstart.TraceParser("/w"), threading.Event()
        th = threading.Thread(target=shellstart._read_trace, args=(r, parser, stop), daemon=True)
        th.start()
        record = b"\x1ezsh:0\x1d/etc/zshrc:8\x1d7\x1d1.5\n"
        n = 20000  # about 600 KB, far more than a pipe holds
        t0 = time.monotonic()
        with os.fdopen(w, "wb") as fh:
            for _ in range(n):
                fh.write(record)
        stop.set()
        th.join(5)
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(len(parser.events), n)
        with self.assertRaises(OSError):
            os.fstat(r)  # the reader closed its end

    def test_reader_swallows_errors(self):
        class Boom(shellstart.TraceParser):
            def feed(self, data):
                raise RuntimeError("FIXTURE_SECRET")

        r, w = os.pipe()
        os.write(w, b"x\n")
        os.close(w)
        shellstart._read_trace(r, Boom("/w"), threading.Event())  # no exception escapes


class WrapperTest(unittest.TestCase):
    def read(self, zd):
        out = {}
        for name in os.listdir(zd):
            self.assertFalse(os.path.islink(os.path.join(zd, name)))
            with open(os.path.join(zd, name)) as fh:
                out[name] = fh.read()
        return out

    def test_wrapper_holds_no_rc_content_and_is_removed(self):
        rc = os.path.join(FIX_DIR, "it's.zshrc")
        with shellstart.Wrapper(rc) as zd:
            files = self.read(zd)
            self.assertEqual(sorted(files), [".zprofile", ".zshenv", ".zshrc"])
            self.assertIn("'" + rc.replace("'", "'\\''") + "'", files[".zshrc"])
            self.assertIn("unset ZDOTDIR", files[".zshrc"])
        self.assertFalse(os.path.exists(zd))

    def test_count_wrapper_installs_nothing(self):
        with shellstart.Wrapper("/x/rc") as zd:
            text = "".join(self.read(zd).values())
        for word in ("trap", "DEBUG", "PS4", "xtrace", "print"):
            self.assertNotIn(word, text)

    def test_trace_wrapper_trap_comes_first_and_writes_no_command_text(self):
        with shellstart.Wrapper(None, trace_fd=201) as zd:
            files = self.read(zd)
        env = files[".zshenv"]
        self.assertLess(env.index("DEBUG"), env.index('source "$HOME/.zshenv"'))  # before any user file
        everything = "".join(files.values())
        for word in ("ZSH_DEBUG_CMD", "PS4", "xtrace", "set -x", ">&2"):
            self.assertNotIn(word, everything)
        self.assertIsNone(re.search(r"-u ?2\b", everything))  # nothing written to stderr
        self.assertIn("-u 201", env)
        for name in ("zshenv", "zprofile", "zshrc"):
            self.assertIn("\x1c" + name, everything)  # a checkpoint after each start-up file

    def test_clean_env(self):
        self.assertEqual(sorted(shellstart.clean_env(False)), ["HOME", "LOGNAME", "PATH", "SHELL", "USER"])
        self.assertEqual(shellstart.clean_env(True)["TERM"], shellstart.TTY_TERM)
        self.assertEqual(shellstart.clean_env(False)["PATH"], "/usr/bin:/bin:/usr/sbin:/sbin")

    def test_machine_info(self):
        info = shellstart.machine_info()
        snap = {"schema": 1, "tool_version": "0", "created_at": "x", "label": "x", "machine": info}
        self.assertEqual(schema.validate(snap), [])
        self.assertEqual(private_hits(json.dumps(info)), [])


class AttributionTest(unittest.TestCase):
    def test_attribute(self):
        data, parser, seen = load_fixture()
        lines, lost, stand_ins = shellstart.attribute(seen, parser.events, data["root"])
        self.assertEqual(as_refs(lines), data["expected_lines"])
        self.assertEqual(dict(lost), data["expected_unattributed"])
        self.assertEqual(stand_ins, [(0, ("/home/u/.zshrc", 20))])  # one record, one child forked after it

    def test_fork_time_decides_the_line(self):
        root = 1
        events = [(1.0, root, ("/r", 1), 0), (2.0, root, ("/r", 2), 0), (3.0, root, ("/r", 3), 0)]
        seen = {10: {"name": "a", "ppid": root, "start": 1.5}, 11: {"name": "b", "ppid": root, "start": 2.9},
                12: {"name": "c", "ppid": root, "start": 0.5}, 13: {"name": "d", "ppid": 10, "start": 4.0}}
        lines, lost, _ = shellstart.attribute(seen, events, root)
        self.assertEqual(as_refs(lines), {"/r:1": {"a": 1, "d": 1}, "/r:2": {"b": 1}})
        self.assertEqual(dict(lost), {"c": 1})  # born before the first record: /etc/zshenv

    def test_nothing_after_the_break_is_attributed(self):
        root = 1
        events = [(1.0, root, ("/r", 1), 0), (2.0, root, ("/r", 2), 0)]
        seen = {10: {"name": "a", "ppid": root, "start": 1.5}, 11: {"name": "b", "ppid": root, "start": 2.5},
                12: {"name": "c", "ppid": root, "start": 3.5}}
        lines, lost, _ = shellstart.attribute(seen, events, root, broken_after=2.0)
        self.assertEqual(as_refs(lines), {"/r:1": {"a": 1}})
        self.assertEqual(dict(lost), {"b": 1, "c": 1})

    def test_find_break(self):
        root = 1
        ev = [(1.0, root, ("/r", 1), 0), (2.0, root, ("/r", 2), 0), (2.5, 9, ("/r", 7), 0)]
        ok = [("zshenv", True, "on", root, 0.5), ("zprofile", True, "on", root, 0.6)]
        self.assertIsNone(shellstart.find_break(ev, ok + [("zshrc", True, "on", root, 3.0)], root))
        # trap removed or replaced in the rc: the last line the main shell recorded is where it happened
        self.assertEqual(shellstart.find_break(ev, ok + [("zshrc", False, "on", root, 3.0)], root), (2.0, ("/r", 2)))
        # DEBUG_BEFORE_CMD off: only the file is known; everything after the last good checkpoint is suspect
        self.assertEqual(shellstart.find_break(ev, ok + [("zshrc", True, "off", root, 3.0)], root), (0.6, ("/r", None)))
        # a subshell's checkpoint is not the main shell's
        self.assertIsNone(shellstart.find_break(ev, ok + [("zshrc", False, "on", 9, 3.0)], root))

    def test_align_caps_per_name_and_keeps_invariant(self):
        traced = {("/h/.zshrc", 20): Counter(zsh=5, sed=2), ("/h/.zshrc", 71): Counter(zsh=1),
                  ("/etc/zshrc", 8): Counter(locale=1), ("/h/.zshrc", 9): Counter(ghost=1)}
        by_name = Counter(zsh=4, sed=2, locale=1, extra=3)
        lines, unattributed = shellstart.align(traced, by_name)
        self.assertEqual(lines[("/h/.zshrc", 20)], Counter(zsh=3, sed=2))  # the biggest holder gives up the excess
        self.assertEqual(lines[("/h/.zshrc", 71)], Counter(zsh=1))
        self.assertNotIn(("/h/.zshrc", 9), lines)  # a program the count run never saw is dropped
        self.assertEqual(unattributed, 3)
        self.assertEqual(sum(sum(c.values()) for c in lines.values()) + unattributed, sum(by_name.values()))

    def test_align_drops_trap_stand_ins_first(self):
        traced = {("/h/.zshrc", 44): Counter(zsh=2, starship=2), ("/h/.zshrc", 152): Counter(zsh=10, sed=5)}
        lines, unattributed = shellstart.align(traced, Counter(zsh=10, starship=2, sed=5),
                                               [(0, ("/h/.zshrc", 44)), (0, ("/h/.zshrc", 44))])
        self.assertEqual(lines[("/h/.zshrc", 44)], Counter(starship=2))
        self.assertEqual(lines[("/h/.zshrc", 152)], Counter(zsh=10, sed=5))
        self.assertEqual(unattributed, 0)

    def test_align_when_traced_saw_less(self):
        lines, unattributed = shellstart.align({("/h/.zshrc", 1): Counter(fnm=1)}, Counter(fnm=2, zsh=1))
        self.assertEqual(lines, {("/h/.zshrc", 1): Counter(fnm=1)})
        self.assertEqual(unattributed, 2)

    def test_align_never_negative(self):
        lines, unattributed = shellstart.align({("/h/.zshrc", 1): Counter(a=10, b=10)}, Counter())
        self.assertEqual(lines, {})
        self.assertEqual(unattributed, 0)


class ClassifyTest(unittest.TestCase):
    def check(self, cause, path, text, **procs):
        self.assertEqual(shellstart.classify(path, text, Counter(procs)), cause, text)

    def test_rules(self):
        rc = "/h/.zshrc"
        self.check("system-file", "/etc/zprofile", "eval `/usr/libexec/path_helper -s`", path_helper=1)
        self.check("system-file", "/etc/zshrc", 'if [[ "$(locale LC_CTYPE)" == "UTF-8" ]]; then', locale=1)
        self.check("nvm-auto-use", rc, '[ -s "$NVM_DIR/nvm.sh" ] && \\. "$NVM_DIR/nvm.sh"', zsh=150, sed=20)
        self.check("nvm-auto-use", rc, ". $(brew --prefix nvm)/nvm.sh", zsh=90, sed=80, bash=3)
        self.check(None, rc, '[ -s "$NVM_DIR/nvm.sh" ] && \\. "$NVM_DIR/nvm.sh" --no-use', zsh=6, sed=1)
        self.check(None, rc, 'source "$NVM_DIR/nvm.sh"', zsh=2, sed=1)  # too few to be the auto-use cost
        self.check("pyenv-init", rc, 'eval "$(pyenv init - --no-rehash)"', bash=15, readlink=3)
        self.check("secret-fetch", rc, 'export FOO_API_KEY="$(security find-generic-password -s x -w)"', security=1)
        self.check("cat-file", rc, 'export NPM_TOKEN="$(cat ~/.npm_token)"', cat=1)  # $(<file) caches nothing
        self.check("secret-fetch", rc, 'export A_TOKEN="$(cat ~/.a | op inject)"', cat=1, op=1)  # piped on: not plain
        self.check("secret-fetch", rc, 'X="$(op read op://a/b)"', op=1)
        self.check("cat-file", rc, 'export GREETING="$(cat ~/.greeting)"', bat=1)
        self.check(None, rc, "X=$(cat a.json | jq -r .x)", cat=1, jq=1)  # piped on: not a plain file read
        self.check("prompt-only", rc, 'eval "$(starship init zsh)"', starship=2)
        self.check("prompt-only", rc, 'source "$P/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh"', zsh=2)
        self.check("prompt-only", rc, 'eval "$(fzf --zsh 2>/dev/null)"', fzf=1, zsh=1)
        self.check("prompt-only", rc, "[ -f ~/.fzf.zsh ] && source ~/.fzf.zsh", zsh=1)
        self.check("prompt-only", rc, "[[ ! -f ~/.p10k.zsh ]] || source ~/.p10k.zsh", zsh=1)
        self.check("per-shell-init", rc, 'eval "$(fnm env --use-on-cd --shell zsh)"', fnm=1)
        self.check("per-shell-init", rc, 'eval "$(mise activate zsh)"', mise=1)
        self.check("tool-init-eval", rc, 'eval "$(zoxide init zsh)"', zoxide=1)
        self.check("tool-init-eval", rc, "source <(kubectl completion zsh)", kubectl=1)
        self.check(None, rc, 'eval "$(/opt/homebrew/bin/brew shellenv)"', bash=3, uname=1)  # not the tool itself
        self.check("self-fork", rc, "autoload -Uz compinit && compinit", zsh=1)
        self.check("self-fork", rc, "x=$(some-fast-tool)", zsh=1)
        self.check(None, rc, "some_function_we_do_not_know", git=2)

    def test_a_recipe_is_only_for_the_plain_case_it_is_written_for(self):
        """read-builtin rewrites `$(cat FILE)` to `$(<FILE)`: one plain file argument. With more arguments, an option or a
        glob the rewrite is not equivalent (zsh would run the second word as a command). pyenv-init-static replaces the
        line with the output of `pyenv init -`: `pyenv init --path` (or any other form) prints something else."""
        rc = "/h/.zshrc"
        for text in ('export A="$(cat ~/a ~/b)"', 'export A="$(cat -n ~/a)"', 'export A="$(cat ~/a*.txt)"',
                     'export A="$(cat ~/a?)"', 'export A="$(cat ~/[ab])"', 'export A="$(cat ~/{a,b})"',
                     'export A="$(cat -)"', 'export A="$(cat)"', "export A=`cat ~/a ~/b`", 'export A="$(cat ~/a 2>/dev/null)"'):
            self.assertIsNone(shellstart.classify(rc, text, Counter(cat=1)), text)
            self.assertNotIn("cat-file", [c for c, _ in shellstart.candidates(text)], text)
        for text in ('export A="$(cat ~/a)"', 'export A="$(cat "$HOME/my file")"', "export A=\"$(cat '$HOME/a*b')\"",
                     'export A="$(cat ${HOME}/a)"', "export A=`cat ~/a`", 'export A="$( cat   $F )"'):
            self.check("cat-file", rc, text, cat=1)
        for text in ('eval "$(pyenv init --path)"', 'eval "$(pyenv init)"', 'eval "$(pyenv init -s)"',
                     'eval "$(pyenv init --path)"; eval "$(pyenv init -)"'):
            self.assertIsNone(shellstart.classify(rc, text, Counter(bash=12, readlink=2)), text)
        for text in ('eval "$(pyenv init -)"', 'eval "$(pyenv init - zsh)"', 'eval "$(pyenv init - --no-rehash)"',
                     "eval `pyenv init -`"):
            self.check("pyenv-init", rc, text, bash=12, readlink=2)

    def test_every_cat_on_the_line_has_to_be_the_plain_form(self):
        """read-builtin is a rewrite of the line: if one $(cat ...) on it is not the plain one-argument form the rewrite
        of the others is not what the line needs. $~ and $= make the argument a pattern or several words."""
        rc = "/h/.zshrc"
        for text in ('A=$(cat ~/a)$(cat ~/b c)', 'A=$(cat ~/a) B=$(cat -n ~/b)', "A=$(cat ~/a); B=`cat ~/b ~/c`",
                     'A=$(cat ~/a) B=$(cat)', 'A=$(cat $~PAT)', 'A=$(cat $=FILES)', 'A=$(cat ~/a$~PAT)',
                     'A=$(cat ~/a) B=$(cat $=FILES)'):
            self.assertIsNone(shellstart.classify(rc, text, Counter(cat=2)), text)
            self.assertNotIn("cat-file", [c for c, _ in shellstart.candidates(text)], text)
        for text in ('A=$(cat ~/a); B=$(cat ~/b)', 'A=$(cat ~/a)$(cat "$HOME/b c")', 'A=$(cat $FILES)'):
            self.check("cat-file", rc, text, cat=2)

    def test_output_that_must_not_be_cached(self):
        rc = "/h/.zshrc"
        # credentials: never suggest writing their output to a file
        self.check("secret-fetch", rc, 'eval "$(op signin --account x)"', op=1)
        self.check("secret-fetch", rc, 'eval "$(aws configure export-credentials --format env)"', aws=1)
        self.check("secret-fetch", rc, 'eval "$(vault login -method=oidc -token-only)"', vault=1)
        self.check("secret-fetch", rc, "export TOKEN=$(gcloud auth print-access-token)", gcloud=1)
        # per-shell agents and environments: their output names this session's socket, pid or machine
        self.check("per-shell-init", rc, 'eval "$(ssh-agent -s)"', **{"ssh-agent": 1})
        self.check("per-shell-init", rc, "eval $(keychain --eval id_x)", keychain=1)
        self.check("per-shell-init", rc, 'eval "$(docker-machine env default)"', **{"docker-machine": 1})
        # not an init subcommand: unsure, so no cause
        self.check(None, rc, 'eval "$(/usr/libexec/path_helper -s)"', path_helper=1)

    def test_names_that_only_look_secret(self):
        rc = "/h/.zshrc"
        self.check(None, rc, 'export SSH_AUTH_SOCK="$(gpgconf --list-dirs agent-ssh-socket)"', gpgconf=1)
        self.check(None, rc, 'export AUTHOR="$(git config user.name)"', git=1)
        self.check(None, rc, "KEYTIMEOUT=$(( 1 )); x=$(uname)", uname=1)
        self.check("secret-fetch", rc, 'export GITHUB_AUTH_TOKEN="$(gh auth token)"', gh=1)
        for name in ("OPENAI_API_KEY", "NPM_TOKEN", "DB_PASSWORD", "MY_SECRET", "GITHUB_AUTH"):
            self.assertTrue(shellstart.is_secret_var(name), name)
        for name in ("KEYTIMEOUT", "AUTHOR", "SSH_AUTH_SOCK", "KEYBOARD", "MONKEY", "TOKENIZERS_PARALLELISM_X"):
            self.assertFalse(shellstart.is_secret_var(name), name)

    def test_two_causes_on_one_line(self):
        rc = "/h/.zshrc"
        line = 'export NPM_TOKEN="$(cat ~/.npm_token)"; source "$NVM_DIR/nvm.sh"'
        self.check("nvm-auto-use", rc, line, cat=1, zsh=90, sed=80)  # nvm started almost all of them
        self.check("secret-fetch", rc, 'export A_TOKEN="$(op read x)"; eval "$(zoxide init zsh)"', op=3, zoxide=1)
        self.check(None, rc, 'eval "$(starship init zsh)"; source "$NVM_DIR/nvm.sh"', starship=2, zsh=90)  # can't split

    def test_set_recipes_prompt_only(self):
        def row(line, cause, count=2):
            return {"file": "~/.zshrc", "line": line, "count": count, "cause": cause, "recipe": None}

        notty = {"mode": "notty", "by_line": [row(42, "prompt-only"), row(71, "self-fork"), row(19, "pyenv-init")]}
        tty = {"mode": "tty", "by_line": [row(42, "prompt-only"), row(44, "prompt-only"), row(9, None)]}
        shellstart.set_recipes([notty, tty], "~/.zshrc")
        self.assertEqual(notty["by_line"][0]["recipe"], "tty-gate")  # starts processes without a terminal too
        self.assertEqual(tty["by_line"][0]["recipe"], "tty-gate")
        self.assertIsNone(tty["by_line"][1]["recipe"])  # only in the terminal: already gated
        self.assertIsNone(notty["by_line"][1]["recipe"])
        self.assertEqual(notty["by_line"][2]["recipe"], catalog.CAUSE_RECIPE["pyenv-init"])
        self.assertIsNone(tty["by_line"][2]["recipe"])

    def test_set_recipes_only_for_the_file_compare_replaces(self):
        """A recipe is given only for a line in the rc itself: compare swaps the rc and reads every other start-up file
        as it is, so an edit anywhere else can not be verified. The cause stays; the row says why there is no recipe."""
        def row(file, line, cause):
            return {"file": file, "line": line, "count": 2, "cause": cause, "recipe": None}

        def mode(name):
            return {"mode": name, "by_line": [
                row("~/.zshrc", 5, "pyenv-init"), row("~/.zprofile", 2, "pyenv-init"), row("~/.zshenv", 1, "nvm-auto-use"),
                row("~/.dotfiles/extra.zsh", 7, "tool-init-eval"), row("~/.zprofile", 9, "prompt-only"),
                row("/etc/zprofile", 3, "system-file"), row("~/.zlogin", 4, "per-shell-init"), row("~/.zprofile", 11, None)]}

        notty, tty = mode("notty"), mode("tty")
        shellstart.set_recipes([notty, tty], "~/.zshrc")
        for m in (notty, tty):
            by = {(r["file"], r["line"]): r for r in m["by_line"]}
            self.assertEqual(by[("~/.zshrc", 5)]["recipe"], "pyenv-init-static")
            self.assertNotIn("outside_rc", by[("~/.zshrc", 5)])
            for key in (("~/.zprofile", 2), ("~/.zshenv", 1), ("~/.dotfiles/extra.zsh", 7), ("~/.zprofile", 9)):
                self.assertIsNone(by[key]["recipe"], key)
                self.assertIs(by[key]["outside_rc"], True, key)  # a recipe was withheld
            for key in (("/etc/zprofile", 3), ("~/.zlogin", 4), ("~/.zprofile", 11)):  # no recipe to withhold
                self.assertIsNone(by[key]["recipe"], key)
                self.assertNotIn("outside_rc", by[key], key)
        # another rc (ZDOTDIR, or --rc): the one the section names is the one that counts
        other = mode("notty")
        shellstart.set_recipes([other], "~/.config/zsh/.zshrc")
        self.assertTrue(all(r["recipe"] is None for r in other["by_line"]))

    def test_the_text_says_why_a_line_outside_the_rc_has_no_recipe(self):
        row = {"file": "~/.zprofile", "line": 2, "text": 'eval "$(pyenv init -)"', "procs": {"bash": 7}, "count": 7,
               "cause": "pyenv-init", "recipe": None, "outside_rc": True}
        section = {"rc": "~/.zshrc", "modes": [{"mode": "notty", "total": 7, "secs": 0.1, "by_name": {"bash": 7},
                                               "by_line": [row], "unattributed": 0}]}
        self.assertEqual(schema.validate_section("shell_start", section), [])
        text = shellstart.render_text(section)
        self.assertIn("每次启动都执行 pyenv init", text)  # the cause is still said
        self.assertIn("不给改法", text)
        self.assertIn("compare 只能比较 ~/.zshrc", text)
        self.assertIn("验证不了", text)
        self.assertNotIn("references/recipes.md", text)  # no recipe is pointed at
        row["outside_rc"] = "yes"
        self.assertTrue(schema.validate_section("shell_start", section))


class SectionTest(unittest.TestCase):
    def section(self, **extra):
        data, parser, seen = load_fixture()
        rc = data["rc"]

        class Reader:
            texts = {(rc, 12): 'eval "$(starship init zsh)"', (rc, 20): '. "$NVM_DIR/nvm.sh"',
                     ("/etc/zprofile", 11): "eval `/usr/libexec/path_helper -s`"}

            def raw(self, path, line):
                return self.texts.get((path, line), "")

        names = Counter(v["name"] for v in seen.values())
        traced, _, stand_ins = shellstart.attribute(seen, parser.events, data["root"])
        lines, unattributed = shellstart.align(traced, names, stand_ins)
        modes = [shellstart.build_mode(m, names, 0.123, lines, unattributed, lambda p: p.replace("/home/u", "~"), Reader())
                 for m in ("notty", "tty")]
        for m in modes:
            m.update(extra)
        shellstart.set_recipes(modes, "~/.zshrc")
        return {"rc": "~/.zshrc", "modes": modes}

    def test_section_fits_schema(self):
        section = self.section()
        self.assertEqual(schema.validate_section("shell_start", section), [])
        notty = section["modes"][0]
        self.assertEqual(notty["total"], 7)
        self.assertEqual(notty["unattributed"], 2)
        self.assertEqual(notty["secs"], 0.12)
        self.assertEqual(notty["by_line"][0]["file"], "~/.zshrc")
        self.assertEqual(notty["by_line"][0]["count"], 3)
        self.assertEqual(notty["by_line"][0]["recipe"], None)  # nvm with only 3 processes is not classified

    def test_render_text(self):
        text = shellstart.render_text(self.section())
        self.assertIn("应用起的 shell", text)
        self.assertIn("终端窗口里的 shell", text)
        self.assertIn("~/.zshrc:12", text)
        self.assertIn("改法：只在有终端时加载提示符、高亮和按键绑定", text)
        self.assertIn("另有 2 个没对到具体行", text)
        self.assertIn("/etc/zshenv", text)  # says what the trace cannot see
        self.assertIn("不记命令内容", text)
        self.assertNotIn("spawn", text.lower())
        self.assertNotIn("没量完", text)

    def test_render_incomplete_background_and_break(self):
        section = self.section(incomplete=True, background=2, trace_broken={"file": "~/.zshrc", "line": 30})
        self.assertEqual(schema.validate_section("shell_start", section), [])
        text = shellstart.render_text(section)
        self.assertIn("没量完", text)
        self.assertIn("下面的数字只是卡住之前的", text)
        self.assertIn("启动完之后还有 2 个后台进程在跑", text)
        self.assertIn("这份配置改了跟踪设置", text)
        self.assertIn("从 ~/.zshrc 第 30 行之后的归因不可靠", text)

    def test_render_without_rc(self):
        section = self.section()
        section["rc_found"] = False
        self.assertIn("没有找到 shell 配置文件", shellstart.render_text(section))

    def test_line_reader_refuses_secret_files(self):
        reader = shellstart.LineReader()
        self.assertEqual(reader.raw("/nowhere/.env.local", 1), "")
        self.assertEqual(reader.raw("/nowhere/id_rsa", 1), "")
        self.assertEqual(reader.raw("/nowhere/missing.zsh", 1), "")
        self.assertEqual(reader.raw(os.path.abspath(__file__), 1), "import contextlib")
        self.assertEqual(reader.raw(os.path.abspath(__file__), 10 ** 6), "")


# ---------------------------------------------------------------- live: real shells, synthetic home and rc files


@contextlib.contextmanager
def fake_home(files=None):
    """A throw-away home directory (no user start-up files unless given) for the measured shells."""
    home = tempfile.mkdtemp(prefix="sa-home-")
    for rel, body in (files or {}).items():
        path = os.path.join(home, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(body)
    try:
        # RUNS=1: the rc files here are deterministic, so one count per way of starting is enough (that the smaller of
        # several runs is kept is checked on its own, in AttributionTest / SectionTest)
        with mock.patch.object(shellstart, "HOME", home), mock.patch.object(shellstart, "RUNS", 1):
            yield home
    finally:
        shutil.rmtree(home, ignore_errors=True)


def session_members(sid):
    out = []
    for pid in proctrack.pids():
        try:
            if os.getsid(pid) == sid:
                out.append(pid)
        except OSError:
            pass
    return out


def rows(mode):
    return {(os.path.basename(r["file"]), r["line"]): r["procs"] for r in mode["by_line"] if not r["file"].startswith("/etc/")}


class FakeRcLiveTest(unittest.TestCase):
    """Starts real zsh with the synthetic rc files in tests/fixtures/shellstart/rc and an empty home."""

    def collect(self, name, **patches):
        with fake_home(), contextlib.ExitStack() as stack:
            for k, v in patches.items():
                stack.enter_context(mock.patch.object(shellstart, k, v))
            section = shellstart.collect(rc=os.path.join(RC_DIR, name))
        self.assertEqual(schema.validate_section("shell_start", section), [])
        return section

    def test_trace_does_not_reach_the_rc_own_redirections(self):
        tmp = tempfile.mkdtemp(prefix="sa-leak-")
        try:
            rc = os.path.join(tmp, "leak.zsh")
            shutil.copy(os.path.join(RC_DIR, "leak.zsh"), rc)
            with fake_home():
                section = shellstart.collect(rc=rc)
            with open(os.path.join(tmp, "leak.txt"), "rb") as fh:
                self.assertEqual(fh.read(), b"")  # the rc's own stderr file got nothing from us
            for m in section["modes"]:
                # line 3's $(f) is a real zsh subshell: f runs inside it (the untraced count sees it too)
                self.assertEqual(rows(m), {("leak.zsh", 2): {"true": 1}, ("leak.zsh", 3): {"true": 1, "zsh": 1}})
                self.assertEqual(m["unattributed"], 0)
            self.assertNotIn("fixture-secret-value", json.dumps(section) + shellstart.render_text(section))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_xtrace_options_do_not_matter_any_more(self):
        section = self.collect("xtrace_opts.zsh")
        for m in section["modes"]:
            self.assertNotIn("trace_broken", m)
            self.assertEqual(rows(m), {("xtrace_opts.zsh", 1): {"true": 1}, ("xtrace_opts.zsh", 3): {"date": 1},
                                       ("xtrace_opts.zsh", 4): {"id": 1}})

    def test_rc_that_switches_the_trace_off(self):
        for name in ("untrap.zsh", "owntrap.zsh", "nodbc.zsh"):
            with self.subTest(rc=name):
                section = self.collect(name)
                for m in section["modes"]:
                    self.assertEqual(m["by_name"].get("date"), 1)
                    self.assertTrue(m.get("trace_broken"), m)
                    self.assertTrue(m["trace_broken"]["file"].endswith(name))
                    # what ran after the break is not charged to any line
                    self.assertFalse({"date", "id"} & {p for procs in rows(m).values() for p in procs}, rows(m))
                    self.assertGreaterEqual(m["unattributed"], 2)
                text = shellstart.render_text(section)
                self.assertIn("这份配置改了跟踪设置", text)
        m = self.collect("untrap.zsh")["modes"][0]
        self.assertEqual(m["trace_broken"]["line"], 2)
        self.assertEqual(rows(m), {("untrap.zsh", 1): {"true": 1}})

    def test_background_subshell_from_a_function(self):
        section = self.collect("bgfunc.zsh")
        for m in section["modes"]:
            self.assertEqual(rows(m)[("bgfunc.zsh", 2)], {"date": 1, "id": 1, "sleep": 1})
            self.assertEqual(rows(m)[("bgfunc.zsh", 4)], {"sleep": 1})
            self.assertEqual(m["unattributed"], 0)

    def test_hanging_start_is_reported_incomplete_and_killed(self):
        t0 = time.monotonic()
        section = self.collect("hang.zsh", COUNT_SECS=1.5, TRACE_SECS=3.0)
        self.assertLess(time.monotonic() - t0, 30)
        for m in section["modes"]:
            self.assertIs(m.get("incomplete"), True)
            self.assertLess(m["secs"], 3)
            self.assertNotIn("background", m)
            self.assertNotIn("true", {p for (f, l), procs in rows(m).items() if l == 3 for p in procs})
        self.assertIn("没量完", shellstart.render_text(section))
        self.assertEqual(shellstart._live, set())

    def test_background_job_left_running(self):
        t0 = time.monotonic()
        section = self.collect("background.zsh")
        self.assertLess(time.monotonic() - t0, 15)  # does not wait for the 20 s sleep
        for m in section["modes"]:
            self.assertNotIn("incomplete", m)
            self.assertEqual(m["background"], 1)
            self.assertLess(m["secs"], 2)
            self.assertEqual(rows(m)[("background.zsh", 2)], {"sleep": 1})
        self.assertIn("启动完之后还有 1 个后台进程在跑", shellstart.render_text(section))

    def test_kill_all_empties_the_session(self):
        p, drain = shellstart.spawn([shellstart.ZSH, "-f", "-c", "sleep 30 & sleep 30 & sleep 30"],
                                    shellstart.clean_env(False), False)
        time.sleep(0.5)
        self.assertGreaterEqual(len(session_members(p.pid)), 2)
        shellstart.kill_all()
        time.sleep(0.3)
        self.assertEqual(session_members(p.pid), [])
        self.assertEqual(shellstart._live, set())

    def test_zdotdir_rc_is_shown(self):
        with fake_home({".zshenv": "ZDOTDIR=$HOME/.config/zsh\n", ".config/zsh/.zshrc": "/usr/bin/true\n"}):
            section = shellstart.collect()
        self.assertEqual(section["rc"], "~/.config/zsh/.zshrc")
        self.assertNotIn("rc_found", section)
        for m in section["modes"]:
            self.assertEqual(rows(m), {(".zshrc", 1): {"true": 1}})

    def test_a_line_in_another_start_up_file_gets_no_recipe(self):
        files = {".zprofile": 'PATH=$HOME/bin:$PATH\neval "$(pyenv init -)"\n', ".zshrc": 'eval "$(pyenv init -)"\n',
                 "bin/pyenv": "#!/bin/sh\n/usr/bin/true\necho :\n"}
        with fake_home(files) as home:
            os.chmod(os.path.join(home, "bin", "pyenv"), 0o755)
            section = shellstart.collect()
        self.assertEqual(schema.validate_section("shell_start", section), [])
        for m in section["modes"]:
            by = {(r["file"], r["line"]): r for r in m["by_line"]}
            self.assertEqual(by[("~/.zshrc", 1)]["cause"], "pyenv-init")
            self.assertEqual(by[("~/.zshrc", 1)]["recipe"], "pyenv-init-static")
            self.assertEqual(by[("~/.zprofile", 2)]["cause"], "pyenv-init")
            self.assertIsNone(by[("~/.zprofile", 2)]["recipe"])
            self.assertIs(by[("~/.zprofile", 2)]["outside_rc"], True)

    def test_no_rc_at_all(self):
        with fake_home():
            section = shellstart.collect()
        self.assertEqual(section["rc"], "~/.zshrc")
        self.assertIs(section["rc_found"], False)
        self.assertIn("没有找到 shell 配置文件", shellstart.render_text(section))


# ---------------------------------------------------------------- live: this machine's own configuration


class ZdotdirLiveTest(unittest.TestCase):
    """Start-up files that move ZDOTDIR (a ~/.zshenv that points at ~/.config/zsh, a ~/.zprofile that sets it): the
    user's files must see the ZDOTDIR they would see in a normal start, and the wrapper must still regain control."""

    ENV = "export FROMPROFILE=1\n" + "/usr/bin/true\n" * 4

    def collect(self, files, rc=None, **patches):
        with fake_home(files) as home, contextlib.ExitStack() as stack:
            for k, v in patches.items():
                stack.enter_context(mock.patch.object(shellstart, k, v))
            section = shellstart.collect(rc=os.path.join(home, rc) if rc else None)
        self.assertEqual(schema.validate_section("shell_start", section), [])
        return section

    def test_zprofile_that_sets_zdotdir_does_not_bypass_the_wrapper(self):
        files = {".zprofile": "export ZDOTDIR=$HOME/zdot\n", "zdot/.zshrc": "alias real=1\n",
                 "new.zsh": "/usr/bin/true; /usr/bin/true; /usr/bin/true\n"}
        section = self.collect(files, rc="new.zsh")  # --rc: the wrapper must still swap the rc in
        for m in section["modes"]:
            self.assertNotIn("incomplete", m)
            self.assertEqual(rows(m), {("new.zsh", 1): {"true": 3}}, m["mode"])
        plain = self.collect(files)  # no --rc: the .zshrc the shell really reads is the one in the moved ZDOTDIR
        self.assertTrue(plain["rc"].endswith("/zdot/.zshrc"), plain["rc"])
        self.assertNotIn("rc_found", plain)

    def test_user_zprofile_sees_the_zdotdir_their_zshenv_chose(self):
        files = {".zshenv": "export ZDOTDIR=$HOME/.config/zsh\n", ".config/zsh/.zshrc": "alias x=1\n",
                 ".config/zsh/.zprofile": 'source "$ZDOTDIR/env.zsh"\n', ".config/zsh/env.zsh": self.ENV}
        plain = self.collect(files)
        via = self.collect(files, rc=".config/zsh/.zshrc")
        for a, b in zip(plain["modes"], via["modes"]):
            self.assertEqual(a["by_name"].get("true"), 4, a)
            self.assertEqual(b["by_name"].get("true"), 4, b)
            self.assertEqual(a["total"], b["total"], (a["mode"], a["total"], b["total"]))  # both ways, the same count
            for m in (a, b):  # what a sourced file starts is charged to the line that sources it
                self.assertEqual(rows(m), {(".zprofile", 1): {"true": 4}}, m["mode"])
            self.assertEqual(a["unattributed"], 0)
            self.assertEqual(b["unattributed"], 0)

    def test_the_value_the_zprofile_leaves_is_what_the_rc_and_zlogin_see(self):
        out = os.path.join(tempfile.mkdtemp(prefix="sa-zd-"), "seen")
        self.addCleanup(shutil.rmtree, os.path.dirname(out), True)
        files = {".zshenv": "export ZDOTDIR=$HOME/first\n",
                 "first/.zprofile": 'print -r -- "profile:${ZDOTDIR##*/}:${(t)ZDOTDIR}" >> %s\nZDOTDIR=$HOME/second\n' % out,
                 "first/.zshrc": "print -r -- first-rc >> %s\n" % out,
                 "second/.zshrc": 'print -r -- "rc:${ZDOTDIR##*/}:${(t)ZDOTDIR}" >> %s\n' % out,
                 "second/.zlogin": 'print -r -- "login:${ZDOTDIR##*/}" >> %s\n' % out}
        self.collect(files)
        with open(out) as fh:
            seen = {line for line in fh.read().split("\n") if line}
        # every start (counting runs and the traced run, both ways): the .zprofile sees what its .zshenv exported, the
        # rc is read from where the .zprofile pointed (still exported: assigning keeps the flag), and so is .zlogin
        self.assertEqual(seen, {"profile:first:scalar-export", "rc:second:scalar-export", "login:second"})

    def test_a_start_that_never_reaches_the_rc_is_not_a_measurement(self):
        files = {".zprofile": "exit 0\n", ".zshrc": "/usr/bin/true\n"}
        section = self.collect(files)
        for m in section["modes"]:
            self.assertIs(m.get("incomplete"), True, m["mode"])
            self.assertIs(m.get("rc_not_reached"), True, m["mode"])
        text = shellstart.render_text(section)
        self.assertIn("没量完", text)
        self.assertIn("没有走到 .zshrc", text)
        self.assertNotIn("卡住", text)
        self.assertEqual([m["mode"] for m in section["modes"] if m.get("incomplete")], ["notty", "tty"])


class ShellStartLiveTest(unittest.TestCase):
    """Starts real shells with this machine's own start-up files."""

    results = {}

    def get(self, rc):
        if rc not in self.results:
            self.results[rc] = shellstart.collect(rc=rc)
        return self.results[rc]

    def check_private(self, section):
        text = json.dumps(section, ensure_ascii=False) + shellstart.render_text(section)
        self.assertEqual(private_hits(text), [])
        for mode in section["modes"]:
            for row in mode["by_line"]:
                self.assertIsNone(re.search(r"[A-Za-z0-9_\-]{24,}", row["text"]), row["file"])

    def test_current_rc(self):
        section = self.get(None)
        self.assertEqual(schema.validate_section("shell_start", section), [])
        self.check_private(section)
        for mode in section["modes"]:
            self.assertNotIn("incomplete", mode)
            causes = {r["cause"] for r in mode["by_line"]}
            for row in mode["by_line"]:
                if row["file"].startswith("/etc/"):
                    self.assertEqual(row["cause"], "system-file")
            self.assertIn("system-file", causes)

    def test_rc_option_matches_plain_start(self):
        if not os.path.isfile(os.path.join(HOME, ".zshrc")):
            self.skipTest("no ~/.zshrc")
        plain, via = self.get(None), self.get("~/.zshrc")
        self.assertEqual(plain["rc"], via["rc"])
        for a, b in zip(plain["modes"], via["modes"]):
            # two separate measurements: allow run-to-run jitter, but the picture must be the same
            self.assertLessEqual(abs(a["total"] - b["total"]), max(2, a["total"] // 10), (a["total"], b["total"]))
            big = lambda m: {(r["file"], r["line"], r["cause"]) for r in m["by_line"] if r["count"] >= 2}  # noqa: E731
            self.assertLessEqual(len(big(a) ^ big(b)), 1, (big(a), big(b)))


if __name__ == "__main__":
    unittest.main()
