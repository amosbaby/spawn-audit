import copy
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from sa import catalog, report, schema  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures", "report")
NAMES = ["timeline-1", "timeline-2", "timeline-3", "timeline-4", "minimal", "clean", "unknown", "hooks-many",
         "watch-multi"]


def load(name):
    with open(os.path.join(FIXTURES, name + ".json"), encoding="utf-8") as f:
        return json.load(f)


def timeline():
    return [load("timeline-%d" % i) for i in range(1, 5)]


def visible_text(page):
    """Page text without tags, scripts and styles, entities decoded (roughly what a reader sees)."""
    page = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.S)
    return report.html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", page)))


class FixtureTest(unittest.TestCase):
    def test_fixtures_fit_schema(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertEqual(schema.validate(load(name)), [])

    def test_every_fixture_renders(self):
        for name in NAMES:
            with self.subTest(name=name):
                page = report.render([load(name)])
                self.assertTrue(page.startswith("<!DOCTYPE html>"))
                self.assertIn("</html>", page)
                self.assertNotIn("输入有", page)  # no schema problems reported for valid input


class SelfContainedTest(unittest.TestCase):
    def test_no_external_references(self):
        # No xmlns attribute is emitted (bars are HTML, not SVG), so nothing on w3.org needs an exception here.
        for snaps in [timeline()] + [[load(n)] for n in NAMES]:
            page = report.render(snaps).lower()
            for bad in ("http://", "https://", "//cdn", "@import", "<link ", "src=\"", "url("):
                self.assertNotIn(bad, page)

    def test_deterministic(self):
        self.assertEqual(report.render(timeline()), report.render(timeline()))
        self.assertEqual(report.render([load("unknown")], "T"), report.render([load("unknown")], "T"))

    def test_title(self):
        self.assertIn("<title>进程开销体检报告</title>", report.render([load("minimal")]))
        page = report.render([load("minimal")], title="我的 <机器>")
        self.assertIn("<title>我的 &lt;机器&gt;</title>", page)


class EscapingTest(unittest.TestCase):
    def test_untrusted_strings_are_escaped(self):
        page = report.render([load("unknown")])
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)
        self.assertNotIn("<b>", page)
        self.assertIn("&lt;b&gt;&quot;引号&quot;&lt;/b&gt; &amp; 标签", page)

    def test_only_our_scripts(self):
        page = report.render([load("unknown")])
        scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", page, flags=re.S)
        self.assertEqual(len(scripts), 2)  # the head theme stub and the body enhancer
        for body in scripts:
            self.assertNotIn("alert", body)
            self.assertNotIn("引号", body)
        for tag in re.findall(r"<[a-zA-Z][^>]*>", page):  # escaped text never forms a tag
            self.assertIsNone(re.search(r"\son[a-z]+=", tag), tag)


class RobustnessTest(unittest.TestCase):
    def test_missing_sections(self):
        base = load("timeline-4")
        for drop in ([], ["shell_start"], ["shims", "hooks", "watch"], ["shell_start", "shims", "hooks", "watch"]):
            snap = copy.deepcopy(base)
            for key in drop:
                del snap[key]
            with self.subTest(drop=drop):
                page = report.render([snap])
                self.assertTrue(page.startswith("<!DOCTYPE html>"))
                if "shell_start" in drop:
                    self.assertNotIn('id="lines"', page)
                    self.assertIn("这份快照没有测 shell 启动", page)

    def test_empty_lists_and_nulls(self):
        snap = load("timeline-4")
        snap["shims"], snap["hooks"] = [], []
        snap["watch"]["by_parent"] = []
        for m in snap["shell_start"]["modes"]:
            m["by_line"], m["by_name"], m["unattributed"] = [], {"zsh": m["total"]}, m["total"]
        snap["machine"]["zsh"] = None
        self.assertEqual(schema.validate(snap), [])
        page = report.render([snap])
        self.assertIn("没有找到登记的钩子", page)
        self.assertIn("没对到具体行", page)

    def test_malformed_input_does_not_raise(self):
        snap = load("timeline-4")
        snap["shell_start"]["modes"][0]["by_line"].append("oops")
        snap["shell_start"]["modes"].append(None)
        snap["hooks"] = {"not": "a list"}
        snap["watch"]["by_parent"][0]["count"] = "many"
        snap["shims"][0]["direct"] = 5
        del snap["label"]
        for inputs in ([snap], [snap, 3, None], [], [None], "nonsense", [{}]):
            with self.subTest(inputs=type(inputs).__name__):
                page = report.render(inputs)
                self.assertTrue(page.startswith("<!DOCTYPE html>"))
        page = report.render([snap])
        self.assertIn("处不合格式", page)

    def test_an_unfinished_measurement_is_said_first(self):
        snap = load("timeline-4")
        self.assertNotIn("没量完", visible_text(report.render([snap])))
        snap["shell_start"]["modes"][0]["incomplete"] = True
        text = visible_text(report.render([snap]))
        self.assertIn("这次没量完", text)
        self.assertLess(text.index("这次没量完"), text.index("个进程"))  # before any number
        self.assertIn("没量完：启动在限定时间内没有结束", text)

    def test_a_start_that_never_reached_the_rc_is_not_called_a_hang(self):
        snap = load("timeline-4")
        snap["shell_start"]["modes"][0].update(incomplete=True, rc_not_reached=True)
        self.assertEqual(schema.validate(snap), [])
        text = visible_text(report.render([snap]))
        self.assertIn("这次没量完", text)
        self.assertIn("启动没有走到 .zshrc", text)
        self.assertNotIn("限定时间内没有结束", text)
        snap["shell_start"]["modes"][1]["incomplete"] = True  # the other way did hang
        text = visible_text(report.render([snap]))
        self.assertIn("启动没有走到 .zshrc", text)
        self.assertIn("启动在限定时间内没有结束", text)

    def test_what_the_measurement_could_not_see_is_said(self):
        snap = load("timeline-4")
        m = snap["shell_start"]["modes"][0]
        m["background"] = 2
        m["trace_broken"] = {"file": "~/.zshrc", "line": 41}
        snap["watch"]["total_exact"] = False
        next(p for p in snap["watch"]["by_parent"] if p["name"] == "node")["shells"][0]["flags"] = "?"
        self.assertEqual(schema.validate(snap), [])
        text = visible_text(report.render([snap]))
        self.assertIn("启动完之后还有 2 个后台进程在跑", text)
        self.assertIn("这份配置改了跟踪设置", text)
        self.assertIn("~/.zshrc 第 41 行", text)
        self.assertIn("至少 ", between(text, "全机新起", "工具看到"))
        self.assertNotIn("覆盖 92%", text)
        self.assertIn("没读到选项的 shell", text)
        self.assertNotIn("带 ? 选项", text)

    def test_no_rc_file_is_said(self):
        snap = load("timeline-4")
        snap["shell_start"]["rc_found"] = False
        self.assertEqual(schema.validate(snap), [])
        self.assertIn("没有找到 shell 配置文件", visible_text(report.render([snap])))

    def test_a_failed_shim_gets_no_numbers(self):
        snap = load("timeline-4")
        row = snap["shims"][0]
        row.update(procs=0, ms=0, error="没量成：调用失败（退出码 1）", recipe=None)
        self.assertEqual(schema.validate(snap), [])
        text = visible_text(report.render([snap]))
        self.assertIn("没量成：调用失败（退出码 1）", text)
        self.assertIn("这一项不下结论", text)
        self.assertNotIn("经垫片调一次", between(text, "命令经过垫片", "Claude Code 的钩子"))

    def test_an_unmeasured_comparison_is_named_not_drawn(self):
        snap = load("timeline-4")
        snap["shims"][0]["resolved"] = {"path": "~/proj/bin/python3", "procs": 0, "ms": 0, "error": "没量：不在可信目录里"}
        self.assertEqual(schema.validate(snap), [])
        text = visible_text(report.render([snap]))
        self.assertIn("现在实际调到的（~/proj/bin/python3）：没量：不在可信目录里", text)

    def test_wrong_types_in_the_new_keys_are_reported(self):
        snap = load("timeline-4")
        snap["shell_start"]["rc_found"] = "no"
        snap["shell_start"]["modes"][0]["background"] = "2"
        snap["shell_start"]["modes"][0]["trace_broken"] = {"file": 3, "line": "x"}
        snap["shims"][0]["error"] = 1
        snap["hooks"][0]["note"] = 1
        snap["watch"]["total_exact"] = "no"
        self.assertEqual(len(schema.validate(snap)), 7)
        self.assertTrue(report.render([snap]).startswith("<!DOCTYPE html>"))

    def test_non_finite_numbers_do_not_raise(self):
        def swap(node, value):
            if isinstance(node, dict):
                return {k: swap(v, value) for k, v in node.items()}
            if isinstance(node, list):
                return [swap(v, value) for v in node]
            return value if isinstance(node, (int, float)) and not isinstance(node, bool) else node

        for value in (float("inf"), float("-inf"), float("nan"), 10 ** 400, -1):
            with self.subTest(value=repr(value)[:12]):
                snaps = [swap(load("timeline-3"), value), swap(load("timeline-4"), value)]
                page = report.render(snaps)
                self.assertTrue(page.startswith("<!DOCTYPE html>"))
                self.assertIn("处不合格式", page)  # the footer lists what the validator rejected

    def test_empty_input(self):
        page = report.render([])
        self.assertIn("没有可用的快照", page)


class ContentTest(unittest.TestCase):
    def test_timeline_labels_and_numbers(self):
        text = visible_text(report.render(timeline()))
        for label in ("最初", "nvm 加 --no-use 之后", "pyenv init 换成静态写法之后", "现在"):
            self.assertIn(label, text)
        for n in ("211", "34", "13", "5", "11"):
            self.assertRegex(text, r"(?<!\d){}(?!\d)".format(n))
        self.assertIn("每次改动之后少了多少", text)
        self.assertIn("比「最初」的 211 个少 206 个", text)

    def test_the_footer_says_how_the_numbers_were_taken_and_how_to_measure_again(self):
        text = visible_text(report.render([load("timeline-4")]))
        # a rerun has to use the same --out directory, or the new snapshot is not on this timeline
        self.assertIn("spawn_audit.py doctor --out <上次的目录> --label 改后", text)
        self.assertIn("每种方式测两次，取较小的一次（单次超过 5 秒就只测一次）", text)
        # what the count leaves out: processes started when the prompt is first drawn
        self.assertIn("zsh -l -i -c true", text)
        self.assertIn("不画提示符", text)
        self.assertIn("--out ~/spawn-audit-out", visible_text(report.render([])))  # the report with nothing in it

    def test_single_snapshot_has_no_trend(self):
        self.assertNotIn('id="trend"', report.render([load("timeline-4")]))

    def test_fix_cards_use_catalog(self):
        page = report.render([load("timeline-1")])
        text = visible_text(page)
        for code in ("nvm-no-use", "pyenv-init-static", "tty-gate", "cache-init", "pyenv-fast"):
            self.assertIn('id="fix-{}"'.format(code), page)
            self.assertIn(catalog.RECIPES[code]["title"], text)
            self.assertIn(catalog.RECIPES[code]["tradeoff"], text)
            self.assertIn("references/recipes.md 的 {} 一节".format(code), text)
        # biggest saving first: nvm (177) before pyenv-fast (83) before pyenv init (21)
        order = [page.index('id="fix-{}"'.format(c)) for c in ("nvm-no-use", "pyenv-fast", "pyenv-init-static")]
        self.assertEqual(order, sorted(order))
        # one card per recipe even though tty-gate covers three lines in two modes
        self.assertEqual(page.count('id="fix-tty-gate"'), 1)
        self.assertIn("先改「{}」".format(catalog.RECIPES["nvm-no-use"]["title"]), text)

    def test_now_points_at_the_hook(self):
        text = visible_text(report.render(timeline()))
        self.assertIn(catalog.RECIPES["hook-absolute-interpreter"]["title"], text)
        self.assertIn("「MenuBarApp」在观察期间起了 4 次交互式 shell", text)
        self.assertIn("覆盖 92%", text)
        self.assertIn("已经不经过它了", text)
        self.assertIn("钩子本身没有被执行", text)

    def test_a_line_outside_the_rc_gets_no_fix_card_and_says_why(self):
        snap = load("clean")
        for m in snap["shell_start"]["modes"]:
            for r in m["by_line"]:
                if r["line"] == 124:
                    r.update(file="~/.zprofile", line=2, text='eval "$(pyenv init -)"', cause="pyenv-init", recipe=None,
                             outside_rc=True)
        self.assertEqual(schema.validate(snap), [])
        page = report.render([snap])
        text = visible_text(page)
        self.assertNotIn("可以怎么改", text)  # no fix card: the tool gives no recipe for this line
        self.assertNotIn("可以改：", text)
        self.assertIn("~/.zprofile:2", text)
        self.assertIn("每次启动都执行 pyenv init", text)
        self.assertIn("compare 只能比较 ~/.zshrc", text)
        self.assertIn("验证不了", text)
        self.assertNotIn("目前没有现成的改法", text)  # not filed under "leave it alone, no recipe exists"
        self.assertIn('id="keep-outside"', page)
        self.assertIn("不给改法", text)

    def test_keep_reasons_from_catalog(self):
        text = visible_text(report.render([load("timeline-4")]))
        for cause in ("secret-fetch", "per-shell-init", "system-file", "self-fork"):
            self.assertIn(catalog.KEEP_REASON[cause], text)

    def test_clean_says_nothing_to_do(self):
        text = visible_text(report.render([load("clean")]))
        self.assertIn("没有需要改的", text)
        self.assertNotIn("可以怎么改", text)

    def test_unknown_lists_unrecognised(self):
        text = visible_text(report.render([load("unknown")]))
        self.assertIn("没认出来的", text)
        self.assertIn("没对到具体行", text)
        # notty: 3 unattributed + 3 + 2 on lines without a cause
        self.assertIn("有 8 个进程没认出原因", text)
        self.assertNotIn("可以怎么改", text)

    def test_minimal_single_mode(self):
        page = report.render([load("minimal")])
        self.assertNotIn('role="tablist"', page)
        self.assertIn("应用起的 shell 每次带出", page)
        self.assertNotIn("终端窗口里的 shell 每次带出", page)
        self.assertIn('id="fix-tty-gate"', page)


def between(text, start, end):
    i = text.index(start)
    return text[i:text.index(end, i + len(start))]


class TimelineStepTest(unittest.TestCase):
    def test_each_step_names_its_lines(self):
        text = visible_text(report.render(timeline()))
        step1 = between(text, "「最初」→「nvm 加 --no-use 之后」", "2026-12-08 10:40")
        self.assertIn("两种方式都少了 177 个进程（211 → 34）", step1)  # same change in both modes: one sentence
        self.assertIn("177 → 0", step1)
        self.assertIn(catalog.CAUSES["nvm-auto-use"], step1)
        self.assertNotIn("~/.zshrc:38", step1)  # files, not line numbers
        step3 = between(text, "「pyenv init 换成静态写法之后」→「现在」", "2026-12-09 09:30")
        self.assertIn("应用起的 shell 少了 8 个进程（13 → 5）", step3)
        self.assertIn("另有 2 行也有变化", step3)  # top 3 only
        tty = step3[step3.index("终端窗口里的 shell 少了 2 个进程（13 → 11）"):]
        self.assertIn("zoxide", tty)
        # starship / highlighting / fzf got a `[[ -n $TTY ]] &&` prefix and a new line number in tty:
        # still the same lines, unchanged, so they are not listed
        self.assertNotIn("starship", tty)
        self.assertNotIn("highlighting", tty)

    def test_rows_match_across_edits(self):
        old = [{"file": "~/.zshrc", "text": 'source "$NVM_DIR/nvm.sh"', "procs": {"zsh": 9}, "count": 9},
               {"file": "~/.zshrc", "text": "autoload -Uz compinit && compinit", "procs": {"zsh": 1}, "count": 1}]
        new = [{"file": "~/.zshrc", "text": "autoload -Uz compinit && compinit", "procs": {"zsh": 1}, "count": 1},
               {"file": "~/.zshrc", "text": 'source "$NVM_DIR/nvm.sh" --no-use', "procs": {"zsh": 2}, "count": 2},
               {"file": "~/.zprofile", "text": 'source "$NVM_DIR/nvm.sh"', "procs": {"zsh": 1}, "count": 1}]
        pairs, gone, added = report._match_rows(old, new)
        self.assertEqual(sorted(pairs), [(0, 1), (1, 0)])
        self.assertEqual((gone, added), ([], [2]))  # another file is never the same line

    def test_no_step_across_a_gap(self):
        snaps = timeline()
        del snaps[1]["shell_start"]
        text = visible_text(report.render(snaps))
        self.assertNotIn("→「nvm 加 --no-use 之后」", text)
        self.assertNotIn("「最初」→「pyenv init", text)
        self.assertIn("「pyenv init 换成静态写法之后」→「现在」", text)

    def test_no_step_without_a_common_mode(self):
        snaps = timeline()[2:]
        snaps[0]["shell_start"]["modes"] = [m for m in snaps[0]["shell_start"]["modes"] if m["mode"] == "tty"]
        snaps[1]["shell_start"]["modes"] = [m for m in snaps[1]["shell_start"]["modes"] if m["mode"] == "notty"]
        self.assertNotIn('class="tl-step"', report.render(snaps))


class SnapshotPickerTest(unittest.TestCase):
    def test_every_snapshot_has_a_view_last_one_shown(self):
        page = report.render(timeline())
        views = re.findall(r'<div class="snapview" data-snap="(\d+)"( hidden)?>', page)
        self.assertEqual(views, [("0", " hidden"), ("1", " hidden"), ("2", " hidden"), ("3", "")])
        self.assertIn('<select id="snap-pick"', page)
        ids = re.findall(r'\bid="([^"]+)"', page)
        self.assertEqual(len(ids), len(set(ids)))  # ids stay unique across the views
        # only the newest view links to the fix cards
        self.assertNotIn('href="#fix-tty-gate"', page)  # older views show the badge as text
        self.assertIn('<span class="badge fix">可以改：{}</span>'.format(catalog.RECIPES["tty-gate"]["title"]), page)

    def test_single_snapshot_has_no_picker(self):
        self.assertNotIn('<select id="snap-pick"', report.render([load("timeline-4")]))


class HooksTest(unittest.TestCase):
    def test_many_hooks_none_through_shim(self):
        page = report.render([load("hooks-many")])
        text = visible_text(page)
        # 5 of the 32 have no interpreter: they are not counted as "fine"
        self.assertIn("32 个钩子里，认出解释器的 27 个都不经过垫片。另有 5 个没认出用的解释器，不下结论。",
                      between(text, "Claude Code 的钩子", "静态推断"))
        self.assertNotIn("都不经过垫片，不用改", text)
        self.assertNotIn('class="hk hot"', page)
        self.assertIn("<summary>27 个钩子不经过垫片，5 个没认出</summary>", page)
        self.assertIn('<details class="hk-rest">', page)  # folded by default
        self.assertIn("5 个没认出用的解释器", text)

    def test_first_screen_names_what_has_no_conclusion(self):
        snap = load("hooks-many")
        text = visible_text(report.render([snap]))
        self.assertIn("没有结论的部分：5 个钩子没认出用的解释器", text)
        snap["hooks"] = [h for h in snap["hooks"] if h["interpreter"]]
        self.assertNotIn("没有结论的部分", visible_text(report.render([snap])))

    def test_all_known_hooks_say_nothing_to_change(self):
        snap = load("hooks-many")
        snap["hooks"] = [h for h in snap["hooks"] if h["interpreter"]]
        text = visible_text(report.render([snap]))
        self.assertIn("27 个钩子都不经过垫片，不用改。", text)
        self.assertNotIn("没认出", between(text, "Claude Code 的钩子", "静态推断"))

    def test_a_hook_that_was_not_measured_says_why(self):
        snap = load("hooks-many")
        row = next(h for h in snap["hooks"] if h["interpreter"])
        row["est_procs"], row["note"] = None, "没量（路径来自钩子，不执行）"
        self.assertEqual(schema.validate(snap), [])
        self.assertIn("没量（路径来自钩子，不执行）", visible_text(report.render([snap])))

    def test_only_shim_hooks_get_cards(self):
        page = report.render([load("timeline-4")])
        self.assertEqual(page.count('class="hk hot"'), 1)
        self.assertIn("<summary>3 个钩子不经过垫片，1 个没认出</summary>", page)
        self.assertIn("5 个钩子里有 1 个每次触发都会经过垫片", visible_text(page))


class WatchTest(unittest.TestCase):
    def test_interactive_shells_are_decided_by_the_one_shared_rule(self):
        self.assertIs(report.reads_rc, schema.reads_rc)

    def test_one_callout_per_source_and_at_most_three(self):
        page = report.render([load("watch-multi")])
        text = visible_text(page)
        self.assertEqual(page.count('<div class="callout"><p class="ff-title">反复起 shell'), 3)
        self.assertIn("另有 1 个来源也在反复起交互式 shell", text)
        # agent-cli: -ilc x6 (5 each), -i -c x3 (4 each), -ic x40 (0 each) merged; the login-only -lc is left out
        self.assertIn("「agent-cli」在观察期间起了 49 次交互式 shell", text)
        self.assertIn("合计 42 个", text)
        self.assertIn("正常使用，不用处理", text)
        callouts = "".join(re.findall(r'<div class="callout">[\s\S]+?</div>', page))
        self.assertNotIn("idle-helper", callouts)  # interactive, but starts nothing
        self.assertNotIn("login-only", callouts)  # -l only: does not read ~/.zshrc
        self.assertNotIn("合计 0 个", callouts)

    def chain_snapshot(self):
        snap = load("watch-multi")
        snap["watch"]["chains"] = [
            {"levels": [{"name": "launchd", "n_pids": 1, "pids": [{"pid": 1, "start": 1.0, "alive": True}]},
                        {"name": "git", "n_pids": 1, "pids": [{"pid": 100, "start": 10.0, "alive": False}]},
                        {"name": "bash", "n_pids": 4, "pids": [{"pid": 300, "start": 30.0, "alive": False}]}],
             "count": 3042, "per_sec": 25.3, "first_t": 0.3, "last_t": 119.8, "children": {"sleep": 3042}, "orphan": True},
            {"levels": [{"name": "<img src=x onerror=alert(1)>", "n_pids": 1, "pids": [{"pid": 7, "start": None}]}],
             "broken": "exited", "count": 5, "per_sec": 0.04, "first_t": 1, "last_t": 2, "children": {"ls": 5}},
        ]
        snap["watch"]["chains_rest"] = {"kinds": 3, "count": 9}
        return snap

    def test_chains_are_shown_with_names_and_pids_only(self):
        snap = self.chain_snapshot()
        self.assertEqual(schema.validate(snap), [])
        page = report.render([snap])
        text = visible_text(page)
        self.assertNotIn("输入有", page)
        self.assertIn("launchd → git → bash", text)
        self.assertIn("起了：sleep ×3042", text)
        self.assertIn("约每秒 25.3 个", text)
        self.assertIn("git：pid 100（已退出）", text)
        self.assertIn("bash：pid 300（已退出） 等共 4 个", text)
        self.assertIn("可能是遗留的孤儿进程：git 直接挂在 launchd 下", text)
        self.assertIn("（父进程已退出）", text)
        self.assertIn("再往上的父进程在被看到之前就退出了", text)
        self.assertIn("另有一些链没列出（共 9 个进程）", text)
        self.assertEqual(text.count("可能是遗留的孤儿进程"), 1)

    def test_chain_names_are_escaped(self):
        page = report.render([self.chain_snapshot()])
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)

    def test_snapshot_without_chains_still_reports(self):
        snap = load("watch-multi")
        self.assertNotIn("chains", snap["watch"])
        page = report.render([snap])
        self.assertNotIn("祖先链", page)
        self.assertNotIn("输入有", page)
        self.assertIn("反复起 shell", page)
        # and as the older half of a timeline
        page = report.render([snap, self.chain_snapshot()])
        self.assertIn("祖先链", page)
        self.assertNotIn("输入有", page)

    def test_malformed_chains_never_raise(self):
        snap = self.chain_snapshot()
        snap["watch"]["chains"] = [None, {"levels": "x", "count": "many"}, {"levels": [{"name": 5}, {"name": "bash", "pids": [{"pid": "1"}]}], "count": None}]
        snap["watch"]["chains_rest"] = "lots"
        page = report.render([snap])
        self.assertIn("输入有", page)  # reported, not raised


if __name__ == "__main__":
    unittest.main()
