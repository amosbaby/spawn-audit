import copy
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from sa import catalog, report, schema, shellstart


def design_example():
    """The example snapshot in docs/DESIGN.md: the first fenced json block."""
    with open(os.path.join(ROOT, "docs", "DESIGN.md"), encoding="utf-8") as fh:
        text = fh.read()
    start = text.index("```json\n") + len("```json\n")
    return json.loads(text[start:text.index("\n```", start)])


class SchemaTest(unittest.TestCase):
    def test_design_example_fits(self):
        self.assertEqual(schema.validate(design_example()), [])

    def test_sections_are_optional(self):
        snap = design_example()
        for name in schema.SECTIONS:
            del snap[name]
        self.assertEqual(schema.validate(snap), [])

    def test_reports_each_problem(self):
        snap = design_example()
        snap["shell_start"]["modes"][0]["total"] = 6  # by_name and by_line no longer add up
        snap["hooks"][0]["recipe"] = "nope"
        del snap["label"]
        errs = schema.validate(snap)
        self.assertEqual(len(errs), 4, errs)

    def test_by_line_must_be_sorted(self):
        snap = design_example()
        mode = snap["shell_start"]["modes"][0]
        row = copy.deepcopy(mode["by_line"][0])
        row.update(line=1, procs={"zsh": 4}, count=4)
        mode["by_line"].append(row)
        mode["total"] += 4
        mode["by_name"]["zsh"] += 4
        self.assertTrue(any("从大到小" in e for e in schema.validate(snap)))

    def test_section_validator(self):
        self.assertEqual(schema.validate_section("shims", design_example()["shims"]), [])
        self.assertTrue(schema.validate_section("shims", {}))


class CatalogTest(unittest.TestCase):
    def test_the_ways_of_starting_a_shell_are_listed_in_one_order(self):
        self.assertEqual(tuple(catalog.MODES), ("notty", "tty"))
        self.assertEqual(shellstart.MODES, tuple(catalog.MODES))
        self.assertEqual(report.MODE_ORDER, tuple(catalog.MODES))

    def test_a_cause_nothing_produces_is_not_accepted(self):
        snap = design_example()
        snap["shell_start"]["modes"][0]["by_line"][0]["cause"] = "shim"  # shims and hooks rows carry a recipe, not a cause
        self.assertTrue(any("未登记的代号 shim" in e for e in schema.validate(snap)), schema.validate(snap))

    def test_codes_agree(self):
        self.assertEqual(set(catalog.CAUSE_RECIPE), set(catalog.CAUSES))
        for recipe in catalog.CAUSE_RECIPE.values():
            self.assertTrue(recipe is None or recipe in catalog.RECIPES)
        kept = {c for c, r in catalog.CAUSE_RECIPE.items() if r is None}
        self.assertEqual(kept | {"prompt-only"}, set(catalog.KEEP_REASON))
        for recipe in catalog.RECIPES.values():
            self.assertEqual(set(recipe), {"title", "summary", "tradeoff", "measured"})


if __name__ == "__main__":
    unittest.main()
