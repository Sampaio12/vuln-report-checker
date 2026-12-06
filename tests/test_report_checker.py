"""Tests for vuln-report-checker (stdlib unittest only)."""

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from report_checker import (  # noqa: E402
    class_info,
    is_known_class,
    list_classes,
    render_template,
    report_to_markdown,
    score_report,
    validate,
)
from report_checker.cli import main as cli_main  # noqa: E402
from report_checker.validator import load_allowlist, load_report  # noqa: E402

HERE = Path(__file__).resolve().parent
EXAMPLES = HERE.parent / "examples"


def good_report():
    return json.loads((EXAMPLES / "good_report.json").read_text(encoding="utf-8"))


def bad_report():
    return json.loads((EXAMPLES / "bad_report.json").read_text(encoding="utf-8"))


class TestClasses(unittest.TestCase):
    def test_24_classes(self):
        self.assertEqual(len(list_classes()), 24)
        slugs = [c["slug"] for c in list_classes()]
        self.assertEqual(len(set(slugs)), 24)

    def test_known_and_unknown(self):
        self.assertTrue(is_known_class("xss"))
        self.assertTrue(is_known_class("SQL-Injection"))
        self.assertFalse(is_known_class("something-weird"))
        self.assertFalse(is_known_class(""))

    def test_class_info(self):
        info = class_info("ssrf")
        self.assertEqual(info["name"], "Server-Side Request Forgery (SSRF)")
        self.assertEqual(info["cwe"], "CWE-918")
        self.assertIsNone(class_info("nope"))


class TestValidator(unittest.TestCase):
    def test_good_report_is_valid(self):
        result = validate(good_report(), allowlist=["example.com"])
        self.assertTrue(result["valid"], result["errors"])
        self.assertEqual(result["errors"], [])

    def test_bad_report_is_invalid(self):
        result = validate(bad_report())
        self.assertFalse(result["valid"])
        self.assertGreaterEqual(len(result["errors"]), 5)

    def test_missing_fields_fail_closed(self):
        result = validate({})
        self.assertFalse(result["valid"])
        self.assertIn("Missing required field: 'title'.", result["errors"])

    def test_missing_authorization_rejected(self):
        report = good_report()
        report["scope"] = "I just tested it."
        result = validate(report, allowlist=["example.com"])
        self.assertFalse(result["valid"])
        self.assertTrue(any("authorization" in e.lower() for e in result["errors"]))

    def test_red_flag_scope_rejected(self):
        report = good_report()
        report["scope"] = "Bug bounty program at https://example.com/security, tested without permission."
        result = validate(report, allowlist=["example.com"])
        self.assertFalse(result["valid"])

    def test_out_of_scope_asset_flagged(self):
        result = validate(good_report(), allowlist=["other-site.example"])
        self.assertFalse(result["valid"])
        self.assertTrue(any("out of scope" in e.lower() for e in result["errors"]))

    def test_no_allowlist_warns_not_errors(self):
        result = validate(good_report(), allowlist=[])
        self.assertTrue(result["valid"])
        self.assertTrue(any("allowlist" in w.lower() for w in result["warnings"]))

    def test_unknown_class_rejected(self):
        report = good_report()
        report["vulnerability_class"] = "magic-bug"
        self.assertFalse(validate(report)["valid"])

    def test_too_few_steps_rejected(self):
        report = good_report()
        report["steps_to_reproduce"] = ["Open the site."]
        self.assertFalse(validate(report)["valid"])

    def test_short_impact_rejected(self):
        report = good_report()
        report["impact"] = "bad"
        self.assertFalse(validate(report)["valid"])

    def test_placeholder_remediation_rejected(self):
        report = good_report()
        report["remediation"] = "fix it"
        self.assertFalse(validate(report)["valid"])

    def test_non_dict_rejected(self):
        self.assertFalse(validate("not a dict")["valid"])

    def test_load_report_missing_file(self):
        with self.assertRaises(ValueError):
            load_report(EXAMPLES / "does-not-exist.json")

    def test_load_allowlist(self):
        allow = load_allowlist(EXAMPLES / "allowlist.txt")
        self.assertIn("example.com", allow)
        self.assertEqual(load_allowlist(None), [])
        self.assertEqual(load_allowlist(EXAMPLES / "nope.txt"), [])


class TestScoring(unittest.TestCase):
    def test_good_scores_high(self):
        score = score_report(good_report(), allowlist=["example.com"])
        self.assertGreaterEqual(score["total"], 85)
        self.assertTrue(score["valid"])
        self.assertFalse(score["capped"])
        self.assertEqual(sum(s["max"] for s in score["sections"].values()), 100)

    def test_bad_scores_low_and_capped(self):
        score = score_report(bad_report())
        self.assertLessEqual(score["total"], 49)
        self.assertFalse(score["valid"])

    def test_per_section_feedback_present(self):
        score = score_report(good_report(), allowlist=["example.com"])
        for field, sec in score["sections"].items():
            self.assertIn("feedback", sec)
            self.assertTrue(sec["feedback"])

    def test_copy_of_good_with_one_missing_field_drops(self):
        report = good_report()
        del report["evidence"]
        score = score_report(report, allowlist=["example.com"])
        self.assertEqual(score["sections"]["evidence"]["points"], 0)
        self.assertLess(score["total"], 100)


class TestTemplate(unittest.TestCase):
    def test_template_contains_all_classes(self):
        text = render_template()
        for c in list_classes():
            self.assertIn(c["slug"], text)
        self.assertIn("Steps to reproduce", text)
        self.assertIn("Scope and authorization", text)

    def test_report_to_markdown(self):
        md = report_to_markdown(good_report())
        self.assertIn("Stored XSS", md)
        self.assertIn("Steps to reproduce", md)
        self.assertIn("1.", md)


class TestCLI(unittest.TestCase):
    def test_cli_validate_good(self):
        self.assertEqual(
            cli_main(["validate", str(EXAMPLES / "good_report.json"),
                      "--allowlist", str(EXAMPLES / "allowlist.txt")]), 0)

    def test_cli_validate_bad(self):
        self.assertEqual(cli_main(["validate", str(EXAMPLES / "bad_report.json")]), 1)

    def test_cli_score_good(self):
        self.assertEqual(
            cli_main(["score", str(EXAMPLES / "good_report.json"),
                      "--allowlist", str(EXAMPLES / "allowlist.txt")]), 0)

    def test_cli_template(self):
        self.assertEqual(cli_main(["template"]), 0)

    def test_cli_classes(self):
        self.assertEqual(cli_main(["classes"]), 0)

    def test_cli_missing_file(self):
        self.assertEqual(cli_main(["validate", str(EXAMPLES / "nope.json")]), 2)


if __name__ == "__main__":
    unittest.main()
