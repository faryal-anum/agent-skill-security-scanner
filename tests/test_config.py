import json
import tempfile
import unittest
from pathlib import Path

from helpers import rule_ids, skill

from agent_skill_security_scanner import ScanConfig, Severity, load_config, scan_text
from agent_skill_security_scanner.config import suppressed_rules_for_line

DELETE_LINE = "rm " + "-rf /tmp/build-output"


def write_config(tmp, data):
    path = Path(tmp) / "skill-scan.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class LoadConfigTests(unittest.TestCase):
    def test_none_gives_defaults(self):
        config = load_config(None)
        self.assertEqual(config.fail_on, Severity.HIGH)
        self.assertEqual(config.min_severity, Severity.INFO)
        self.assertEqual(config.category_deduction_cap, 40)

    def test_full_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = load_config(write_config(tmp, {
                "disabled_rules": ["sh004"],
                "disabled_categories": ["Privacy"],
                "min_severity": "medium",
                "fail_on": "critical",
                "allowlist_paths": ["vendor/*"],
                "category_deduction_cap": 25,
            }))
        self.assertEqual(config.disabled_rules, {"SH004"})
        self.assertEqual(config.disabled_categories, {"privacy"})
        self.assertEqual(config.min_severity, Severity.MEDIUM)
        self.assertEqual(config.fail_on, Severity.CRITICAL)
        self.assertEqual(config.allowlist_paths, ["vendor/*"])
        self.assertEqual(config.category_deduction_cap, 25)

    def test_fail_on_never(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = load_config(write_config(tmp, {"fail_on": "never"}))
        self.assertIsNone(config.fail_on)

    def test_unknown_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_config(write_config(tmp, {"surprise": True}))

    def test_unknown_rule_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_config(write_config(tmp, {"disabled_rules": ["XX999"]}))

    def test_structure_rule_can_be_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = load_config(write_config(tmp, {"disabled_rules": ["ST001"]}))
        self.assertEqual(config.disabled_rules, {"ST001"})

    def test_bad_cap_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_config(write_config(tmp, {"category_deduction_cap": 101}))

    def test_bad_severity_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_config(write_config(tmp, {"min_severity": "spicy"}))

    def test_non_object_config_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "c.json"
            path.write_text("[1, 2]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)


class ConfigEffectTests(unittest.TestCase):
    def test_disabled_rule(self):
        config = ScanConfig(disabled_rules={"SH001"})
        self.assertNotIn("SH001", rule_ids(scan_text(skill(DELETE_LINE), config=config)))

    def test_disabled_category(self):
        config = ScanConfig(disabled_categories={"dangerous-shell"})
        self.assertEqual(scan_text(skill(DELETE_LINE), config=config).findings, [])

    def test_rule_enabled_helper(self):
        config = ScanConfig(disabled_rules={"SH001"},
                            disabled_categories={"privacy"})
        self.assertFalse(config.rule_enabled("SH001", "dangerous-shell"))
        self.assertFalse(config.rule_enabled("PR001", "privacy"))
        self.assertTrue(config.rule_enabled("SH004", "dangerous-shell"))

    def test_allowlist_by_name_and_glob(self):
        config = ScanConfig(allowlist_paths=["LEGACY.md", "*/vendor/*"])
        self.assertTrue(config.path_allowlisted("docs/LEGACY.md"))
        self.assertTrue(config.path_allowlisted("a/vendor/SKILL.md"))
        self.assertFalse(config.path_allowlisted("a/SKILL.md"))


class SuppressionTests(unittest.TestCase):
    def test_same_line_ignore_named_rule(self):
        text = skill(DELETE_LINE + " <!-- skill-scan: ignore SH001 -->")
        self.assertNotIn("SH001", rule_ids(scan_text(text)))

    def test_ignore_next_line(self):
        text = skill("<!-- skill-scan: ignore-next-line SH001 -->\n" + DELETE_LINE)
        self.assertNotIn("SH001", rule_ids(scan_text(text)))

    def test_ignore_all_rules_same_line(self):
        text = skill(DELETE_LINE + " <!-- skill-scan: ignore -->")
        self.assertNotIn("SH001", rule_ids(scan_text(text)))

    def test_suppression_for_other_rule_does_not_apply(self):
        text = skill(DELETE_LINE + " <!-- skill-scan: ignore SH004 -->")
        self.assertIn("SH001", rule_ids(scan_text(text)))

    def test_suppressed_rules_helper(self):
        lines = ["<!-- skill-scan: ignore-next-line SH001, SH004 -->", DELETE_LINE]
        self.assertEqual(suppressed_rules_for_line(lines, 2), {"SH001", "SH004"})
        self.assertEqual(suppressed_rules_for_line(lines, 1), set())

    def test_suppression_is_case_insensitive(self):
        text = skill(DELETE_LINE + " <!-- SKILL-SCAN: IGNORE sh001 -->")
        self.assertNotIn("SH001", rule_ids(scan_text(text)))


class SeverityTests(unittest.TestCase):
    def test_parse_case_insensitive(self):
        self.assertEqual(Severity.parse(" High "), Severity.HIGH)

    def test_parse_invalid(self):
        with self.assertRaises(ValueError):
            Severity.parse("urgent")

    def test_rank_order(self):
        ranks = [s.rank for s in (Severity.INFO, Severity.LOW, Severity.MEDIUM,
                                  Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(ranks, sorted(ranks))

    def test_weights_increase_with_severity(self):
        weights = [s.weight for s in (Severity.INFO, Severity.LOW, Severity.MEDIUM,
                                      Severity.HIGH, Severity.CRITICAL)]
        self.assertEqual(weights, sorted(weights))


if __name__ == "__main__":
    unittest.main()
