import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from helpers import REPO, skill

from agent_skill_security_scanner.cli import main

SAFE = str(REPO / "examples" / "safe-skill" / "SKILL.md")


def run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    def _risky_file(self, tmp):
        path = Path(tmp) / "SKILL.md"
        path.write_text(skill("rm " + "-rf /tmp/build-output"), encoding="utf-8")
        return str(path)

    def test_scan_safe_example_exit_0(self):
        code, out, _ = run_cli(["scan", SAFE])
        self.assertEqual(code, 0)
        self.assertIn("Score: 100/100 (grade A)", out)

    def test_scan_risky_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run_cli(["scan", self._risky_file(tmp)])
        self.assertEqual(code, 1)
        self.assertIn("SH001", out)

    def test_fail_on_never_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, _ = run_cli(["scan", self._risky_file(tmp), "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_critical_ignores_medium(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SKILL.md"
            path.write_text(skill("sudo " + "apt update"), encoding="utf-8")
            code, _, _ = run_cli(["scan", str(path), "--fail-on", "critical"])
        self.assertEqual(code, 0)

    def test_missing_target_exit_2(self):
        code, _, err = run_cli(["scan", "no/such/SKILL.md"])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_no_command_exit_2(self):
        code, out, _ = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("skill-scan", out)

    def test_rules_subcommand_lists_catalog(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("PI001", out)
        self.assertIn("ST005", out)
        self.assertEqual(len(out.strip().splitlines()), 64)  # header + 63 rules

    def test_json_format(self):
        code, out, _ = run_cli(["scan", SAFE, "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["score"], 100)

    def test_markdown_format(self):
        code, out, _ = run_cli(["scan", SAFE, "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("# Agent Skill Security Report", out)

    def test_html_format(self):
        code, out, _ = run_cli(["scan", SAFE, "--format", "html"])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("<!DOCTYPE html>"))

    def test_sarif_format(self):
        code, out, _ = run_cli(["scan", SAFE, "--format", "sarif"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["version"], "2.1.0")

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.json"
            code, out, _ = run_cli(["scan", SAFE, "--format", "json",
                                    "--output", str(target)])
            self.assertEqual(code, 0)
            self.assertIn("Wrote json report", out)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["grade"], "A")

    def test_min_severity_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SKILL.md"
            path.write_text(skill("sudo " + "apt update"), encoding="utf-8")
            code, out, _ = run_cli(["scan", str(path), "--min-severity", "critical"])
        self.assertEqual(code, 0)
        self.assertIn("Findings: 0", out)

    def test_config_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({"disabled_rules": ["SH001"],
                                          "fail_on": "never"}), encoding="utf-8")
            code, out, _ = run_cli(["scan", self._risky_file(tmp),
                                    "--config", str(config)])
        self.assertEqual(code, 0)
        self.assertNotIn("SH001", out)

    def test_bad_config_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps({"disabled_rules": ["XX999"]}), encoding="utf-8")
            code, _, err = run_cli(["scan", SAFE, "--config", str(config)])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_scan_directory(self):
        code, out, _ = run_cli(["scan", str(REPO / "examples" / "safe-skill")])
        self.assertEqual(code, 0)
        self.assertIn("Files: 1", out)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stdout(io.StringIO()):
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
