"""Command line interface.

Exit codes: 0 = passed the fail threshold, 1 = findings at or above the
threshold, 2 = usage or input error.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import load_config
from .models import Severity
from .report import RENDERERS
from .rules import RULES, STRUCTURE_RULES
from .scanner import scan_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-scan",
        description="Offline deterministic security scanner for AI agent skill files "
                    "(SKILL.md and markdown instruction packs).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan skill files or directories (recursive *.md).")
    scan.add_argument("targets", nargs="+", help="Files or directories to scan.")
    scan.add_argument("--format", choices=sorted(RENDERERS), default="text",
                      help="Report format (default: text).")
    scan.add_argument("--output", "-o", help="Write the report to this file instead of stdout.")
    scan.add_argument("--config", help="JSON config: disabled_rules, fail_on, allowlist_paths, ...")
    scan.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "never"],
                      help="Fail (exit 1) when a finding is at or above this severity.")
    scan.add_argument("--min-severity", choices=[s.value for s in Severity],
                      help="Hide findings below this severity.")

    sub.add_parser("rules", help="Print the full rule catalog.")
    return parser


def _print_rules() -> int:
    print(f"{'ID':<7}{'SEVERITY':<10}{'CATEGORY':<22}TITLE")
    for rule in RULES:
        print(f"{rule.rule_id:<7}{rule.severity.value:<10}{rule.category:<22}{rule.title}")
    for rule_id, (category, severity, title, _fix) in STRUCTURE_RULES.items():
        print(f"{rule_id:<7}{severity.value:<10}{category:<22}{title}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        return _print_rules()
    if args.command != "scan":
        parser.print_help()
        return 2

    try:
        config = load_config(args.config)
        if args.fail_on is not None:
            config.fail_on = None if args.fail_on == "never" else Severity.parse(args.fail_on)
        if args.min_severity is not None:
            config.min_severity = Severity.parse(args.min_severity)
        report = scan_paths(args.targets, config)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered = RENDERERS[args.format](report)
    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report: {exc}", file=sys.stderr)
            return 2
        print(f"Wrote {args.format} report to {args.output} "
              f"(score {report.score}/100, {len(report.findings)} findings)")
    else:
        sys.stdout.write(rendered)

    if config.fail_on is not None:
        worst = report.max_severity()
        if worst is not None and worst.rank >= config.fail_on.rank:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
