"""Offline deterministic security scanner for AI agent skill files.

Quick start::

    from agent_skill_security_scanner import scan_text

    report = scan_text(open("SKILL.md").read(), path="SKILL.md")
    print(report.score, report.grade, len(report.findings))
"""
from .config import ScanConfig, load_config
from .models import FileReport, Finding, ScanReport, Severity
from .parser import ParsedSkill, parse_file, parse_text
from .rules import RULES
from .scanner import collect_markdown_files, scan_file, scan_paths, scan_text

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "RULES",
    "FileReport",
    "Finding",
    "ParsedSkill",
    "ScanConfig",
    "ScanReport",
    "Severity",
    "collect_markdown_files",
    "load_config",
    "parse_file",
    "parse_text",
    "scan_file",
    "scan_paths",
    "scan_text",
]
