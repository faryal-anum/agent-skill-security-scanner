"""Shared test bootstrap: make src/ importable and build skill text.

Trigger strings in this suite are assembled programmatically from fragments.
They exist only as in-memory test data for the defensive scanner; the repo
ships no standalone risky instruction file.
"""
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

REPO = Path(__file__).resolve().parents[1]

HEADER = (
    "---\n"
    "name: sample-skill\n"
    "description: A sample skill used by the scanner test suite for checks.\n"
    "---\n\n"
    "# Sample Skill\n\n"
)


def skill(body: str) -> str:
    """Wrap a body line in valid frontmatter plus a heading."""
    return HEADER + body + "\n"


def rule_ids(report) -> set:
    return {finding.rule_id for finding in report.findings}
