"""Scanner configuration: JSON file, suppression comments, allowlists."""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import Severity
from .rules import RULES_BY_ID, STRUCTURE_RULES

ALL_RULE_IDS = set(RULES_BY_ID) | set(STRUCTURE_RULES)

_SUPPRESS_RE = re.compile(
    r"skill-scan:\s*(ignore-next-line|ignore)\b([A-Z0-9,\s]*)", re.IGNORECASE
)


@dataclass
class ScanConfig:
    disabled_rules: set[str] = field(default_factory=set)
    disabled_categories: set[str] = field(default_factory=set)
    min_severity: Severity = Severity.INFO
    fail_on: Severity | None = Severity.HIGH
    allowlist_paths: list[str] = field(default_factory=list)
    category_deduction_cap: int = 40

    def rule_enabled(self, rule_id: str, category: str) -> bool:
        return rule_id not in self.disabled_rules and category not in self.disabled_categories

    def path_allowlisted(self, path: str) -> bool:
        normalised = path.replace("\\", "/")
        return any(
            fnmatch.fnmatch(normalised, pattern) or fnmatch.fnmatch(Path(normalised).name, pattern)
            for pattern in self.allowlist_paths
        )


def load_config(path: str | Path | None) -> ScanConfig:
    if path is None:
        return ScanConfig()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Config file must contain a JSON object.")
    known = {
        "disabled_rules", "disabled_categories", "min_severity",
        "fail_on", "allowlist_paths", "category_deduction_cap",
    }
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"Unknown config keys: {', '.join(sorted(unknown))}")

    disabled = {str(r).upper() for r in data.get("disabled_rules", [])}
    bad = disabled - ALL_RULE_IDS
    if bad:
        raise ValueError(f"Unknown rule ids in config: {', '.join(sorted(bad))}")

    fail_raw = data.get("fail_on", "high")
    fail_on = None if str(fail_raw).lower() in {"never", "none", "off"} else Severity.parse(str(fail_raw))

    cap = int(data.get("category_deduction_cap", 40))
    if not 0 <= cap <= 100:
        raise ValueError("category_deduction_cap must be between 0 and 100.")

    return ScanConfig(
        disabled_rules=disabled,
        disabled_categories={str(c).lower() for c in data.get("disabled_categories", [])},
        min_severity=Severity.parse(str(data.get("min_severity", "info"))),
        fail_on=fail_on,
        allowlist_paths=[str(p) for p in data.get("allowlist_paths", [])],
        category_deduction_cap=cap,
    )


def suppressed_rules_for_line(lines: list[str], line_number: int) -> set[str] | None:
    """Return suppressed rule ids for a 1 based line, or None for 'all'.

    Supported forms, usually inside an HTML comment:
      skill-scan: ignore PI001, SH004        (same line)
      skill-scan: ignore-next-line SH004     (line above the finding)
      skill-scan: ignore                     (all rules, same line)
    """
    suppressed: set[str] = set()
    suppress_all = False

    def absorb(text: str, wanted: str) -> None:
        nonlocal suppress_all
        for kind, ids in _SUPPRESS_RE.findall(text):
            if kind.lower() != wanted:
                continue
            named = {token.strip().upper() for token in re.split(r"[,\s]+", ids) if token.strip()}
            named &= ALL_RULE_IDS
            if named:
                suppressed.update(named)
            else:
                suppress_all = True

    if 1 <= line_number <= len(lines):
        absorb(lines[line_number - 1], "ignore")
    if line_number >= 2:
        absorb(lines[line_number - 2], "ignore-next-line")
    return None if suppress_all else suppressed
