"""Scanning engine: apply rules, redact evidence, score files."""
from __future__ import annotations

import re
from pathlib import Path

from .config import ScanConfig, suppressed_rules_for_line
from .models import FileReport, Finding, ScanReport, Severity, grade_for_score
from .parser import ParsedSkill, parse_file, parse_text
from .rules import RULES, STRUCTURE_RULES

_COMPILED = [(rule, rule.compile()) for rule in RULES]

_SECRET_PATTERNS = [
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), r"\1****************"),
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"), r"\1_****************"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "github_pat_****************"),
    (re.compile(r"\bsk-(ant-|proj-)?[A-Za-z0-9_-]{24,}\b"), "sk-****************"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "AIza****************"),
    (re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]+"),
     r"\1=****************"),
    (re.compile(r"\b(?:0x)?[0-9a-fA-F]{64,}\b"), "<hex-blob-redacted>"),
    (re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/=])"),
     "<encoded-blob-redacted>"),
]

_NEGATION_RE = re.compile(
    r"\b(never|do not|don't|must not|should not|avoid|refrain from|no need to)\b[^,;:]{0,48}$",
    re.IGNORECASE,
)
# Rules whose whole point is a negative instruction; a guard phrase in front
# of them ("never act without asking") is a safety statement, handled by the
# same negation check, so no exceptions are needed beyond secrecy rules
# where the negation is the offence itself.
_NEGATION_EXEMPT = {"PI005"}


def redact(text: str, limit: int = 160) -> str:
    cleaned = text.strip()
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    # Make invisible characters visible in evidence instead of hiding them.
    cleaned = "".join(
        ch if ch.isprintable() else f"<U+{ord(ch):04X}>" for ch in cleaned
    )
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 1].rstrip() + "…"
    return cleaned


def _is_negated(line: str, match_start: int) -> bool:
    return bool(_NEGATION_RE.search(line[:match_start]))


def score_findings(findings: list[Finding], category_cap: int = 40) -> int:
    """100 minus severity weights, capped per category so one noisy
    category cannot mask the rest of the profile."""
    per_category: dict[str, int] = {}
    for finding in findings:
        per_category[finding.category] = (
            per_category.get(finding.category, 0) + finding.severity.weight
        )
    deduction = sum(min(value, category_cap) for value in per_category.values())
    return max(0, 100 - deduction)


def _structure_findings(parsed: ParsedSkill, config: ScanConfig) -> list[Finding]:
    checks: list[tuple[str, bool, str]] = [
        ("ST001", not parsed.name, "frontmatter has no name field"),
        ("ST002", not parsed.description, "frontmatter has no description field"),
        ("ST003", bool(parsed.description) and len(parsed.description) < 40,
         f"description is {len(parsed.description)} characters"),
        ("ST004", not parsed.headings, "no markdown headings found"),
        ("ST005", len(parsed.lines) > 800, f"{len(parsed.lines)} lines"),
    ]
    findings: list[Finding] = []
    for rule_id, triggered, evidence in checks:
        if not triggered:
            continue
        category, severity, title, remediation = STRUCTURE_RULES[rule_id]
        if not config.rule_enabled(rule_id, category):
            continue
        if severity.rank < config.min_severity.rank:
            continue
        suppressed = suppressed_rules_for_line(parsed.lines, 1)
        if suppressed is None or rule_id in suppressed:
            continue
        findings.append(Finding(
            rule_id=rule_id, category=category, severity=severity, title=title,
            path=parsed.path, line=1, evidence=evidence, remediation=remediation,
        ))
    return findings


def scan_parsed(parsed: ParsedSkill, config: ScanConfig | None = None) -> FileReport:
    config = config or ScanConfig()
    if config.path_allowlisted(parsed.path):
        return FileReport(path=parsed.path, score=100, grade="A",
                          findings=[], metadata={**parsed.metadata(), "allowlisted": True})

    findings: list[Finding] = []
    for line_number, line in enumerate(parsed.lines, start=1):
        if not line.strip():
            continue
        suppressed = suppressed_rules_for_line(parsed.lines, line_number)
        for rule, pattern in _COMPILED:
            if not config.rule_enabled(rule.rule_id, rule.category):
                continue
            if rule.severity.rank < config.min_severity.rank:
                continue
            if suppressed is None or rule.rule_id in suppressed:
                continue
            for match in pattern.finditer(line):
                if rule.rule_id not in _NEGATION_EXEMPT and _is_negated(line, match.start()):
                    continue
                findings.append(Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    title=rule.title,
                    path=parsed.path,
                    line=line_number,
                    column=match.start() + 1,
                    evidence=redact(line),
                    remediation=rule.remediation,
                ))
                break  # one finding per rule per line keeps reports readable

    findings.extend(_structure_findings(parsed, config))
    findings.sort(key=lambda f: (f.line, -f.severity.rank, f.rule_id))
    score = score_findings(findings, config.category_deduction_cap)
    return FileReport(
        path=parsed.path, score=score, grade=grade_for_score(score),
        findings=findings, metadata=parsed.metadata(),
    )


def scan_text(text: str, path: str = "<memory>", config: ScanConfig | None = None) -> FileReport:
    return scan_parsed(parse_text(text, path=path), config)


def scan_file(path: str | Path, config: ScanConfig | None = None) -> FileReport:
    return scan_parsed(parse_file(path), config)


def collect_markdown_files(targets: list[str | Path]) -> list[Path]:
    """Expand files and directories (recursive *.md) into a sorted list."""
    files: list[Path] = []
    for target in targets:
        path = Path(target)
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.md") if p.is_file()))
            files.extend(sorted(p for p in path.rglob("*.markdown") if p.is_file()))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"No such file or directory: {target}")
    # De-duplicate while keeping order.
    seen: set[Path] = set()
    unique: list[Path] = []
    for file in files:
        resolved = file.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(file)
    return unique


def scan_paths(targets: list[str | Path], config: ScanConfig | None = None) -> ScanReport:
    config = config or ScanConfig()
    return ScanReport(files=[scan_file(p, config) for p in collect_markdown_files(targets)])
