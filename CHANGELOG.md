# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-25

### Added

- Offline, deterministic scanner for AI agent skill files (`SKILL.md` and
  markdown instruction packs), pure Python standard library, zero dependencies.
- 63 rules across 9 categories: prompt injection, dangerous shell, credential
  access, exfiltration, permission overreach, supply chain, privacy,
  obfuscation, and structure.
- Markdown parser extracting frontmatter, headings, fenced code blocks, inline
  code, links, and file references.
- Negation guard so safety statements such as "never run ..." are not flagged
  as the dangerous action they prohibit.
- Evidence redaction: credential shaped values, encoded blobs, and invisible
  characters are masked in every report format.
- Score from 0 to 100 with a per category deduction cap, plus an A to F grade.
- Report formats: text, JSON, Markdown, standalone HTML dashboard, and
  SARIF 2.1.0 for code scanning dashboards.
- JSON configuration (disabled rules and categories, minimum severity,
  fail threshold, path allowlist, deduction cap) and inline
  `skill-scan: ignore` suppression comments.
- `skill-scan` console script with `scan` and `rules` subcommands and
  CI friendly exit codes (0 pass, 1 threshold hit, 2 usage error).
- Safe example skill, a synthetic demo script with sample reports, full
  documentation, and a unit test suite runnable with `unittest`.
