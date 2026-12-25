# Architecture

Agent Skill Security Scanner is a small, layered, standard library only
Python package. Every stage is deterministic: the same input always produces
the same findings, score, and report bytes, with no network call and no
model inference anywhere in the pipeline.

```mermaid
flowchart LR
    A["SKILL.md files<br/>or directories"] --> B["parser.py<br/>frontmatter, headings,<br/>code blocks, links"]
    B --> C["scanner.py<br/>rule engine"]
    D["rules.py<br/>58 line rules +<br/>5 structure checks"] --> C
    E["config.py<br/>JSON config +<br/>suppressions"] --> C
    C --> F["models.py<br/>Finding, FileReport,<br/>ScanReport, scoring"]
    F --> G["report.py<br/>text, JSON, Markdown,<br/>HTML, SARIF"]
    G --> H["cli.py<br/>skill-scan scan / rules<br/>exit 0, 1, or 2"]
```

## Modules

| Module | Responsibility |
| --- | --- |
| `parser.py` | Turns markdown text into a `ParsedSkill`: YAML style frontmatter, headings, fenced code blocks (including unterminated fences), inline code, markdown and bare links, and file references. Pure text processing, no execution. |
| `rules.py` | The transparent rule catalog. Each rule is a line scoped regular expression with an ID, category, severity, human title, and remediation. Structural checks (frontmatter, headings, size) are declared here and evaluated by the scanner. |
| `scanner.py` | The engine. Applies enabled rules line by line, honours the negation guard and suppression comments, redacts evidence, computes the capped category score, and expands files or directories into a scan set. |
| `config.py` | JSON configuration loading with strict validation (unknown keys and rule IDs are errors), plus parsing of `skill-scan: ignore` suppression comments. |
| `models.py` | `Severity` (rank and score weight), `Finding`, `FileReport`, `ScanReport`, and the A to F grade mapping. All report formats serialise from these models. |
| `report.py` | Five renderers over one model: terminal text, JSON, Markdown tables, a standalone HTML dashboard (inline CSS and SVG, no external assets), and SARIF 2.1.0 for code scanning tools. |
| `cli.py` | Argument parsing, `scan` and `rules` subcommands, report output to stdout or a file, and CI friendly exit codes. |

## Design decisions

- **Line scoped rules.** A finding always points at one line with a column,
  evidence, and a fix. Reviewers can verify every flag in seconds, and one
  finding per rule per line keeps reports readable.
- **Negation guard.** Safety statements are not offences. When a guard phrase
  such as "never", "do not", or "avoid" directly precedes a match on the
  same clause, the match is treated as a prohibition, not an instruction.
  The secrecy rule is exempt, because there the negation is the offence.
- **Redaction before reporting.** Credential shaped values, encoded blobs,
  and invisible characters are masked or made visible in evidence, so a
  report can be shared in a pull request without leaking the secret it found.
- **Capped category deductions.** Severity weights (critical 25, high 15,
  medium 8, low 3, info 1) are summed per category and capped (40 by
  default), so one noisy category cannot mask the rest of the profile.
- **Strict config.** Typos in config keys or rule IDs fail fast with exit
  code 2 instead of silently scanning with the wrong policy.
- **Zero dependencies.** Python 3.10+ standard library only, so the scanner
  runs in restricted CI, offline review machines, and pre-commit hooks.

## Data flow for one file

1. `parse_text` builds the structural view and keeps the raw lines.
2. `scan_parsed` checks the path allowlist, then walks lines once, applying
   every enabled rule whose severity clears the configured minimum.
3. Suppressions and the negation guard filter matches before findings are
   created; evidence is redacted at creation time.
4. Structural checks run over the parsed view.
5. Findings are sorted by line, then severity, then rule ID, and scored.

## Extending

Add a rule in `rules.py`, a programmatically assembled trigger test in
`tests/test_rules.py`, and regenerate `docs/rules.md`. New report formats
belong in `report.py` behind the `RENDERERS` registry; the CLI picks them
up automatically through `--format` choices.
