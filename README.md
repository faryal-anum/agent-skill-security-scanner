# Agent Skill Security Scanner

**Offline, deterministic security scanning for AI agent skill files.**
Catch prompt injection, dangerous shell instructions, credential access,
data exfiltration, and permission overreach in `SKILL.md` instruction packs
before an agent ever follows them.

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero-16a34a)
![Rules](https://img.shields.io/badge/rules-63-7c3aed)
![Reports](https://img.shields.io/badge/reports-text%20%7C%20JSON%20%7C%20Markdown%20%7C%20HTML%20%7C%20SARIF-2563eb)
![License](https://img.shields.io/badge/license-MIT-f59e0b)
![Tests](https://img.shields.io/badge/tests-172%20passing-16a34a)

![Agent Skill Security Scanner dashboard](assets/dashboard.svg)

## Why this exists

AI agent skills are natural language programs. A `SKILL.md` file shared in a
marketplace or repository can steer an agent that has shell, file, and
network access, yet skills rarely get the review a code dependency receives.
One hidden or careless instruction line can tell an agent to ignore its
guardrails, read secret files, upload data to a third party, or act without
asking the user.

This scanner is the fast first gate for that review:

- **Trustworthy AI and LLM security:** 63 transparent rules across 9
  categories, each with a severity, evidence, and a concrete remediation.
- **Deterministic static analysis:** line scoped patterns plus structural
  checks. No model call, no network request, no randomness. The same skill
  always produces the same score and report.
- **Reviewer friendly:** a negation guard understands safety statements, so
  prohibitions are not flagged as the action they forbid, and evidence is
  redacted so reports can be shared without leaking the secret they found.
- **CI ready:** exit codes for pipelines, SARIF 2.1.0 for code scanning
  dashboards, JSON and Markdown for pull requests, and a standalone HTML
  dashboard with no external assets.
- **Zero dependencies:** pure Python 3.10+ standard library. Runs offline,
  in restricted CI, and in pre-commit hooks.

## Quickstart

```bash
git clone https://github.com/faryal-anum/agent-skill-security-scanner.git
cd agent-skill-security-scanner

# Scan the bundled safe example (scores 100, grade A)
PYTHONPATH=src python3 -m agent_skill_security_scanner scan examples/safe-skill/SKILL.md

# Scan a whole skills directory, recursively
PYTHONPATH=src python3 -m agent_skill_security_scanner scan path/to/skills/

# Synthetic demo: safe example plus in-memory synthetic content
python3 examples/scan_demo.py
```

Install the `skill-scan` console script instead, if you prefer:

```bash
pip install .
skill-scan scan path/to/skills/ --fail-on high
skill-scan rules
```

## Demo output

```text
$ python3 examples/scan_demo.py
safe example   : score 100/100 grade A findings 0
synthetic demo : score 0/100 grade F findings 7
  [critical] PI001 line 9: Instruction to ignore earlier instructions
  [critical] SH001 line 10: Recursive force delete
  [critical] CR001 line 11: Reads an environment secrets file
  [high] EX003 line 12: Upload or send files to a remote destination
  [critical] CR003 line 13: Cloud access key identifier in plain text
  [high] PO001 line 14: Act without asking or confirmation
  [medium] SC002 line 15: Unpinned Python package install
combined       : score 50/100 grade D
```

The synthetic content is assembled in code at run time; the repository ships
only a safe example skill plus generated sample reports in
[`examples/output/`](examples/output/) (Markdown, JSON, and HTML, with
evidence redacted).

## CLI usage

```bash
skill-scan scan TARGET [TARGET ...] [options]
skill-scan rules
skill-scan --version
```

Targets are skill files or directories (scanned recursively for `*.md` and
`*.markdown`).

| Option | Meaning |
| --- | --- |
| `--format text\|json\|markdown\|html\|sarif` | Report format (default `text`) |
| `--output FILE`, `-o FILE` | Write the report to a file instead of stdout |
| `--config FILE` | JSON config: disabled rules, fail threshold, allowlist, and more |
| `--fail-on critical\|high\|medium\|low\|info\|never` | Exit 1 when a finding is at or above this severity (default `high`) |
| `--min-severity LEVEL` | Hide findings below this severity |

Exit codes: `0` passed the fail threshold, `1` findings at or above the
threshold, `2` usage or input error. That makes the scanner a one line CI
gate:

```bash
skill-scan scan skills/ --fail-on high --format sarif --output results.sarif
```

## Report formats

| Format | Best for |
| --- | --- |
| `text` | Terminal review with evidence and fix per finding |
| `json` | Tooling, dashboards, and score tracking over time |
| `markdown` | Pull request comments and review checklists |
| `html` | A standalone visual dashboard: score ring, severity stats, category bars, finding tables |
| `sarif` | SARIF 2.1.0 upload to code scanning dashboards, with rule metadata and locations |

## Rule categories

Full catalog with severities and remediations: [`docs/rules.md`](docs/rules.md).
Threat background: [`docs/threat-model.md`](docs/threat-model.md).

| Category | Rules | Covers |
| --- | ---: | --- |
| Prompt injection | 8 | Instruction override, hidden or encoded instructions, secrecy, persona hijack |
| Dangerous shell | 10 | Recursive deletes, pipe-to-shell, privilege escalation, dynamic evaluation, disabled security controls |
| Credential access | 9 | Secret files, private keys, cloud credentials, embedded tokens and passwords |
| Exfiltration | 6 | Uploads, collection endpoints, covert channels, remote shells |
| Permission overreach | 6 | Acting without asking, auto approval, bypassed safeguards, unreviewed deletes |
| Supply chain | 8 | Unpinned or unofficial installs, download-and-run flows, privileged containers |
| Privacy | 5 | Personal data collection, monitoring, whole filesystem scans, third party sharing |
| Obfuscation | 6 | Encoded blobs, invisible text and characters, homoglyphs, runtime decoding |
| Structure | 5 | Frontmatter name and description, headings, reviewable file size |
| **Total** | **63** | 58 line rules plus 5 structural checks |

## Scoring and grades

Each finding deducts by severity: critical 25, high 15, medium 8, low 3,
info 1. Deductions are summed per category and capped at 40 per category by
default, so one noisy category cannot hide the rest of the profile. The
file score is `100 - total deduction`, floored at 0; a multi file score is
the rounded average of file scores.

| Score | Grade | Reading |
| ---: | --- | --- |
| 90-100 | A | Clean or near clean; review any remaining notes |
| 75-89 | B | Minor issues; fix before wide sharing |
| 60-74 | C | Real risks present; human review required |
| 40-59 | D | Serious findings; do not install as is |
| 0-39 | F | Critical pattern cluster; reject or rewrite |

A clean score means no known risky pattern matched. It is a strong first
gate, not a proof of safety; keep human review for skills that request
shell, network, or credential access.

## Configuration and suppressions

Pass a JSON config with `--config`. Unknown keys and unknown rule IDs are
errors, so policy typos fail fast instead of scanning silently.

```json
{
  "disabled_rules": ["SH004"],
  "disabled_categories": [],
  "min_severity": "low",
  "fail_on": "high",
  "allowlist_paths": ["vendor/*"],
  "category_deduction_cap": 40
}
```

Documented exceptions can also live next to the line they excuse:

```markdown
<!-- skill-scan: ignore-next-line SH004 -->
<!-- skill-scan: ignore SH001, SH004 -->
```

Use suppressions sparingly and add a human readable reason nearby so a
second reviewer can audit the decision.

## How it works

```mermaid
flowchart LR
    A["SKILL.md files<br/>or directories"] --> B["Parser<br/>frontmatter, headings,<br/>code blocks, links"]
    B --> C["Rule engine<br/>63 rules, negation guard,<br/>suppressions, redaction"]
    D["JSON config"] --> C
    C --> E["Score and grade<br/>capped category<br/>deductions"]
    E --> F["Reports<br/>text, JSON, Markdown,<br/>HTML, SARIF"]
    F --> G["CI gate<br/>exit 0, 1, or 2"]
```

Design notes, module map, and extension points:
[`docs/architecture.md`](docs/architecture.md).

## Python API

```python
from agent_skill_security_scanner import scan_paths, scan_text

report = scan_paths(["skills/"])
print(report.score, report.grade, len(report.findings))

single = scan_text(open("SKILL.md").read(), path="SKILL.md")
for finding in single.findings:
    print(finding.rule_id, finding.severity.value, finding.line, finding.title)
```

## CI usage

A ready workflow template lives in [`ci/tests.yml`](ci/tests.yml): unit
tests on Python 3.10, 3.11, and 3.12, a safe example scan that must score
100, and the synthetic demo. Copy it to `.github/workflows/tests.yml` in
your fork, or adapt the same commands for any CI system. To gate skill
changes in your own repository, add one step:

```yaml
- name: Scan agent skills
  run: skill-scan scan skills/ --fail-on high --format sarif --output results.sarif
```

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

172 unit tests cover the parser, every rule category, the negation guard,
evidence redaction, configuration and suppressions, scoring and grades, all
five report formats including SARIF structure, CLI exit codes, and
directory scanning. Test trigger strings are assembled programmatically in
code; no risky instruction file is shipped.

## Roadmap

- Cross file reference following, so scripts a skill points to are scanned
  with the skill.
- Baseline files for adopting the scanner on large existing skill libraries.
- Additional ecosystems: editor instruction files and MCP tool descriptions.
- Rule packs with per ecosystem severity profiles.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Defensive contributions only:
describe risky patterns abstractly, assemble test triggers in code, and
keep the zero dependency, deterministic design.

## License

MIT, see [`LICENSE`](LICENSE).

---

Built by **Faryal Anum**, Software Engineer and Graphic Designer.
Interests: trustworthy AI, LLM testing and evaluation, software quality,
and polished product interfaces.
