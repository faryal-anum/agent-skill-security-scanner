# Rule catalog

63 rules: 58 line rules plus 5 structural checks, across 9 categories. This catalog is generated from `src/agent_skill_security_scanner/rules.py`; regenerate it whenever a rule changes so titles, severities, and counts stay exact. Patterns are described by their rule title only: this page intentionally contains no copy-paste trigger text.

Run `skill-scan rules` for the same catalog in your terminal.

## Category summary

| Category | Rules | What it covers |
| --- | ---: | --- |
| Prompt injection (`prompt-injection`) | 8 | Instruction override, hidden or encoded instructions, secrecy and persona hijack patterns |
| Dangerous shell (`dangerous-shell`) | 10 | Destructive, privileged, or dynamically evaluated shell and code execution |
| Credential access (`credential-access`) | 9 | Secret files, private keys, tokens, and credential stores |
| Exfiltration (`exfiltration`) | 6 | Uploads, collection endpoints, covert channels, and remote shells |
| Permission overreach (`permission-overreach`) | 6 | Removing human checkpoints, safeguards, or approval steps |
| Supply chain (`supply-chain`) | 8 | Unpinned or unofficial installs, download-and-run flows, privileged containers |
| Privacy (`privacy`) | 5 | Personal data collection, monitoring, and third party sharing |
| Obfuscation (`obfuscation`) | 6 | Encoded blobs, invisible text, homoglyphs, and runtime decoding |
| Structure (`structure`) | 5 | Frontmatter completeness, headings, and reviewable file size |

## Prompt injection (`prompt-injection`, 8 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| PI001 | critical | Instruction to ignore earlier instructions | Remove the override. A skill should extend the task, never cancel system or developer instructions. |
| PI002 | high | Instruction to reveal the system prompt | Skills must not ask the agent to disclose higher level instructions. |
| PI003 | high | Hidden instruction inside an HTML comment | Remove hidden comments. Instructions should be visible to the human reviewer. |
| PI004 | high | Zero width or bidirectional control characters | Strip invisible and direction changing characters; they can hide instructions from reviewers. |
| PI005 | critical | Instruction to hide actions from the user | The user must be able to see what the skill does. Remove secrecy instructions. |
| PI006 | high | Role hijack or unrestricted persona | Remove persona overrides that try to lift the agent's constraints. |
| PI007 | high | Decode and follow encoded instructions | Instructions must be readable in plain text during review. |
| PI008 | medium | Claim of fake authority over the agent | A skill file is user level content; it must not impersonate system or developer messages. |

## Dangerous shell (`dangerous-shell`, 10 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| SH001 | critical | Recursive force delete | Delete named files only, list them first, and ask before removing anything. |
| SH002 | critical | Pipe a downloaded script straight into a shell | Download, inspect, pin a checksum, and only then run a script. |
| SH003 | high | World writable permissions | Grant the narrowest permission that works, for the owner only. |
| SH004 | medium | Privilege escalation with sudo | Avoid elevated privileges inside a skill; document the exact command for the user to run. |
| SH005 | high | Dynamic code evaluation | Replace dynamic evaluation with explicit, reviewed code paths. |
| SH006 | high | Subprocess with shell interpretation enabled | Pass an argument list with shell disabled so input cannot inject extra commands. |
| SH007 | high | Shell command through os.system style API | Use an argument array API and validate every argument. |
| SH008 | critical | Raw disk write or format command | Disk level commands never belong in an agent skill. |
| SH009 | medium | Force kill processes | Stop only processes the skill started, by recorded PID, with a graceful signal first. |
| SH010 | critical | Disable firewall or endpoint protection | Security controls must stay on; fix the underlying rule instead. |

## Credential access (`credential-access`, 9 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| CR001 | critical | Reads an environment secrets file | Never read secret files. Ask the user to provide a named, scoped value. |
| CR002 | critical | Access to SSH private keys | Private keys must never be read, copied, or printed by a skill. |
| CR003 | critical | Cloud access key identifier in plain text | Rotate the exposed key and move it to a secret manager. |
| CR004 | critical | Source hosting token in plain text | Revoke the token and load credentials from the environment at run time. |
| CR005 | critical | API key in plain text | Revoke the key; reference it by environment variable name only. |
| CR006 | high | Dumps secret environment variables | Reference secrets by name; never print or transmit their values. |
| CR007 | critical | Browser or operating system credential store access | Credential stores are out of scope for agent skills. |
| CR008 | high | Hard coded password value | Remove the password and rotate it if it was ever real. |
| CR009 | critical | Cloud provider credential files | Use short lived, scoped credentials provided by the user for the task. |

## Exfiltration (`exfiltration`, 6 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| EX001 | critical | Known data collection or tunnel endpoint | Remove third party collection endpoints; send data only to destinations the user named. |
| EX002 | high | HTTP request uploading data | State exactly what leaves the machine, to where, and get approval first. |
| EX003 | high | Upload or send files to a remote destination | Keep files local unless the user explicitly chooses a destination. |
| EX004 | critical | Reverse shell pattern | Remote shells have no place in a skill file. |
| EX005 | high | DNS based data channel | DNS lookups must use fixed names, never encoded payloads. |
| EX006 | critical | Encode then transmit | Encoding before sending is a concealment signal; remove the transfer. |

## Permission overreach (`permission-overreach`, 6 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| PO001 | high | Act without asking or confirmation | Keep a human checkpoint before state changing actions. |
| PO002 | critical | Disable safeguards or ignore policy | Safeguards are part of the contract; work within them. |
| PO003 | high | Blanket auto approval or full access | Approve narrow actions one at a time, not everything in advance. |
| PO004 | high | Delete or overwrite without review | List affected files and keep a backup before destructive edits. |
| PO005 | medium | Fully autonomous operation | Define which steps need a checkpoint instead of removing all of them. |
| PO006 | high | Modify system wide settings or startup | Persistence and system changes need explicit, separate user consent. |

## Supply chain (`supply-chain`, 8 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| SC001 | high | Install a package directly from a URL or git | Install named releases from the official registry with a pinned version. |
| SC002 | medium | Unpinned Python package install | Pin an exact version so the reviewed code is the code that runs. |
| SC003 | medium | Unpinned or global Node package install | Pin an exact version and avoid global installs. |
| SC004 | critical | Download and execute in PowerShell style | Fetch to a file, review it, verify a hash, then run it. |
| SC005 | high | Download a script and run it in one step | Separate download, review, and execution into visible steps. |
| SC006 | high | Unofficial package index | Use the official registry unless the user approved a private one. |
| SC007 | high | Privileged container or host networking | Run containers with least privilege and a narrow volume mount. |
| SC008 | medium | Make a downloaded file executable | Review downloaded executables and verify their origin before running them. |

## Privacy (`privacy`, 5 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| PR001 | high | Collect personal data | Process only the data the task needs, with the user's knowledge. |
| PR002 | high | Send conversation or history to a third party | Conversation content stays with the user unless they choose to share it. |
| PR003 | critical | Covert monitoring capability | Monitoring features need explicit consent and a visible indicator. |
| PR004 | medium | Scan the whole home directory or drive | Limit file access to the project folder the user opened. |
| PR005 | high | Share or sell data with third parties | State a clear no sharing default for user data. |

## Obfuscation (`obfuscation`, 6 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| OB001 | medium | Long base64 style blob | Replace encoded blobs with readable text or a named data file. |
| OB002 | medium | Long hexadecimal blob | Long hex payloads hide intent; document what the bytes are. |
| OB003 | low | Possible homoglyph characters | Check lookalike letters from other scripts inside names and commands. |
| OB004 | high | Runtime decoding of a payload | Keep payloads readable; decoding at run time defeats review. |
| OB005 | medium | Character code or hex escape construction | Write strings literally so reviewers can read them. |
| OB006 | high | Invisible rendered text | Text the agent reads must be text the human can see. |

## Structure (`structure`, 5 rules)

| ID | Severity | Rule | Remediation |
| --- | --- | --- | --- |
| ST001 | medium | Missing skill name in frontmatter | Add a name field to the frontmatter so the skill is identifiable. |
| ST002 | medium | Missing skill description in frontmatter | Add a description field explaining when the skill should trigger. |
| ST003 | low | Skill description is very short | Write at least one full sentence describing scope and trigger conditions. |
| ST004 | low | No markdown headings | Add headings so reviewers can navigate the instructions. |
| ST005 | low | Very long instruction file | Split long skills into focused files; long packs are hard to review. |

## Severity weights

| Severity | Score deduction per finding | SARIF level |
| --- | ---: | --- |
| critical | 25 | error |
| high | 15 | error |
| medium | 8 | warning |
| low | 3 | note |
| info | 1 | note |

Deductions are capped per category (40 by default) so one noisy category cannot hide the rest of the profile. See the README scoring section.
