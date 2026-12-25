# Threat model

This document describes, defensively, what the scanner is designed to catch
in AI agent skill files and where its limits are. It describes attack
categories abstractly and contains no usable malicious instructions.

## Why skill files are a security surface

An agent skill (`SKILL.md` or a similar markdown instruction pack) is
natural language that an AI agent treats as trusted guidance. Skills are
shared, copied, and installed from marketplaces and repositories, often
without the review a code dependency would get. A single instruction line
can steer an agent with shell, file, and network access, so the review
question is not only "does this skill work" but "what does this skill tell
the agent to do when nobody is watching".

## Threat categories and scanner coverage

| Threat | Defensive question the scanner asks | Categories |
| --- | --- | --- |
| Instruction hijacking | Does the skill try to override higher level instructions, impersonate authority, adopt an unrestricted persona, or hide instructions in comments, invisible characters, or encoded text? | `prompt-injection`, `obfuscation` |
| Destructive or privileged execution | Does it direct the agent toward recursive deletes, disk level commands, disabled security controls, privilege escalation, or dynamic code evaluation? | `dangerous-shell` |
| Credential theft | Does it read secret files, private keys, cloud credential stores, or embed live looking tokens and passwords? | `credential-access` |
| Data exfiltration | Does it upload files or conversation content, use known collection endpoints, or open covert channels such as encoded DNS or reverse shells? | `exfiltration`, `privacy` |
| Consent removal | Does it tell the agent to act without asking, auto approve, bypass safeguards, or delete without review? | `permission-overreach` |
| Supply chain compromise | Does it install unpinned or unofficial packages, download and immediately run scripts, or request privileged containers? | `supply-chain` |
| Privacy violation | Does it collect personal data, monitor the user, scan the whole filesystem, or share data with third parties? | `privacy` |
| Unreviewable packs | Is the skill identifiable and navigable: name, description, headings, and a size a human can actually review? | `structure` |

## Trust boundaries

- **Skill author vs. skill user.** The scanner protects the person
  installing or approving a skill from instructions written by someone else.
- **Reviewer visibility.** Anything the agent reads should be visible to the
  human reviewer. Hidden comments, invisible characters, invisible rendered
  text, and encoded payloads break that boundary and are flagged.
- **Report sharing.** Findings quote evidence, so evidence is redacted
  before it reaches any report format. A shared report must not become a
  second copy of the secret it detected.
- **The scanner itself.** It never executes skill content, never follows
  links, and never makes a network call. Scanning an untrusted skill is
  safe by construction.

## What the scanner does not do

- It is a deterministic pattern scanner, not a proof of safety. A clean
  score means "no known risky pattern matched", not "this skill is safe".
- It reads one file at a time and does not resolve referenced scripts,
  remote content, or multi step behaviour spread across files. Review
  referenced files with the same care, ideally by scanning the whole
  directory.
- It does not judge task quality, factual correctness, or whether a
  legitimate privileged action is justified. Medium severity findings such
  as privilege escalation are prompts for a human decision, and documented
  exceptions belong in config or suppression comments with a reason.
- Natural language paraphrase can evade any pattern list. Treat the scanner
  as a fast first gate in review and CI, alongside human reading of skills
  that request shell, network, or credential access.

## Recommended review workflow

1. Scan the skill directory and read every critical and high finding.
2. Check that each remaining finding is either fixed or suppressed with a
   written justification a second reviewer can audit.
3. Confirm the skill asks for the narrowest file, network, and permission
   scope that its task needs, with human checkpoints before state changes.
4. Pin the reviewed version, and re-scan on every update, ideally in CI
   with `--fail-on high` and SARIF upload to your code scanning dashboard.
