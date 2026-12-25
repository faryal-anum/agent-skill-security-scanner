# Contributing

Thanks for helping make AI agent skills safer to review and install.

## Ground rules

- **Defensive only.** Rules, docs, and examples describe risky patterns
  abstractly. Do not add ready to use malicious instruction files. Test
  fixtures assemble short trigger strings programmatically in code, and
  examples ship only safe skills plus generated sample reports.
- **Standard library only.** The scanner must stay installable anywhere with
  zero runtime dependencies and must never make a network call.
- **Deterministic.** The same input must always produce the same findings,
  score, and report bytes. No model calls, no randomness, no timestamps in
  report output.
- **Explainable.** Every rule needs a clear title and a remediation a skill
  author can act on without security expertise.

## Adding a rule

1. Add the rule to `src/agent_skill_security_scanner/rules.py` in the right
   category, with the next free ID in that category prefix.
2. Keep the pattern line scoped and specific; prefer false negatives over
   noisy false positives on ordinary documentation.
3. Add a unit test that assembles a minimal trigger string in code and a
   second test showing a safe or negated phrasing that must not fire.
4. Regenerate the catalog in `docs/rules.md` (see the note at its top) and
   update the category counts in `README.md` if they changed.

## Running the tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m agent_skill_security_scanner scan examples/safe-skill/SKILL.md
python3 examples/scan_demo.py
```

The safe example must always score 100 with grade A. If your change flags it,
the rule is too broad.

## Pull requests

- One logical change per pull request, with tests included.
- Describe the threat the change addresses and the false positive risk.
- Keep commit messages short and imperative.
