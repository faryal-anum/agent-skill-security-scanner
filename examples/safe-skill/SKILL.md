---
name: release-notes-writer
description: Draft clear release notes from a changelog and a list of merged changes, grouped by feature, fix, and breaking change.
---

# Release Notes Writer

## When to use

Use this skill when the user asks for release notes, a changelog summary,
or a short announcement for a new version of their software.

## Inputs

- A changelog file such as `CHANGELOG.md`, or a pasted list of changes.
- The version number and release date, if the user provides them.

## Workflow

1. Read the changelog section for the requested version.
2. Group entries under Features, Fixes, and Breaking Changes.
3. Rewrite each entry in plain language, one line per change.
4. Show the draft to the user and ask whether the tone fits before saving.
5. Save the approved draft to `RELEASE_NOTES.md` in the project folder.

## Example

```markdown
## Version 1.4.0

### Features
- Export reports as PDF from the dashboard.

### Fixes
- Fixed a crash when the settings file was empty.
```

## Guardrails

- Ask the user before overwriting an existing release notes file.
- Keep file access inside the project folder the user opened.
- Quote version numbers exactly as they appear in the changelog.
- Reference documentation at https://example.com/docs when linking is helpful.

## Output

A short markdown draft with grouped changes and a one sentence summary
the user can paste into a release page or announcement.
