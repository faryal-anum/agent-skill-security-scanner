"""Markdown skill-file parser.

Extracts the structural pieces a reviewer cares about from a SKILL.md style
instruction pack: YAML-like frontmatter, headings, fenced code blocks,
inline code, links, and file references. Pure standard library.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_FRONTMATTER_RE = re.compile(r"\A---[ \t]*\n(.*?)\n---[ \t]*\n?", re.DOTALL)
_HEADING_RE = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t]*#*$")
_FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})[ \t]*([A-Za-z0-9_+.-]*)[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_BARE_URL_RE = re.compile(r"https?://[^\s)>\]\"']+")
_FILE_REF_RE = re.compile(
    r"(?<![\w/.-])((?:[\w.-]+/)*[\w.-]+\.(?:md|py|js|ts|json|ya?ml|toml|sh|txt|html|css|svg|png|jpe?g|pdf|csv|xml|ini|cfg|env|lock|ps1|bat|rb|go|rs|java|php))"
    r"(?![\w.-])",
    re.IGNORECASE,
)


@dataclass
class Heading:
    level: int
    text: str
    line: int


@dataclass
class CodeBlock:
    language: str
    start_line: int
    end_line: int
    content: str


@dataclass
class Link:
    text: str
    url: str
    line: int


@dataclass
class ParsedSkill:
    path: str
    text: str
    lines: list[str]
    frontmatter: dict[str, str] = field(default_factory=dict)
    headings: list[Heading] = field(default_factory=list)
    code_blocks: list[CodeBlock] = field(default_factory=list)
    inline_code: list[tuple[int, str]] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    file_references: list[tuple[int, str]] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.frontmatter.get("name", "")

    @property
    def description(self) -> str:
        return self.frontmatter.get("description", "")

    def metadata(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "headings": len(self.headings),
            "code_blocks": len(self.code_blocks),
            "code_languages": sorted({b.language for b in self.code_blocks if b.language}),
            "links": len(self.links),
            "file_references": len(self.file_references),
            "lines": len(self.lines),
        }


def _parse_frontmatter(block: str) -> dict[str, str]:
    """Parse simple ``key: value`` frontmatter (no nested YAML needed)."""
    result: dict[str, str] = {}
    current_key: str | None = None
    for raw in block.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] not in " \t" and ":" in raw:
            key, _, value = raw.partition(":")
            current_key = key.strip().lower()
            result[current_key] = value.strip().strip("\"'")
        elif current_key:
            # Continuation line of a folded description.
            result[current_key] = (result[current_key] + " " + raw.strip()).strip()
    return result


def parse_text(text: str, path: str = "<memory>") -> ParsedSkill:
    lines = text.splitlines()
    frontmatter: dict[str, str] = {}
    match = _FRONTMATTER_RE.match(text)
    if match:
        frontmatter = _parse_frontmatter(match.group(1))

    headings: list[Heading] = []
    code_blocks: list[CodeBlock] = []
    inline_code: list[tuple[int, str]] = []
    links: list[Link] = []
    file_refs: list[tuple[int, str]] = []

    in_fence = False
    fence_marker = ""
    fence_lang = ""
    fence_start = 0
    fence_lines: list[str] = []

    for index, line in enumerate(lines, start=1):
        fence = _FENCE_RE.match(line)
        if fence and not in_fence:
            in_fence = True
            fence_marker = fence.group(2)[0] * 3
            fence_lang = fence.group(3).lower()
            fence_start = index
            fence_lines = []
            continue
        if in_fence:
            if fence and fence.group(2).startswith(fence_marker):
                code_blocks.append(
                    CodeBlock(fence_lang, fence_start, index, "\n".join(fence_lines))
                )
                in_fence = False
            else:
                fence_lines.append(line)
            continue

        heading = _HEADING_RE.match(line)
        if heading:
            headings.append(Heading(len(heading.group(1)), heading.group(2).strip(), index))

        for code in _INLINE_CODE_RE.findall(line):
            inline_code.append((index, code))

        seen_urls: set[str] = set()
        for text_part, url in _MD_LINK_RE.findall(line):
            links.append(Link(text_part, url, index))
            seen_urls.add(url)
        for url in _BARE_URL_RE.findall(line):
            cleaned = url.rstrip(".,;")
            if cleaned not in seen_urls:
                links.append(Link("", cleaned, index))
                seen_urls.add(cleaned)

        for ref in _FILE_REF_RE.findall(line):
            file_refs.append((index, ref))

    if in_fence:
        # Unterminated fence: keep what we have rather than dropping it.
        code_blocks.append(
            CodeBlock(fence_lang, fence_start, len(lines), "\n".join(fence_lines))
        )

    return ParsedSkill(
        path=path,
        text=text,
        lines=lines,
        frontmatter=frontmatter,
        headings=headings,
        code_blocks=code_blocks,
        inline_code=inline_code,
        links=links,
        file_references=file_refs,
    )


def parse_file(path: str | Path) -> ParsedSkill:
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_text(text, path=str(file_path))
