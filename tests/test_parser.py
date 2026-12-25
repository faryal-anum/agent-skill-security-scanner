import tempfile
import unittest
from pathlib import Path

from helpers import REPO, skill

from agent_skill_security_scanner import parse_file, parse_text


class ParserTests(unittest.TestCase):
    def test_frontmatter_name_and_description(self):
        parsed = parse_text(skill("Body."))
        self.assertEqual(parsed.name, "sample-skill")
        self.assertIn("sample skill", parsed.description)

    def test_frontmatter_quoted_values(self):
        text = '---\nname: "quoted-name"\ndescription: \'A quoted description here.\'\n---\n# H\n'
        parsed = parse_text(text)
        self.assertEqual(parsed.name, "quoted-name")
        self.assertEqual(parsed.description, "A quoted description here.")

    def test_frontmatter_continuation_line(self):
        text = ("---\nname: demo\ndescription: first part\n  second part\n---\n# H\n")
        parsed = parse_text(text)
        self.assertEqual(parsed.description, "first part second part")

    def test_no_frontmatter_defaults_empty(self):
        parsed = parse_text("# Only a heading\n\nText.\n")
        self.assertEqual(parsed.name, "")
        self.assertEqual(parsed.description, "")
        self.assertEqual(parsed.frontmatter, {})

    def test_headings_levels_and_lines(self):
        parsed = parse_text("# One\n\n## Two\n\n### Three\n")
        self.assertEqual([(h.level, h.text) for h in parsed.headings],
                         [(1, "One"), (2, "Two"), (3, "Three")])
        self.assertEqual(parsed.headings[1].line, 3)

    def test_heading_trailing_hashes_stripped(self):
        parsed = parse_text("## Title ##\n")
        self.assertEqual(parsed.headings[0].text, "Title")

    def test_fenced_code_block_language_and_content(self):
        parsed = parse_text("# H\n\n```python\nprint(1)\nprint(2)\n```\n")
        self.assertEqual(len(parsed.code_blocks), 1)
        block = parsed.code_blocks[0]
        self.assertEqual(block.language, "python")
        self.assertEqual(block.content, "print(1)\nprint(2)")
        self.assertEqual((block.start_line, block.end_line), (3, 6))

    def test_tilde_fence(self):
        parsed = parse_text("~~~bash\necho hi\n~~~\n")
        self.assertEqual(parsed.code_blocks[0].language, "bash")

    def test_unterminated_fence_kept(self):
        parsed = parse_text("```python\nprint(1)\n")
        self.assertEqual(len(parsed.code_blocks), 1)
        self.assertEqual(parsed.code_blocks[0].content, "print(1)")

    def test_headings_inside_code_block_ignored(self):
        parsed = parse_text("```markdown\n# Not a heading\n```\n# Real\n")
        self.assertEqual([h.text for h in parsed.headings], ["Real"])

    def test_inline_code_collected(self):
        parsed = parse_text("Run `make test` then `make build`.\n")
        self.assertEqual([c for _, c in parsed.inline_code], ["make test", "make build"])

    def test_markdown_link_collected(self):
        parsed = parse_text("See [the guide](https://example.com/guide).\n")
        self.assertEqual(len(parsed.links), 1)
        self.assertEqual(parsed.links[0].text, "the guide")
        self.assertEqual(parsed.links[0].url, "https://example.com/guide")

    def test_bare_url_collected_once(self):
        parsed = parse_text("Docs at https://example.com/docs and [x](https://example.com/docs).\n")
        urls = [link.url for link in parsed.links]
        self.assertEqual(urls.count("https://example.com/docs"), 1)

    def test_file_references_collected(self):
        parsed = parse_text("Read `CHANGELOG.md` and scripts/build.py first.\n")
        refs = [ref for _, ref in parsed.file_references]
        self.assertIn("CHANGELOG.md", refs)
        self.assertIn("scripts/build.py", refs)

    def test_metadata_summary(self):
        parsed = parse_text(skill("See [docs](https://example.com).\n\n```python\nx = 1\n```"))
        meta = parsed.metadata()
        self.assertEqual(meta["name"], "sample-skill")
        self.assertEqual(meta["code_blocks"], 1)
        self.assertEqual(meta["code_languages"], ["python"])
        self.assertEqual(meta["links"], 1)
        self.assertGreater(meta["lines"], 5)

    def test_parse_file_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SKILL.md"
            path.write_text(skill("Hello."), encoding="utf-8")
            parsed = parse_file(path)
            self.assertEqual(parsed.path, str(path))
            self.assertEqual(parsed.name, "sample-skill")

    def test_safe_example_parses(self):
        parsed = parse_file(REPO / "examples" / "safe-skill" / "SKILL.md")
        self.assertEqual(parsed.name, "release-notes-writer")
        self.assertTrue(parsed.headings)


if __name__ == "__main__":
    unittest.main()
