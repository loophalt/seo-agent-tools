#!/usr/bin/env python3
"""Unit tests for the `audit` path in botview.py: page parsing,
robots.txt parsing, llms.txt detection, JSON-LD extraction and the
score computation for known inputs.

The network fetcher (botview.fetch) is stubbed — no real HTTP is made.
Run from the repo root:  python3 -m unittest discover -s tools -p "test_botview*.py" -v
"""

import contextlib
import io
import unittest

import botview

PERFECT_PAGE = """<html><head><title>Perfect Page</title>
<meta name="description" content="A perfect page for AI crawlers.">
<link rel="canonical" href="https://example.com/">
<script type="application/ld+json">{"@context": "https://schema.org", "@type": "Article"}</script>
</head><body><h1>Perfect Heading</h1>
<p>Plenty of readable text here for any language model to learn from,
quote and cite. This paragraph exists so the text ratio stays well
above the threshold for readable content.</p></body></html>"""

LLMS_TXT = """# Example Site

> A perfect example site.

## Pages

- [Home](https://example.com/)
- [About](https://example.com/about)
- [Blog](https://example.com/blog)
"""

ROBOTS_ALLOW_ALL = "User-agent: *\nAllow: /\n"

ROBOTS_BLOCK_ALL = "User-agent: *\nDisallow: /\n"

ROBOTS_BLOCK_GPTBOT = "User-agent: GPTBot\nDisallow: /\n"

SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/</loc></url>
  <url><loc>https://example.com/about</loc></url>
</urlset>"""

SITEMAP_INDEX = """<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sitemap-pages.xml</loc></sitemap>
  <sitemap><loc>https://example.com/sitemap-posts.xml</loc></sitemap>
</sitemapindex>"""


def _audit_fixture(llms=(200, LLMS_TXT), llms_full=(200, ""),
                   robots=(200, ROBOTS_ALLOW_ALL),
                   sitemap=(200, SITEMAP), page=PERFECT_PAGE,
                   page_status=200):
    return {
        "https://example.com/": (page_status, page),
        "https://example.com/llms.txt": llms,
        "https://example.com/llms-full.txt": llms_full,
        "https://example.com/robots.txt": robots,
        "https://example.com/sitemap.xml": sitemap,
    }


class PageParserTest(unittest.TestCase):
    def parse(self, html):
        p = botview.PageParser()
        p.feed(html)
        p.close()
        return p

    def test_extracts_title_meta_canonical(self):
        p = self.parse(PERFECT_PAGE)
        self.assertEqual(p.title, "Perfect Page")
        self.assertEqual(p.meta_desc, "A perfect page for AI crawlers.")
        self.assertEqual(p.canonical, "https://example.com/")

    def test_canonical_multi_value_rel(self):
        # rel is a space-separated token list: "alternate canonical"
        # is a canonical link.
        p = self.parse('<link rel="alternate canonical" '
                       'href="https://example.com/multi">')
        self.assertEqual(p.canonical, "https://example.com/multi")

    def test_canonical_rel_case_insensitive(self):
        p = self.parse('<link rel="Canonical" '
                       'href="https://example.com/case">')
        self.assertEqual(p.canonical, "https://example.com/case")

    def test_non_canonical_rel_ignored(self):
        p = self.parse('<link rel="alternate" '
                       'href="https://example.com/feed">')
        self.assertEqual(p.canonical, "")

    def test_single_h1(self):
        p = self.parse(PERFECT_PAGE)
        self.assertEqual(p.h1, ["Perfect Heading"])

    def test_multiple_h1_counted(self):
        p = self.parse("<html><body><h1>One</h1><h1>Two</h1></body></html>")
        self.assertEqual(p.h1, ["One", "Two"])

    def test_h1_with_nested_markup_counts_once(self):
        p = self.parse("<html><body><h1>Hello <span>World</span></h1></body></html>")
        self.assertEqual(p.h1, ["Hello World"])

    def test_json_ld_types_extracted(self):
        p = self.parse(PERFECT_PAGE)
        self.assertEqual(p.schema_types, ["Article"])

    def test_json_ld_array_types_extracted(self):
        p = self.parse(
            '<script type="application/ld+json">'
            '{"@context": "https://schema.org", "@type": ["Product", "Offer"], "name": "x"}'
            "</script>")
        self.assertEqual(p.schema_types, ["Product", "Offer"])

    def test_json_ld_graph_types_extracted(self):
        p = self.parse(
            '<script type="application/ld+json">'
            '{"@context": "https://schema.org", "@graph": [{"@type": "WebSite"}, {"@type": "Organization"}]}'
            "</script>")
        self.assertEqual(p.schema_types, ["WebSite", "Organization"])

    def test_json_ld_malformed_array_does_not_raise(self):
        p = self.parse('<script type="application/ld+json">{"@type": ["Broken"</script>')
        self.assertEqual(p.schema_types, [])

    def test_script_and_style_text_not_visible(self):
        p = self.parse("<html><head><style>.x { color: red; }</style>"
                       "<script>var x = 1;</script></head>"
                       "<body><p>Visible.</p></body></html>")
        self.assertEqual(p.text_parts, ["Visible."])
        self.assertEqual(p.schema_types, [])

    def test_no_title_or_meta(self):
        p = self.parse("<html><body><p>Text only.</p></body></html>")
        self.assertEqual(p.title, "")
        self.assertEqual(p.meta_desc, "")
        self.assertEqual(p.canonical, "")


class ParseRobotsTest(unittest.TestCase):
    def test_no_robots_txt_is_unknown(self):
        verdicts = botview.parse_robots("")
        self.assertEqual(set(verdicts), set(botview.AI_BOTS))
        self.assertTrue(all(v == "unknown (no robots.txt)"
                            for v in verdicts.values()))

    def test_allow_all(self):
        verdicts = botview.parse_robots(ROBOTS_ALLOW_ALL)
        self.assertTrue(all(v == "allowed (not blocked)"
                            for v in verdicts.values()))

    def test_block_all_bots(self):
        verdicts = botview.parse_robots(ROBOTS_BLOCK_ALL)
        self.assertTrue(all(v == "blocked" for v in verdicts.values()))

    def test_block_one_bot_only(self):
        verdicts = botview.parse_robots(ROBOTS_BLOCK_GPTBOT)
        self.assertEqual(verdicts["GPTBot"], "blocked")
        self.assertEqual(verdicts["ClaudeBot"], "allowed (not blocked)")

    def test_path_disallow_is_not_a_block(self):
        # Only "Disallow: /" counts as blocking an AI crawler.
        verdicts = botview.parse_robots("User-agent: *\nDisallow: /admin/\n")
        self.assertTrue(all(v == "allowed (not blocked)"
                            for v in verdicts.values()))

    def test_comments_and_case_insensitive_keys(self):
        robots = ("# comment\nUSER-AGENT: gptbot\nDISALLOW: /\n")
        verdicts = botview.parse_robots(robots)
        self.assertEqual(verdicts["GPTBot"], "blocked")


class AuditTest(unittest.TestCase):
    def setUp(self):
        self._orig_fetch = botview.fetch

    def tearDown(self):
        botview.fetch = self._orig_fetch

    def stub(self, mapping):
        def fake_fetch(url, timeout=30):
            return mapping.get(url, (404, ""))
        botview.fetch = fake_fetch

    def test_perfect_page_scores_100(self):
        self.stub(_audit_fixture())
        r = botview.audit("https://example.com")
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["max"], 100)
        self.assertTrue(all(c["ok"] for c in r["checks"]))
        self.assertEqual(r["schema"], ["Article"])

    def test_missing_llms_txt_loses_22_points(self):
        self.stub(_audit_fixture(llms=(404, ""), llms_full=(404, "")))
        r = botview.audit("https://example.com")
        # llms.txt present & valid (16) + links to key pages (6);
        # llms-full.txt bonus (4) is also absent here, so 100 - 26.
        self.assertEqual(r["score"], 74)
        by_name = {c["check"]: c for c in r["checks"]}
        self.assertFalse(by_name["llms.txt present & valid"]["ok"])
        self.assertFalse(by_name["llms.txt links to key pages"]["ok"])
        self.assertFalse(by_name["llms-full.txt (bonus)"]["ok"])

    def test_blocked_ai_crawlers_lose_12_points(self):
        self.stub(_audit_fixture(robots=(200, ROBOTS_BLOCK_ALL)))
        r = botview.audit("https://example.com")
        self.assertEqual(r["score"], 88)
        by_name = {c["check"]: c for c in r["checks"]}
        self.assertFalse(by_name["AI crawlers not blocked"]["ok"])
        self.assertIn("GPTBot", by_name["AI crawlers not blocked"]["detail"])
        self.assertEqual(set(r["ai_bots"].values()), {"blocked"})

    def test_unreachable_homepage_returns_error(self):
        self.stub(_audit_fixture(page_status=None, page="connection refused"))
        r = botview.audit("https://example.com")
        self.assertIn("error", r)
        self.assertEqual(r["site"], "https://example.com")

    def test_sitemap_urlset_counts_urls(self):
        self.stub(_audit_fixture())
        r = botview.audit("https://example.com")
        by_name = {c["check"]: c for c in r["checks"]}
        self.assertTrue(by_name["Sitemap present"]["ok"])
        self.assertEqual(by_name["Sitemap present"]["detail"], "2 URLs")

    def test_sitemap_index_reports_children_not_urls(self):
        # A <sitemapindex> lists child sitemaps, not pages: the check
        # must not report its children as URLs (issue #69).
        self.stub(_audit_fixture(sitemap=(200, SITEMAP_INDEX)))
        r = botview.audit("https://example.com")
        self.assertEqual(r["score"], 100)
        by_name = {c["check"]: c for c in r["checks"]}
        self.assertTrue(by_name["Sitemap present"]["ok"])
        self.assertEqual(by_name["Sitemap present"]["detail"],
                         "sitemap index with 2 child sitemaps")

    def test_sitemap_index_single_child(self):
        single = SITEMAP_INDEX.replace(
            "  <sitemap><loc>https://example.com/sitemap-posts.xml</loc></sitemap>\n",
            "")
        self.stub(_audit_fixture(sitemap=(200, single)))
        r = botview.audit("https://example.com")
        by_name = {c["check"]: c for c in r["checks"]}
        self.assertTrue(by_name["Sitemap present"]["ok"])
        self.assertEqual(by_name["Sitemap present"]["detail"],
                         "sitemap index with 1 child sitemap")


class GenerateTest(unittest.TestCase):
    def setUp(self):
        self._orig_fetch = botview.fetch

    def tearDown(self):
        botview.fetch = self._orig_fetch

    def stub(self, mapping):
        def fake_fetch(url, timeout=30):
            return mapping.get(url, (404, ""))
        botview.fetch = fake_fetch

    def test_generate_follows_sitemap_index(self):
        # The llms.txt draft must list real pages from the child
        # sitemaps, not the child sitemap files themselves (#69).
        self.stub({
            "https://example.com/": (200, PERFECT_PAGE),
            "https://example.com/robots.txt": (404, ""),
            "https://example.com/sitemap.xml": (200, SITEMAP_INDEX),
            "https://example.com/sitemap-pages.xml": (200, SITEMAP),
            "https://example.com/sitemap-posts.xml": (200, SITEMAP),
        })
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            botview.generate("https://example.com")
        out = buf.getvalue()
        self.assertIn("- [https://example.com/](https://example.com/)", out)
        self.assertIn("- [https://example.com/about](https://example.com/about)", out)
        self.assertNotIn("sitemap-pages.xml", out)
        self.assertNotIn("sitemap-posts.xml", out)

    def test_generate_plain_urlset_unchanged(self):
        self.stub({
            "https://example.com/": (200, PERFECT_PAGE),
            "https://example.com/robots.txt": (404, ""),
            "https://example.com/sitemap.xml": (200, SITEMAP),
        })
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            botview.generate("https://example.com")
        out = buf.getvalue()
        self.assertIn("- [https://example.com/about](https://example.com/about)", out)

    def test_generate_no_sitemap(self):
        self.stub({
            "https://example.com/": (200, PERFECT_PAGE),
            "https://example.com/robots.txt": (404, ""),
            "https://example.com/sitemap.xml": (404, ""),
        })
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            botview.generate("https://example.com")
        self.assertIn("No sitemap found", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
