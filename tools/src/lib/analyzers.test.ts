/**
 * Fixture-based integration tests for all 17 analyzers in ./seo-tools.ts,
 * driven both directly via `runAnalyzer` with canned `FetchResult` fixtures
 * (zero network / DNS) and end-to-end through `runSeoCheck` with a stubbed
 * `fetch` (see ./fixtures.ts).
 *
 * Scores below are hand-computed from the analyzer weights in
 * seo-tools.ts (pass = 1, warn = 0.5, fail = 0 of the check weight):
 * e.g. the good technical page passes all 14 checks (weight 19) -> 100,
 * the good schema page earns 9.5 of 10 -> 95.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { runAnalyzer, runSeoCheck, SEO_TOOL_IDS, type SeoToolId } from "./seo-tools";
import {
  BACKLINKS_WEAK_HTML,
  BAD_HTML,
  checkStatus,
  COMPETITOR_HTML,
  goodPageRoutes,
  GOOD_HTML,
  HEADINGS_BROKEN_HTML,
  IMAGES_HTML,
  installFetchStub,
  LLMS_TXT,
  LINKS_HTML,
  LOCAL_HTML,
  makeFetchResult,
  ORIGIN,
  READABILITY_DENSE_HTML,
  READABILITY_EASY_HTML,
  ROBOTS_BLOCK_ALL,
  ROBOTS_OPEN_TXT,
  ROBOTS_TXT,
  SCHEMA_GOOD_HTML,
  SCHEMA_INVALID_HTML,
  SCHEMA_NONE_HTML,
  SERP_TRUNCATED_HTML,
  SITEMAP_INDEX_XML,
  SITEMAP_XML,
  STRICT_SECURITY_HEADERS,
  type StubRoute,
} from "./fixtures";

describe("technical analyzer", () => {
  it("scores 100 for a well-formed page with reachable robots/sitemap", async (t) => {
    const restore = installFetchStub(goodPageRoutes());
    t.after(restore);
    const result = await runSeoCheck("technical", { url: `${ORIGIN}/` });
    assert.equal(result.tool, "technical");
    assert.equal(result.score, 100);
    assert.equal(result.error, undefined);
    assert.equal(result.checks.length, 14);
    for (const check of result.checks) assert.equal(check.status, "pass");
    assert.match(result.summary, /Technical foundations look solid/);
  });

  it("fails the right checks for a 404 page with no meta tags", async (t) => {
    const restore = installFetchStub({
      [`${ORIGIN}/broken`]: { status: 404, body: BAD_HTML },
    });
    t.after(restore);
    const result = await runSeoCheck("technical", { url: `${ORIGIN}/broken` });
    assert.equal(result.score, 55);
    assert.equal(checkStatus(result, "HTTP status"), "fail");
    assert.equal(checkStatus(result, "HTTPS"), "pass");
    assert.equal(checkStatus(result, "Title tag"), "pass");
    assert.equal(checkStatus(result, "Meta description"), "fail");
    assert.equal(checkStatus(result, "Canonical URL"), "warn");
    assert.equal(checkStatus(result, "H1 heading"), "fail");
    assert.equal(checkStatus(result, "Mobile viewport"), "fail");
    assert.equal(checkStatus(result, "Character encoding"), "warn");
    assert.equal(checkStatus(result, "robots.txt reachable"), "fail");
    assert.equal(checkStatus(result, "sitemap.xml reachable"), "warn");
    assert.match(result.summary, /technical problems found/);
  });
});

describe("schema analyzer", () => {
  it("scores 95 for valid Article JSON-LD (microdata warns)", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: SCHEMA_GOOD_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("schema", { url: `${ORIGIN}/` });
    assert.equal(result.score, 95);
    assert.equal(checkStatus(result, "JSON-LD present"), "pass");
    assert.equal(checkStatus(result, "JSON-LD is valid JSON"), "pass");
    assert.equal(checkStatus(result, "Schema types found"), "pass");
    assert.equal(checkStatus(result, "@context declared"), "pass");
    assert.equal(checkStatus(result, "Article required fields"), "pass");
    assert.equal(checkStatus(result, "Microdata"), "warn");
    assert.deepEqual(result.items, [
      { label: "Article", value: "JSON-LD", status: "pass" },
      { label: "Person", value: "JSON-LD", status: "pass" },
    ]);
  });

  it("fails valid-JSON for an unparseable block (score 56)", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: SCHEMA_INVALID_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("schema", { url: `${ORIGIN}/` });
    assert.equal(result.score, 56);
    assert.equal(checkStatus(result, "JSON-LD is valid JSON"), "fail");
    assert.match(result.summary, /No usable structured data on this page/);
  });

  it("scores 25 with no structured data at all", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: SCHEMA_NONE_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("schema", { url: `${ORIGIN}/` });
    assert.equal(result.score, 25);
    assert.equal(checkStatus(result, "JSON-LD present"), "fail");
    assert.equal(checkStatus(result, "Schema types found"), "warn");
  });
});

describe("robots analyzer", () => {
  it("scores 97: GPTBot blocked, everyone else allowed", async (t) => {
    const restore = installFetchStub(goodPageRoutes());
    t.after(restore);
    const result = await runSeoCheck("robots", { url: `${ORIGIN}/` });
    assert.equal(result.score, 97);
    assert.equal(checkStatus(result, "robots.txt exists"), "pass");
    assert.equal(checkStatus(result, "User-agent groups"), "pass");
    assert.equal(checkStatus(result, "Sitemap declared"), "pass");
    assert.equal(checkStatus(result, "Homepage crawlable"), "pass");
    assert.equal(checkStatus(result, "GPTBot access"), "warn");
    assert.equal(checkStatus(result, "ClaudeBot access"), "pass");
    assert.equal(checkStatus(result, "Important paths open"), "pass");
    assert.equal(result.rawText, ROBOTS_TXT.slice(0, 4000));
  });

  it("scores 56 when robots.txt blocks everything", async (t) => {
    const routes = goodPageRoutes({ [`${ORIGIN}/robots.txt`]: { status: 200, body: ROBOTS_BLOCK_ALL } });
    const restore = installFetchStub(routes);
    t.after(restore);
    const result = await runSeoCheck("robots", { url: `${ORIGIN}/` });
    assert.equal(result.score, 56);
    assert.equal(checkStatus(result, "Homepage crawlable"), "fail");
    assert.equal(checkStatus(result, "Sitemap declared"), "warn");
    assert.equal(checkStatus(result, "GPTBot access"), "warn");
    assert.equal(checkStatus(result, "Important paths open"), "warn");
  });

  it("scores 0 with no robots.txt at all", async (t) => {
    const restore = installFetchStub({ [`${ORIGIN}/`]: { status: 200, body: GOOD_HTML } });
    t.after(restore);
    const result = await runSeoCheck("robots", { url: `${ORIGIN}/` });
    assert.equal(result.score, 0);
    assert.equal(checkStatus(result, "robots.txt exists"), "fail");
    assert.equal(result.checks.length, 1);
  });
});

describe("sitemap analyzer", () => {
  it("scores 100 for a sitemap with live sampled URLs", async (t) => {
    const restore = installFetchStub(goodPageRoutes());
    t.after(restore);
    const result = await runSeoCheck("sitemap", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "Sitemap exists"), "pass");
    assert.equal(checkStatus(result, "URL count"), "pass");
    assert.equal(checkStatus(result, "<lastmod> dates"), "pass");
    assert.equal(checkStatus(result, "Sampled URLs are live"), "pass");
    assert.match(result.summary, /2 URLs/);
    assert.equal(result.items?.length, 2);
  });

  it("scores 0 with no sitemap and none declared in robots.txt", async (t) => {
    const restore = installFetchStub({
      [`${ORIGIN}/`]: { status: 200, body: GOOD_HTML },
      [`${ORIGIN}/robots.txt`]: { status: 200, body: "User-Agent: *\nDisallow:\n" },
    });
    t.after(restore);
    const result = await runSeoCheck("sitemap", { url: `${ORIGIN}/` });
    assert.equal(result.score, 0);
    assert.equal(checkStatus(result, "Sitemap exists"), "fail");
    assert.equal(result.checks.length, 1);
    assert.match(result.summary, /No sitemap could be fetched/);
  });

  it("follows a <sitemapindex> and samples URLs from child sitemaps", async (t) => {
    const restore = installFetchStub(
      goodPageRoutes({
        [`${ORIGIN}/sitemap.xml`]: { status: 200, body: SITEMAP_INDEX_XML },
        [`${ORIGIN}/sitemap-posts.xml`]: { status: 200, body: SITEMAP_XML },
      }),
    );
    t.after(restore);
    const result = await runAnalyzer("sitemap", makeFetchResult(GOOD_HTML));
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "Sitemap format"), "pass");
    assert.equal(checkStatus(result, "URL count"), "pass");
    assert.equal(checkStatus(result, "Sampled URLs are live"), "pass");
  });
});

describe("on-page analyzer", () => {
  it("scores 100 for the well-formed page", async (t) => {
    const restore = installFetchStub(goodPageRoutes());
    t.after(restore);
    const result = await runSeoCheck("onpage", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    for (const check of result.checks) assert.equal(check.status, "pass");
  });

  it("scores 14 for a thin page with no structure", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: BAD_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("onpage", { url: `${ORIGIN}/` });
    assert.equal(result.score, 14);
    assert.equal(checkStatus(result, "Title length"), "fail");
    assert.equal(checkStatus(result, "Meta description length"), "fail");
    assert.equal(checkStatus(result, "H1 count"), "fail");
    assert.equal(checkStatus(result, "H2 / H3 structure"), "fail");
    assert.equal(checkStatus(result, "Word count"), "fail");
    assert.equal(checkStatus(result, "Internal links"), "fail");
  });
});

describe("meta-tags analyzer", () => {
  it("scores 100 when every tag is present", async (t) => {
    const restore = installFetchStub(goodPageRoutes());
    t.after(restore);
    const result = await runSeoCheck("metatags", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(result.items?.length, 13);
    assert.equal(checkStatus(result, "Open Graph title"), "pass");
    assert.equal(checkStatus(result, "Twitter card"), "pass");
    assert.equal(checkStatus(result, "Language (html lang)"), "pass");
  });

  it("fails the missing core tags on a thin page", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: BAD_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("metatags", { url: `${ORIGIN}/` });
    assert.equal(checkStatus(result, "Title tag"), "pass");
    assert.equal(checkStatus(result, "Meta description"), "fail");
    assert.equal(checkStatus(result, "Open Graph title"), "fail");
    assert.equal(checkStatus(result, "Viewport"), "fail");
    assert.match(result.summary, /core tag\(s\) missing/);
  });
});

describe("images analyzer", () => {
  it("scores 67: one missing alt, one without dimensions, half modern", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: IMAGES_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("images", { url: `${ORIGIN}/` });
    assert.equal(result.score, 67);
    assert.equal(checkStatus(result, "Images found"), "pass");
    assert.equal(checkStatus(result, "Alt text coverage"), "warn");
    assert.equal(checkStatus(result, "Width & height attributes"), "warn");
    assert.equal(checkStatus(result, "Lazy loading"), "pass");
    assert.equal(checkStatus(result, "Modern formats (WebP/AVIF)"), "warn");
    assert.equal(result.items?.length, 4);
  });

  it("warns when the page has no images", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: BAD_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("images", { url: `${ORIGIN}/` });
    assert.equal(checkStatus(result, "Images found"), "warn");
    assert.equal(result.checks.length, 1);
  });
});

describe("local analyzer", () => {
  it("scores 100 with LocalBusiness schema, NAP and a Maps link", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: LOCAL_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("local", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "LocalBusiness schema"), "pass");
    assert.equal(checkStatus(result, "Phone number on page"), "pass");
    assert.equal(checkStatus(result, "Address signals"), "pass");
    assert.equal(checkStatus(result, "Google Maps link or embed"), "pass");
    assert.equal(checkStatus(result, "Opening hours"), "pass");
    assert.equal(checkStatus(result, "Review / rating schema"), "pass");
  });

  it("fails the core signals on a page with no local data", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: BAD_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("local", { url: `${ORIGIN}/` });
    assert.equal(checkStatus(result, "LocalBusiness schema"), "fail");
    assert.equal(checkStatus(result, "Phone number on page"), "fail");
    assert.equal(checkStatus(result, "Address signals"), "fail");
    assert.equal(checkStatus(result, "Opening hours"), "fail");
  });
});

describe("backlinks analyzer", () => {
  it("scores 100 for a healthy outgoing profile", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: LINKS_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("backlinks", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "Outgoing external links"), "pass");
    assert.equal(checkStatus(result, "Unique external domains"), "pass");
    assert.equal(checkStatus(result, "Follow vs nofollow"), "pass");
    assert.equal(checkStatus(result, "Anchor text quality"), "pass");
    assert.equal(checkStatus(result, "Links to insecure (http) pages"), "pass");
    assert.equal(result.items?.length, 3);
  });

  it("warns on insecure http links, empty anchors and heavy nofollow ratio", async () => {
    const result = await runAnalyzer("backlinks", makeFetchResult(BACKLINKS_WEAK_HTML));
    // Outgoing external links (w=2): pass (2), Unique domains (w=1): pass (1),
    // Follow vs nofollow (w=1): warn (0.5), Anchor quality (w=1): warn (0.5),
    // Insecure http (w=1): warn (0.5) => 4.5 / 6 = 75
    assert.equal(result.score, 75);
    assert.equal(checkStatus(result, "Outgoing external links"), "pass");
    assert.equal(checkStatus(result, "Follow vs nofollow"), "warn");
    assert.equal(checkStatus(result, "Anchor text quality"), "warn");
    assert.equal(checkStatus(result, "Links to insecure (http) pages"), "warn");
    assert.equal(result.items?.length, 2);
    assert.equal(result.items?.[0].status, "warn");
  });

  it("warns when a page has zero outgoing external links", async () => {
    const result = await runAnalyzer("backlinks", makeFetchResult(BAD_HTML));
    // Outgoing (w=2): warn (1), Unique domains (w=1): warn (0.5), Follow vs nofollow (w=1): warn (0.5),
    // Anchor quality (w=1): pass (1), Insecure http (w=1): pass (1) => 4 / 6 = 67
    assert.equal(result.score, 67);
    assert.equal(checkStatus(result, "Outgoing external links"), "warn");
    assert.equal(checkStatus(result, "Unique external domains"), "warn");
    assert.equal(result.items?.length, 0);
  });
});

describe("internal analyzer", () => {
  it("scores 100 when internal targets are live and anchors descriptive", async (t) => {
    const extra: Record<string, StubRoute> = {
      [`${ORIGIN}/`]: { status: 200, body: LINKS_HTML },
      [`${ORIGIN}/services`]: { status: 200, body: GOOD_HTML },
      [`${ORIGIN}/blog`]: { status: 200, body: GOOD_HTML },
      [`${ORIGIN}/contact`]: { status: 200, body: GOOD_HTML },
    };
    const restore = installFetchStub(goodPageRoutes(extra));
    t.after(restore);
    const result = await runSeoCheck("internal", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "Internal links found"), "pass");
    assert.equal(checkStatus(result, "Unique internal targets"), "pass");
    assert.equal(checkStatus(result, "Self-links"), "pass");
    assert.equal(checkStatus(result, "Anchor diversity"), "pass");
    assert.equal(checkStatus(result, "Broken internal links (spot check)"), "pass");
  });

  it("fails the broken-link spot check when a target 404s", async (t) => {
    const extra: Record<string, StubRoute> = {
      [`${ORIGIN}/`]: { status: 200, body: LINKS_HTML },
      [`${ORIGIN}/services`]: { status: 200, body: GOOD_HTML },
      [`${ORIGIN}/blog`]: { status: 200, body: GOOD_HTML },
      [`${ORIGIN}/contact`]: { status: 404, body: "Not found" },
    };
    const restore = installFetchStub(goodPageRoutes(extra));
    t.after(restore);
    const result = await runSeoCheck("internal", { url: `${ORIGIN}/` });
    assert.equal(checkStatus(result, "Broken internal links (spot check)"), "fail");
    assert.match(result.summary, /1 broken in the spot check/);
  });
});

describe("ai-readiness analyzer", () => {
  it("scores 100 with llms.txt, open AI crawlers and rich content", async (t) => {
    const restore = installFetchStub(
      goodPageRoutes({ [`${ORIGIN}/robots.txt`]: { status: 200, body: ROBOTS_OPEN_TXT } }),
    );
    t.after(restore);
    const result = await runSeoCheck("ai-readiness", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "llms.txt present"), "pass");
    assert.equal(checkStatus(result, "llms.txt links to key pages"), "pass");
    assert.equal(checkStatus(result, "AI crawlers allowed"), "pass");
    assert.equal(checkStatus(result, "Structured data for machines"), "pass");
    assert.equal(checkStatus(result, "Semantic HTML structure"), "pass");
  });

  it("scores 77 when llms.txt is missing (everything else passes)", async (t) => {
    const routes = goodPageRoutes({ [`${ORIGIN}/robots.txt`]: { status: 200, body: ROBOTS_OPEN_TXT } });
    delete routes[`${ORIGIN}/llms.txt`];
    const restore = installFetchStub(routes);
    t.after(restore);
    const result = await runSeoCheck("ai-readiness", { url: `${ORIGIN}/` });
    assert.equal(result.score, 77);
    assert.equal(checkStatus(result, "llms.txt present"), "fail");
    assert.equal(checkStatus(result, "llms.txt links to key pages"), undefined);
    assert.equal(checkStatus(result, "AI crawlers allowed"), "pass");
  });
});

describe("competitor analyzer", () => {
  it("scores 100 vs a thin competitor page (100 vs 37)", async (t) => {
    const restore = installFetchStub(
      goodPageRoutes({ "https://example.org/": { status: 200, body: COMPETITOR_HTML } }),
    );
    t.after(restore);
    const result = await runSeoCheck("competitor", { url: `${ORIGIN}/`, url2: "https://example.org/" });
    assert.equal(result.score, 100);
    assert.equal(result.compare?.scoreA, 100);
    assert.equal(result.compare?.scoreB, 37);
    assert.equal(result.compare?.rows.length, 9);
    assert.equal(checkStatus(result, "Overall score"), "pass");
    assert.equal(checkStatus(result, "Word count"), "pass");
  });

  it("flags trailing rows when your page loses to a stronger competitor (37 vs 100)", async (t) => {
    const restore = installFetchStub({
      "https://example.org/": { status: 200, body: GOOD_HTML },
    });
    t.after(restore);
    const result = await runAnalyzer("competitor", makeFetchResult(COMPETITOR_HTML), {
      url: `${ORIGIN}/`,
      url2: "https://example.org/",
    });
    assert.equal(result.score, 37);
    assert.equal(result.compare?.scoreA, 37);
    assert.equal(result.compare?.scoreB, 100);
    assert.equal(checkStatus(result, "Overall score"), "warn");
    assert.equal(checkStatus(result, "Word count"), "fail");
    assert.equal(checkStatus(result, "Meta description"), "fail");
    assert.match(result.summary, /The competitor leads 100 vs 37/);
  });
});

describe("brief analyzer", () => {
  it("builds a template brief with no URL (score 50)", async () => {
    const result = await runSeoCheck("brief", { keyword: "plumber seo" });
    assert.equal(result.score, 50);
    assert.equal(checkStatus(result, "Mode"), "warn");
    assert.equal(result.items?.find((i) => i.label === "Target keyword")?.value, "plumber seo");
    assert.equal(result.items?.filter((i) => i.label.startsWith("H2 #")).length, 8);
    assert.equal(result.items?.filter((i) => i.label.startsWith("Question to answer #")).length, 6);
  });

  it("scores 100 for a page that already targets the keyword", async (t) => {
    const restore = installFetchStub(goodPageRoutes());
    t.after(restore);
    const result = await runSeoCheck("brief", { keyword: "seo audit", url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "Keyword in title"), "pass");
    assert.equal(checkStatus(result, "Keyword in H1"), "pass");
    assert.equal(checkStatus(result, "Keyword in H2s"), "pass");
    assert.equal(checkStatus(result, "Keyword density"), "pass");
    assert.equal(checkStatus(result, "Current word count"), "pass");
    assert.match(result.summary, /Target: [\d,]+\+ words/);
  });
});

describe("headings analyzer", () => {
  it("scores 100 for a clean H1 -> H2 hierarchy with no skips or empty tags", async () => {
    const result = await runAnalyzer("headings", makeFetchResult(GOOD_HTML));
    assert.equal(result.tool, "headings");
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "Exactly one H1"), "pass");
    assert.equal(checkStatus(result, "Hierarchy has no skipped levels"), "pass");
    assert.equal(checkStatus(result, "No empty headings"), "pass");
    assert.equal(checkStatus(result, "Heading length is scannable"), "pass");
    assert.equal(result.items?.length, 3);
    assert.equal(result.items?.[0].label, "H1");
    assert.equal(result.items?.[0].status, "pass");
  });

  it("flags multiple H1s, skipped levels, empty headings and overlong headings (score 43)", async () => {
    const result = await runAnalyzer("headings", makeFetchResult(HEADINGS_BROKEN_HTML));
    // H1 (w=3): warn (1.5), Hierarchy (w=2): warn (1.0), Empty (w=1): fail (0), Length (w=1): warn (0.5) => 3 / 7 = 43
    assert.equal(result.score, 43);
    assert.equal(checkStatus(result, "Exactly one H1"), "warn");
    assert.equal(checkStatus(result, "Hierarchy has no skipped levels"), "warn");
    assert.equal(checkStatus(result, "No empty headings"), "fail");
    assert.equal(checkStatus(result, "Heading length is scannable"), "warn");
    assert.equal(result.items?.length, 5);
    assert.equal(result.items?.[0].status, "warn");
    assert.equal(result.items?.[1].status, "warn");
    assert.equal(result.items?.find((i) => i.value === "(empty)")?.label, "    H3");
    assert.match(result.summary, /5 headings audited: 2 H1, 1 skipped level\(s\), 1 empty/);
  });

  it("scores 29 when the page has no headings at all", async () => {
    const result = await runAnalyzer("headings", makeFetchResult(BAD_HTML));
    assert.equal(result.score, 29);
    assert.equal(checkStatus(result, "Exactly one H1"), "fail");
    assert.equal(checkStatus(result, "Hierarchy has no skipped levels"), "fail");
    assert.equal(result.items?.length, 0);
  });
});

describe("readability analyzer", () => {
  it("scores 100 for 300+ words of plain, short-sentence prose", async () => {
    const result = await runAnalyzer("readability", makeFetchResult(READABILITY_EASY_HTML));
    assert.equal(result.tool, "readability");
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "Enough content to judge"), "pass");
    assert.equal(checkStatus(result, "Flesch reading ease"), "pass");
    assert.equal(checkStatus(result, "Sentence length"), "pass");
    assert.equal(checkStatus(result, "Reading grade level"), "pass");
    assert.equal(result.items?.length, 5);
    assert.equal(result.items?.find((i) => i.label === "Flesch reading ease")?.status, "pass");
    assert.equal(result.items?.find((i) => i.label === "Grade level")?.status, "pass");
  });

  it("scores 0 for thin, academic-density prose with long sentences", async () => {
    const result = await runAnalyzer("readability", makeFetchResult(READABILITY_DENSE_HTML));
    assert.equal(result.score, 0);
    assert.equal(checkStatus(result, "Enough content to judge"), "fail");
    assert.equal(checkStatus(result, "Flesch reading ease"), "fail");
    assert.equal(checkStatus(result, "Sentence length"), "fail");
    assert.equal(checkStatus(result, "Reading grade level"), "fail");
    assert.equal(result.items?.find((i) => i.label === "Flesch reading ease")?.status, "fail");
    assert.equal(result.items?.find((i) => i.label === "Grade level")?.status, "fail");
  });
});

describe("serp-preview analyzer", () => {
  it("scores 100 when title, description and URL path all fit desktop SERP limits", async () => {
    const result = await runAnalyzer(
      "serp-preview",
      makeFetchResult(GOOD_HTML, { finalUrl: `${ORIGIN}/seo/guide` }),
    );
    assert.equal(result.tool, "serp-preview");
    assert.equal(result.score, 100);
    assert.equal(checkStatus(result, "Title fits the desktop snippet (~600px)"), "pass");
    assert.equal(checkStatus(result, "Description fits and sells the click"), "pass");
    assert.equal(checkStatus(result, "URL reads as a breadcrumb"), "pass");
    assert.equal(result.items?.length, 3);
    assert.equal(result.items?.[0].status, "pass");
    assert.equal(result.items?.[2].status, "pass");
  });

  it("scores 7 when title truncates, description is too short and URL path is deep", async () => {
    const result = await runAnalyzer(
      "serp-preview",
      makeFetchResult(SERP_TRUNCATED_HTML, { finalUrl: `${ORIGIN}/a/b/c/d/e` }),
    );
    // Title (w=3): fail (0), Description (w=3): fail (0), Breadcrumb (w=1): warn (0.5) => 0.5 / 7 = 7
    assert.equal(result.score, 7);
    assert.equal(checkStatus(result, "Title fits the desktop snippet (~600px)"), "fail");
    assert.equal(checkStatus(result, "Description fits and sells the click"), "fail");
    assert.equal(checkStatus(result, "URL reads as a breadcrumb"), "warn");
  });

  it("marks snippet items as fail when title and meta description are missing", async () => {
    const result = await runAnalyzer("serp-preview", makeFetchResult("<html><body><p>Empty</p></body></html>"));
    assert.equal(result.score, 14);
    assert.equal(checkStatus(result, "Title fits the desktop snippet (~600px)"), "fail");
    assert.equal(checkStatus(result, "Description fits and sells the click"), "fail");
    assert.equal(result.items?.[0].value, "(missing)");
    assert.equal(result.items?.[0].status, "fail");
    assert.equal(result.items?.[2].status, "fail");
  });
});

describe("security-headers analyzer", () => {
  it("scores 100 over HTTPS when all 6 security headers are present", async (t) => {
    const restore = installFetchStub({
      [`${ORIGIN}/`]: { status: 200, body: GOOD_HTML, headers: STRICT_SECURITY_HEADERS },
    });
    t.after(restore);
    const result = await runSeoCheck("security-headers", { url: `${ORIGIN}/` });
    assert.equal(result.tool, "security-headers");
    assert.equal(result.score, 100);
    for (const check of result.checks) assert.equal(check.status, "pass");
    assert.equal(result.items?.length, 6);
    for (const item of result.items ?? []) assert.equal(item.status, "pass");
    assert.match(result.summary, /6 of 6 security headers present/);
  });

  it("scores 60 over HTTPS with no security headers (HTTPS passes, 6 headers warn)", async () => {
    const result = await runAnalyzer("security-headers", makeFetchResult(GOOD_HTML));
    assert.equal(result.score, 60);
    assert.equal(checkStatus(result, "Served over HTTPS"), "pass");
    assert.equal(checkStatus(result, "Strict-Transport-Security"), "warn");
    assert.equal(checkStatus(result, "Content-Security-Policy"), "warn");
    assert.equal(checkStatus(result, "X-Content-Type-Options: nosniff"), "warn");
    assert.equal(checkStatus(result, "Clickjacking protection"), "warn");
    assert.equal(checkStatus(result, "Referrer-Policy"), "warn");
    assert.equal(checkStatus(result, "Permissions-Policy"), "warn");
    assert.ok(result.items?.every((i) => i.value === "MISSING" && i.status === "warn"));
  });

  it("scores 30 over plain HTTP with no security headers (HTTPS and HSTS both fail)", async () => {
    const result = await runAnalyzer(
      "security-headers",
      makeFetchResult(GOOD_HTML, { finalUrl: "http://example.com/" }),
    );
    assert.equal(result.score, 30);
    assert.equal(checkStatus(result, "Served over HTTPS"), "fail");
    assert.equal(checkStatus(result, "Strict-Transport-Security"), "fail");
  });

  it("satisfies clickjacking protection via CSP frame-ancestors without X-Frame-Options", async () => {
    const result = await runAnalyzer(
      "security-headers",
      makeFetchResult(GOOD_HTML, {
        headers: { "content-security-policy": "default-src 'self'; frame-ancestors 'self'" },
      }),
    );
    assert.equal(checkStatus(result, "Content-Security-Policy"), "pass");
    assert.equal(checkStatus(result, "Clickjacking protection"), "pass");
  });
});

describe("analyzer fixture harness completeness", () => {
  it("runs every registered SEO_TOOL_IDS analyzer end-to-end against canned fixtures", async (t) => {
    const restore = installFetchStub(
      goodPageRoutes({
        [`${ORIGIN}/`]: { status: 200, body: GOOD_HTML, headers: STRICT_SECURITY_HEADERS },
        "https://example.org/": { status: 200, body: COMPETITOR_HTML },
      }),
    );
    t.after(restore);
    const page = makeFetchResult(GOOD_HTML, { headers: STRICT_SECURITY_HEADERS });
    const seen = new Set<SeoToolId>();
    for (const tool of SEO_TOOL_IDS) {
      const res = await runAnalyzer(tool, page, {
        url: `${ORIGIN}/`,
        url2: "https://example.org/",
        keyword: "seo audit",
      });
      assert.equal(res.tool, tool);
      assert.equal(res.error, undefined, `${tool} returned unexpected error: ${res.error}`);
      assert.ok(res.score >= 0 && res.score <= 100, `${tool} score out of range: ${res.score}`);
      assert.ok(res.checks.length > 0, `${tool} produced zero checks`);
      seen.add(res.tool);
    }
    assert.equal(seen.size, SEO_TOOL_IDS.length);
  });
});
