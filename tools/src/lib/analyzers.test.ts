/**
 * Fixture-based tests for the 14 analyzers in ./seo-tools.ts, driven
 * through the public `runSeoCheck` dispatcher with a stubbed `fetch`
 * (see ./fixtures.ts). Canned HTML / headers / robots.txt / sitemap inputs
 * with expected findings and scores per analyzer.
 *
 * Scores below are hand-computed from the analyzer weights in
 * seo-tools.ts (pass = 1, warn = 0.5, fail = 0 of the check weight):
 * e.g. the good technical page passes all 14 checks (weight 19) -> 100,
 * the good schema page earns 9.5 of 10 -> 95.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { runSeoCheck } from "./seo-tools";
import {
  BAD_HTML,
  checkStatus,
  COMPETITOR_HTML,
  goodPageRoutes,
  GOOD_HTML,
  IMAGES_HTML,
  installFetchStub,
  LLMS_TXT,
  LINKS_HTML,
  LOCAL_HTML,
  ORIGIN,
  ROBOTS_BLOCK_ALL,
  ROBOTS_OPEN_TXT,
  ROBOTS_TXT,
  SCHEMA_GOOD_HTML,
  SCHEMA_INVALID_HTML,
  SCHEMA_NONE_HTML,
  SITEMAP_XML,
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
});

describe("keyword-traffic analyzer", () => {
  it("scores 58 keyword-only for a generic 2-word phrase (no BOFU, not a question)", async () => {
    const result = await runSeoCheck("keyword-traffic", { keyword: "seo audit" });
    assert.equal(result.score, 58);
    assert.equal(checkStatus(result, "Keyword shape"), "pass");
    assert.equal(checkStatus(result, "Buying intent (BOFU)"), "warn");
    assert.equal(checkStatus(result, "Question form (AI Overview)"), "warn");
    assert.equal(checkStatus(result, "Specificity (untapped demand)"), "warn");
    assert.equal(checkStatus(result, "Mode"), "warn");
    assert.equal(result.items?.find((i) => i.label === "Target keyword")?.value, "seo audit");
    assert.equal(result.items?.find((i) => i.label === "Detected intent")?.value, "Unclear — no strong intent signal");
    assert.match(result.items?.find((i) => i.label === "Search volume")?.value ?? "", /Not measured here/);
    assert.match(result.summary, /keyword-only, no page checked/);
  });

  it("scores 83 keyword-only for a specific BOFU phrase", async () => {
    const result = await runSeoCheck("keyword-traffic", { keyword: "best emergency plumber austin" });
    assert.equal(result.score, 83);
    assert.equal(checkStatus(result, "Keyword shape"), "pass");
    assert.equal(checkStatus(result, "Buying intent (BOFU)"), "pass");
    assert.equal(checkStatus(result, "Question form (AI Overview)"), "warn");
    assert.equal(checkStatus(result, "Specificity (untapped demand)"), "pass");
    assert.equal(result.items?.find((i) => i.label === "Detected intent")?.value, "Buying intent (BOFU)");
    assert.match(result.summary, /Buying intent detected/);
  });

  it("scores 86 for a page that already targets the keyword", async (t) => {
    const restore = installFetchStub(goodPageRoutes());
    t.after(restore);
    const result = await runSeoCheck("keyword-traffic", { keyword: "seo audit", url: `${ORIGIN}/` });
    assert.equal(result.score, 86);
    assert.equal(checkStatus(result, "Keyword in title"), "pass");
    assert.equal(checkStatus(result, "Keyword in H1"), "pass");
    assert.equal(checkStatus(result, "Keyword in H2s"), "pass");
    assert.equal(checkStatus(result, "Keyword density"), "pass");
    assert.equal(checkStatus(result, "Page depth"), "pass");
    assert.equal(checkStatus(result, "Schema for rich results"), "pass");
    assert.equal(result.items?.find((i) => i.label === "Keyword mentions")?.value, "6 time(s) on the page");
    assert.match(result.summary, /checked against your live page/);
  });

  it("scores 29 for a thin page that never mentions the keyword", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: BAD_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("keyword-traffic", { keyword: "seo audit", url: `${ORIGIN}/` });
    assert.equal(result.score, 29);
    assert.equal(checkStatus(result, "Keyword in title"), "fail");
    assert.equal(checkStatus(result, "Keyword in H1"), "fail");
    assert.equal(checkStatus(result, "Keyword density"), "fail");
    assert.equal(checkStatus(result, "Page depth"), "fail");
    assert.equal(checkStatus(result, "Schema for rich results"), "warn");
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
