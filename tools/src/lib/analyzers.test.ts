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
  HREFLANG_BAD_CODE_HTML,
  HREFLANG_DUPLICATE_HTML,
  HREFLANG_GOOD_HTML,
  HREFLANG_NO_DEFAULT_HTML,
  HREFLANG_NO_SELF_HTML,
  HREFLANG_RELATIVE_HTML,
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
    assert.equal(result.checks.length, 17);
    for (const check of result.checks) assert.equal(check.status, "pass");
    assert.match(result.summary, /Technical foundations look solid/);
  });

  it("fails the right checks for a 404 page with no meta tags", async (t) => {
    const restore = installFetchStub({
      [`${ORIGIN}/broken`]: { status: 404, body: BAD_HTML },
    });
    t.after(restore);
    const result = await runSeoCheck("technical", { url: `${ORIGIN}/broken` });
    assert.equal(result.score, 61);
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

  it("scores 55 when robots.txt blocks everything", async (t) => {
    const routes = goodPageRoutes({ [`${ORIGIN}/robots.txt`]: { status: 200, body: ROBOTS_BLOCK_ALL } });
    const restore = installFetchStub(routes);
    t.after(restore);
    const result = await runSeoCheck("robots", { url: `${ORIGIN}/` });
    assert.equal(result.score, 55);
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
  it("scores 79: one missing alt, one without dimensions, half modern, files healthy", async (t) => {
    const restore = installFetchStub(
      goodPageRoutes({
        [`${ORIGIN}/`]: { status: 200, body: IMAGES_HTML },
        [`${ORIGIN}/a.webp`]: { status: 200, body: "x" },
        [`${ORIGIN}/b.webp`]: { status: 200, body: "x" },
        [`${ORIGIN}/c.png`]: { status: 200, body: "x" },
        [`${ORIGIN}/d.jpg`]: { status: 200, body: "x" },
      }),
    );
    t.after(restore);
    const result = await runSeoCheck("images", { url: `${ORIGIN}/` });
    assert.equal(result.score, 79);
    assert.equal(checkStatus(result, "Images found"), "pass");
    assert.equal(checkStatus(result, "Alt text coverage"), "warn");
    assert.equal(checkStatus(result, "Width & height attributes"), "warn");
    assert.equal(checkStatus(result, "Lazy loading"), "pass");
    assert.equal(checkStatus(result, "Modern formats (WebP/AVIF)"), "warn");
    assert.equal(checkStatus(result, "Image files reachable"), "pass");
    assert.equal(checkStatus(result, "Image file weight"), "pass");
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
    assert.equal(checkStatus(result, "AI search bots allowed"), "pass");
    assert.equal(checkStatus(result, "AI training bots"), "pass");
    assert.equal(checkStatus(result, "Structured data for machines"), "pass");
    assert.equal(checkStatus(result, "Semantic HTML structure"), "pass");
  });

  it("scores 79 when llms.txt is missing (everything else passes)", async (t) => {
    const routes = goodPageRoutes({ [`${ORIGIN}/robots.txt`]: { status: 200, body: ROBOTS_OPEN_TXT } });
    delete routes[`${ORIGIN}/llms.txt`];
    const restore = installFetchStub(routes);
    t.after(restore);
    const result = await runSeoCheck("ai-readiness", { url: `${ORIGIN}/` });
    assert.equal(result.score, 79);
    assert.equal(checkStatus(result, "llms.txt present"), "fail");
    assert.equal(checkStatus(result, "llms.txt links to key pages"), undefined);
    assert.equal(checkStatus(result, "AI search bots allowed"), "pass");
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

describe("hreflang analyzer", () => {
  it("scores 100 for a full valid set (x-default, two languages, self-referencing)", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: HREFLANG_GOOD_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("hreflang", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(result.checks.length, 6);
    for (const check of result.checks) assert.equal(check.status, "pass");
    assert.equal(result.items?.length, 3);
    assert.match(result.summary, /3 hreflang alternate\(s\) across 3 language value\(s\)/);
  });

  it("warns (score 50) when the page has no annotations at all", async (t) => {
    const restore = installFetchStub(goodPageRoutes());
    t.after(restore);
    const result = await runSeoCheck("hreflang", { url: `${ORIGIN}/` });
    assert.equal(result.score, 50);
    assert.equal(result.checks.length, 1);
    assert.equal(checkStatus(result, "Hreflang annotations present"), "warn");
    assert.match(result.summary, /No hreflang annotations on this page/);
  });

  it("warns on a missing x-default (score 94)", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: HREFLANG_NO_DEFAULT_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("hreflang", { url: `${ORIGIN}/` });
    assert.equal(result.score, 94);
    assert.equal(checkStatus(result, "x-default declared"), "warn");
    assert.equal(checkStatus(result, "Self-referencing alternate"), "pass");
  });

  it("fails on a duplicate language (score 89)", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: HREFLANG_DUPLICATE_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("hreflang", { url: `${ORIGIN}/` });
    assert.equal(result.score, 89);
    assert.equal(checkStatus(result, "No duplicate languages"), "fail");
    assert.equal(result.items?.length, 3);
  });

  it("fails when no alternate is self-referencing (score 78)", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: HREFLANG_NO_SELF_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("hreflang", { url: `${ORIGIN}/` });
    assert.equal(result.score, 78);
    assert.equal(checkStatus(result, "Self-referencing alternate"), "fail");
    assert.equal(checkStatus(result, "x-default declared"), "pass");
  });

  it("fails on a relative alternate URL (score 89)", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: HREFLANG_RELATIVE_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("hreflang", { url: `${ORIGIN}/` });
    assert.equal(result.score, 89);
    assert.equal(checkStatus(result, "Absolute URLs"), "fail");
    assert.equal(checkStatus(result, "Self-referencing alternate"), "pass");
  });

  it("fails on an invalid language code (score 78)", async (t) => {
    const restore = installFetchStub(goodPageRoutes({ [`${ORIGIN}/`]: { status: 200, body: HREFLANG_BAD_CODE_HTML } }));
    t.after(restore);
    const result = await runSeoCheck("hreflang", { url: `${ORIGIN}/` });
    assert.equal(result.score, 78);
    assert.equal(checkStatus(result, "Language codes valid"), "fail");
  });

  it("picks up Link-header-carried annotations (score 100)", async (t) => {
    const restore = installFetchStub(
      goodPageRoutes({
        [`${ORIGIN}/`]: {
          status: 200,
          body: GOOD_HTML,
          headers: {
            Link: '<https://example.com/>; rel="alternate"; hreflang="x-default", <https://example.com/en>; rel="alternate"; hreflang="en"',
          },
        },
      }),
    );
    t.after(restore);
    const result = await runSeoCheck("hreflang", { url: `${ORIGIN}/` });
    assert.equal(result.score, 100);
    assert.equal(result.items?.length, 2);
    assert.match(result.checks[0].detail, /Link header/);
    assert.match(result.summary, /2 hreflang alternate\(s\) across 2 language value\(s\)/);
  });
});
