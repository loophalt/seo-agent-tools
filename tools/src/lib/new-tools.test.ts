/**
 * Tests for the four analyzers added in the 2026-11-30 expansion:
 * headings, readability, serp-preview and security-headers. Only the pure
 * helpers are exercised here, plus the serp-preview title-width verdict
 * through the stubbed fetch layer (see ./fixtures.ts).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  collectHeadings,
  collectSecurityHeaders,
  countSyllables,
  estimatePixelWidth,
  extractMetaDescription,
  extractTitle,
  extractVisibleText,
  readabilityStats,
  runSeoCheck,
  SECURITY_HEADER_NAMES,
} from "./seo-tools";
import { checkStatus, installFetchStub, ORIGIN } from "./fixtures";

describe("collectHeadings", () => {
  it("returns headings in document order with levels and clean text", () => {
    const html = `<h1>Main <em>Topic</em></h1><p>x</p><h2>First part</h2><h3>Detail</h3><h2>Second part</h2>`;
    assert.deepEqual(collectHeadings(html), [
      { level: 1, text: "Main Topic" },
      { level: 2, text: "First part" },
      { level: 3, text: "Detail" },
      { level: 2, text: "Second part" },
    ]);
  });

  it("keeps empty headings visible so the analyzer can flag them", () => {
    assert.deepEqual(collectHeadings(`<h2></h2><h2>Text</h2>`), [
      { level: 2, text: "" },
      { level: 2, text: "Text" },
    ]);
  });

  it("still finds the real heading when scripts contain heading-like strings", () => {
    const html = `<script>var s = "<h1>fake</h1>";</script><h1>Real</h1>`;
    const found = collectHeadings(html).filter((h) => h.text === "Real");
    assert.equal(found.length, 1);
  });
});

describe("extractVisibleText", () => {
  it("drops script/style bodies and collapses whitespace", () => {
    const html = `<style>.a{color:red}</style><script>track()</script><p>Hello   <b>wide</b> world</p>`;
    assert.equal(extractVisibleText(html), "Hello wide world");
  });

  it("decodes the common entities", () => {
    assert.equal(extractVisibleText(`<p>Fish &amp; Chips &lt;3</p>`), "Fish & Chips <3");
  });
});

describe("countSyllables", () => {
  it("handles short and silent-e words", () => {
    assert.equal(countSyllables("cat"), 1);
    assert.equal(countSyllables("make"), 1);
    assert.equal(countSyllables("hello"), 2);
    assert.equal(countSyllables("beautiful"), 3);
  });

  it("returns 0 for non-words", () => {
    assert.equal(countSyllables("123"), 0);
    assert.equal(countSyllables(""), 0);
  });
});

describe("readabilityStats", () => {
  it("scores simple prose as easy to read", () => {
    const text =
      "The cat sat on the mat. The dog ran to the park. We all had fun in the sun. It was a good day for a walk.";
    const s = readabilityStats(text);
    assert.equal(s.words, 27);
    assert.equal(s.sentences, 4);
    assert.ok(s.flesch >= 90, `expected easy prose, got Flesch ${s.flesch}`);
    assert.ok(s.grade <= 4, `expected low grade, got ${s.grade}`);
  });

  it("scores dense prose lower than simple prose", () => {
    const dense =
      "The conceptualization of interdisciplinary methodological frameworks necessitates a comprehensive re-evaluation of pre-existing paradigmatic assumptions.";
    const s = readabilityStats(dense);
    assert.ok(s.flesch < 40, `expected dense prose under 40, got ${s.flesch}`);
  });

  it("handles empty text without dividing by zero", () => {
    const s = readabilityStats("");
    assert.equal(s.words, 0);
    assert.equal(s.avgSentenceWords, 0);
  });
});

describe("extractTitle / extractMetaDescription", () => {
  const html = `<html><head><title>  My Page — Example  </title>
<meta name="viewport" content="width=device-width">
<meta content="A short summary of the page." name="description"></head></html>`;

  it("extracts and trims the title", () => {
    assert.equal(extractTitle(html), "My Page — Example");
  });

  it("extracts the description regardless of attribute order", () => {
    assert.equal(extractMetaDescription(html), "A short summary of the page.");
  });

  it("returns null when absent", () => {
    assert.equal(extractTitle("<p>no head</p>"), null);
    assert.equal(extractMetaDescription("<p>no head</p>"), null);
  });
});

describe("estimatePixelWidth", () => {
  // Widths measured in headless Chrome (20px Arial; Liberation Sans stands
  // in for Arial — metric-compatible) on 2026-12-01, see #74. The function
  // rounds to whole pixels, so these are the rounded measured values.
  it("matches measured single-character widths at 20px", () => {
    assert.equal(estimatePixelWidth("i"), 4);
    assert.equal(estimatePixelWidth("W"), 19);
    assert.equal(estimatePixelWidth(" "), 6);
    assert.equal(estimatePixelWidth("m"), 17);
    assert.equal(estimatePixelWidth("@"), 20);
    assert.equal(estimatePixelWidth(""), 0);
  });

  it("matches measured widths for non-Latin characters", () => {
    assert.equal(estimatePixelWidth("—"), 20); // em dash, U+2014
    assert.equal(estimatePixelWidth("…"), 20); // ellipsis, U+2026
    assert.equal(estimatePixelWidth("你"), 20); // CJK ideograph
    assert.equal(estimatePixelWidth("🚀"), 25); // emoji
    assert.equal(estimatePixelWidth("©"), 15); // 14.74 -> 15
  });

  it("stays within 5% of headless-Chrome measurements on real titles", () => {
    // Titles fetched live from the sites listed, measured in headless
    // Chrome at 20px Arial on 2026-12-01 (see #74).
    const measured: [string, number][] = [
      ["Example Domain", 152.29],
      ["Wikipedia", 86.7],
      ["Search engine optimization - Wikipedia", 345.73],
      ["MDN Web Docs", 142.99],
      ["GitHub · Change is constant. GitHub keeps you ahead. · GitHub · GitHub", 648.1],
      ["Node.js — Run JavaScript Everywhere", 345.69],
      ["Search Engine Journal - The AI Search & SEO News That Matters", 588.04],
      [
        "BBC Home | Breaking News, World News, US News, Sports, Business, Innovation, Climate, Culture, Travel, Video & Audio",
        1086.38,
      ],
      ["SEO Agents — AI-Powered SEO Audits & Tools | WebStore Pro", 567.29],
      ["The Moz Blog: Expert SEO & Inbound Marketing Advice - Moz", 551.36],
    ];
    for (const [title, px] of measured) {
      const est = estimatePixelWidth(title);
      assert.ok(Math.abs(est - px) / px <= 0.05, `"${title}" estimated ${est}px, measured ${px}px`);
    }
  });

  it("matches measured widths at 14px (description size) by scaling", () => {
    // 14px/20px = 0.700 exactly on the measured corpus (see #74).
    assert.ok(Math.abs(estimatePixelWidth("Example Domain", 14) - 106.6) / 106.6 <= 0.05);
    assert.ok(
      Math.abs(estimatePixelWidth("Search engine optimization - Wikipedia", 14) - 242.01) / 242.01 <= 0.05,
    );
  });

  it("no longer underestimates the long title the old table called a pass", () => {
    // The old 4-class table estimated GitHub's homepage title at 433px
    // ("pass"); headless Chrome measures 648px, past the 640px fail line.
    assert.ok(
      estimatePixelWidth("GitHub · Change is constant. GitHub keeps you ahead. · GitHub · GitHub") > 640,
    );
  });

  it("is monotonic in length for uniform text", () => {
    assert.ok(estimatePixelWidth("aaaaaaaaaa") > estimatePixelWidth("aaaaa"));
  });
});

describe("serp-preview title-width verdict", () => {
  const pageWithTitle = (title: string) =>
    `<!doctype html><html><head><title>${title}</title>` +
    `<meta name="description" content="Learn how to run a full technical SEO audit: check titles, meta descriptions, headings, links and images.">` +
    `</head><body><h1>Page</h1></body></html>`;

  it("passes a short title, warns near the line, fails past it", async (t) => {
    // "Example Domain" measures 152px in headless Chrome (pass),
    // the Search Engine Journal title 588px (warn band 581–640),
    // GitHub's homepage title 648px (fail). See #74.
    const cases: [string, string][] = [
      ["Example Domain", "pass"],
      ["Search Engine Journal - The AI Search & SEO News That Matters", "warn"],
      ["GitHub · Change is constant. GitHub keeps you ahead. · GitHub · GitHub", "fail"],
    ];
    for (const [title, expected] of cases) {
      const restore = installFetchStub({ [`${ORIGIN}/`]: { status: 200, body: pageWithTitle(title) } });
      t.after(restore);
      const result = await runSeoCheck("serp-preview", { url: `${ORIGIN}/` });
      assert.equal(checkStatus(result, "Title fits the desktop snippet (~600px)"), expected, title);
    }
  });
});

describe("collectSecurityHeaders", () => {
  it("reports every tracked header with its value or null", () => {
    const headers = new Headers({
      "strict-transport-security": "max-age=63072000",
      "x-content-type-options": "nosniff",
    });
    const found = collectSecurityHeaders(headers);
    assert.equal(found.length, SECURITY_HEADER_NAMES.length);
    const byName = new Map(found.map((h) => [h.name, h.value]));
    assert.equal(byName.get("strict-transport-security"), "max-age=63072000");
    assert.equal(byName.get("x-content-type-options"), "nosniff");
    assert.equal(byName.get("content-security-policy"), null);
  });
});
