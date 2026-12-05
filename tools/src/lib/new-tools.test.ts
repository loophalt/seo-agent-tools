/**
 * Tests for the four analyzers added in the 2026-11-30 expansion:
 * headings, readability, serp-preview and security-headers. Only the pure
 * helpers are exercised here — the analyzers themselves are thin wrappers
 * over these helpers plus the shared fetch layer.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  collectHeadings,
  collectSecurityHeaders,
  countSyllables,
  countSyllablesEs,
  detectTextLanguage,
  estimatePixelWidth,
  extractMetaDescription,
  extractTitle,
  extractVisibleText,
  readabilityStats,
  SECURITY_HEADER_NAMES,
} from "./seo-tools";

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

describe("countSyllablesEs", () => {
  it("counts Spanish vowel groups, including diphthongs", () => {
    assert.equal(countSyllablesEs("hola"), 2);
    assert.equal(countSyllablesEs("casa"), 2);
    assert.equal(countSyllablesEs("español"), 3);
    assert.equal(countSyllablesEs("bueno"), 2);
    assert.equal(countSyllablesEs("gracias"), 2);
    assert.equal(countSyllablesEs("murciélago"), 4);
  });

  it("splits strong-vowel hiatus and accent-broken diphthongs", () => {
    assert.equal(countSyllablesEs("teatro"), 3);
    assert.equal(countSyllablesEs("poeta"), 3);
    assert.equal(countSyllablesEs("día"), 2);
    assert.equal(countSyllablesEs("país"), 2);
    assert.equal(countSyllablesEs("aéreo"), 4);
  });

  it("treats a trailing y and an intervocalic h as syllable boundaries", () => {
    assert.equal(countSyllablesEs("rey"), 1);
    assert.equal(countSyllablesEs("hoy"), 1);
    assert.equal(countSyllablesEs("prohibir"), 3);
    assert.equal(countSyllablesEs("ahora"), 3);
  });

  it("returns 0 for non-words", () => {
    assert.equal(countSyllablesEs("123"), 0);
    assert.equal(countSyllablesEs(""), 0);
  });
});

describe("detectTextLanguage", () => {
  it("reports plain prose as English", () => {
    assert.equal(detectTextLanguage("The cat sat on the mat. The dog ran to the park."), "en");
    assert.equal(detectTextLanguage(""), "en");
  });

  it("detects Spanish from ñ, inverted punctuation or accented words", () => {
    assert.equal(detectTextLanguage("Este niño come pan."), "es");
    assert.equal(detectTextLanguage("¿Cómo estás?"), "es");
    assert.equal(detectTextLanguage("El rápido zorro marrón salta sobre el perro perezoso."), "es");
  });

  it("detects non-Latin scripts as other", () => {
    assert.equal(detectTextLanguage("这是一个测试。这是另一个测试。"), "other");
    assert.equal(detectTextLanguage("هذا نص عربي للاختبار."), "other");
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

  it("uses the Spanish syllable counter for Spanish text", () => {
    const text = "El gato se sentó en la alfombra. La casa es grande y bonita.";
    const s = readabilityStats(text);
    assert.equal(s.language, "es");
    assert.equal(s.words, 13);
    assert.equal(s.sentences, 2);
    // The English counter undercounts this to 19 (sentó and grande lose a
    // syllable each to the silent-e rule and accent stripping).
    assert.equal(s.syllables, 21);
    assert.equal(s.flesch, 64);
  });

  it("flags non-Latin text instead of scoring it as English", () => {
    const s = readabilityStats("这是一个测试。这是另一个测试。");
    assert.equal(s.language, "other");
  });

  it("reports English for plain prose", () => {
    const s = readabilityStats("The cat sat on the mat. The dog ran to the park.");
    assert.equal(s.language, "en");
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
  it("counts narrow characters cheaper than wide ones", () => {
    assert.ok(estimatePixelWidth("iiii") < estimatePixelWidth("WWWW"));
    assert.ok(estimatePixelWidth("short") < estimatePixelWidth("a much longer title that will be truncated"));
  });

  it("is monotonic in length for uniform text", () => {
    assert.ok(estimatePixelWidth("aaaaaaaaaa") > estimatePixelWidth("aaaaa"));
  });

  // Measured 2026-12-01 in headless Chrome (20px Arial, sans-serif, layout
  // widths) for the #74 calibration — these are real values, not guesses.
  // The refit table must stay within 5% of Chrome on every title here.
  it("matches headless-Chrome 20px Arial widths within 5%", () => {
    const cases: Array<[string, number]> = [
      ["How to Start a Vegetable Garden for Beginners", 418],
      ["Best Wireless Headphones 2026 - Top 10 Picks & Reviews", 522],
      ["Cheap Flights from New York to London - Compare & Save 40%", 569],
      ["COVID-19: Symptoms, Treatment & Prevention | CDC Guidelines", 579],
      ["The 100 Best Movies of All Time, Ranked by Critics (2026)", 517],
      ["Buy Nike Air Max 270 Men's Running Shoes - Black/White, Size 10", 593],
      ["WWWWWWWWWW", 189],
      ["IIIIIIIIII", 56],
      ["mmmmmmmmmm", 167],
    ];
    for (const [title, measured] of cases) {
      const est = estimatePixelWidth(title);
      assert.ok(
        Math.abs(est - measured) <= Math.max(3, measured * 0.05),
        `${title}: estimated ${est}px, Chrome measured ${measured}px`,
      );
    }
  });

  it("matches Chrome on non-Latin titles within 5%", () => {
    const cases: Array<[string, number]> = [
      ["日本語のタイトル：初心者向けガイドとヒント", 420],
      ["Как приготовить борщ: классический рецепт с фото", 480],
      ["مراجعة أفضل الهواتف الذكية لعام 2026", 326],
    ];
    for (const [title, measured] of cases) {
      const est = estimatePixelWidth(title);
      assert.ok(
        Math.abs(est - measured) <= Math.max(3, measured * 0.05),
        `${title}: estimated ${est}px, Chrome measured ${measured}px`,
      );
    }
  });

  it("gives CJK characters the full em width", () => {
    assert.equal(estimatePixelWidth("日本語"), 60);
  });

  it("counts digits at the tabular 11.1px", () => {
    assert.equal(estimatePixelWidth("0123456789"), 111);
  });

  it("scales linearly with font size (descriptions render at 14px)", () => {
    const title = "How to Start a Vegetable Garden for Beginners";
    assert.equal(estimatePixelWidth(title, 14), Math.round(estimatePixelWidth(title) * 0.7));
    // A 120-char description measured 746px at 14px in Chrome.
    const desc =
      "Learn how to grow fresh vegetables at home with our beginner-friendly guide, tips, and step-by-step plans for any space.";
    const est14 = estimatePixelWidth(desc, 14);
    assert.ok(Math.abs(est14 - 746) <= 746 * 0.05, `description: estimated ${est14}px, Chrome measured 746px`);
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
