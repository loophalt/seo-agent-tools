import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { runSeoCheck } from "./seo-tools";
import { installFetchStub } from "./fixtures";

// A public literal skips DNS safety lookups; all HTTP requests are still stubbed.
const ORIGIN = "https://8.8.8.8";
const pageUrl = `${ORIGIN}/en/`;
const valid = [
  { lang: "x-default", href: `${ORIGIN}/` },
  { lang: "en", href: pageUrl },
  { lang: "fr-FR", href: `${ORIGIN}/fr/` },
];
const labels = [
  "Hreflang annotations present", "x-default declared", "Language codes valid",
  "No duplicate languages", "Self-referencing alternate", "Absolute URLs",
  "Reciprocal return tags",
];
// Alternate pages that declare the full set back, so reciprocity passes
// unless a test deliberately breaks it (#255).
const reciprocalBody = valid.map(e => `<link rel="alternate" hreflang="${e.lang}" href="${e.href}">`).join("\n");
const reciprocalRoutes = {
  [`${ORIGIN}/`]: { status: 200, body: reciprocalBody },
  [`${ORIGIN}/fr/`]: { status: 200, body: reciprocalBody },
  [`${ORIGIN}/other/`]: { status: 200, body: reciprocalBody },
};
type Entry = { lang: string; href: string };

describe("hreflang analyzer check bands", () => {
  // Weights are 2,1,2,1,2,1,2 (total 11). A warning earns half its weight.
  const cases: { name: string; entries: Entry[]; score: number; changed?: number; status?: string }[] = [
    { name: "complete valid set", entries: valid, score: 100 },
    { name: "missing x-default", entries: valid.slice(1), score: 95, changed: 1, status: "warn" },
    { name: "case-insensitive duplicate language", entries: [...valid, { lang: "EN", href: `${ORIGIN}/other/` }], score: 91, changed: 3, status: "fail" },
    { name: "missing self-reference", entries: valid.map(e => e.lang === "en" ? { ...e, href: `${ORIGIN}/other/` } : e), score: 82, changed: 4, status: "fail" },
    // Keep the self-reference absolute to isolate the relative-URL check.
    { name: "relative alternate URL", entries: valid.map(e => e.lang === "fr-FR" ? { ...e, href: "/fr/" } : e), score: 91, changed: 5, status: "fail" },
    { name: "malformed language code", entries: valid.map(e => e.lang === "fr-FR" ? { ...e, lang: "en_US" } : e), score: 82, changed: 2, status: "fail" },
  ];

  for (const fixture of cases) {
    it(fixture.name, async (t) => {
      const body = fixture.entries.map(e => `<link rel="alternate" hreflang="${e.lang}" href="${e.href}">`).join("\n");
      t.after(installFetchStub({ ...reciprocalRoutes, [pageUrl]: { status: 200, body } }));
      const result = await runSeoCheck("hreflang", { url: pageUrl });
      assert.equal(result.error, undefined);
      assert.equal(result.tool, "hreflang");
      assert.equal(result.score, fixture.score);
      assert.deepEqual(result.checks.map(c => [c.label, c.status]), labels.map((label, i) => [label, i === fixture.changed ? fixture.status : "pass"]));
      assert.deepEqual(result.items?.map(item => [item.label, item.value]), fixture.entries.map(e => [e.lang.toLowerCase(), e.href]));
    });
  }

  it("warns with score 50 and no dependent checks when annotations are absent", async (t) => {
    t.after(installFetchStub({ [pageUrl]: { status: 200, body: '<link rel="canonical" href="https://example.com/en/">' } }));
    const result = await runSeoCheck("hreflang", { url: pageUrl });
    assert.equal(result.error, undefined);
    assert.equal(result.score, 50); // presence: 1 earned out of weight 2
    assert.deepEqual(result.checks.map(c => [c.label, c.status]), [[labels[0], "warn"]]);
    assert.deepEqual(result.items, []);
  });

  for (const reordered of [false, true]) it(`reads HTTP Link headers with ${reordered ? "hreflang" : "rel"} first`, async (t) => {
    const link = valid.map(e => reordered
      ? `<${e.href}>; hreflang="${e.lang}"; title="A, B"; rel="alternate"`
      : `<${e.href}>; rel="alternate"; hreflang="${e.lang}"`).join(", ");
    t.after(installFetchStub({ ...reciprocalRoutes, [pageUrl]: { status: 200, body: "<html></html>", headers: { link } } }));
    const result = await runSeoCheck("hreflang", { url: pageUrl });
    assert.equal(result.error, undefined);
    assert.equal(result.score, 100);
    assert.deepEqual(result.checks.map(c => [c.label, c.status]), labels.map(label => [label, "pass"]));
    assert.deepEqual(result.items?.map(item => [item.label, item.value]), valid.map(e => [e.lang.toLowerCase(), e.href]));
  });

  it("accepts token parameters and relation lists without treating quoted text as parameters", async (t) => {
    const link = valid.map(e => `<${e.href}>; title="A, B; rel=preload"; hreflang=${e.lang}; REL="alternate canonical"`).join(", ");
    t.after(installFetchStub({ ...reciprocalRoutes, [pageUrl]: { status: 200, body: "", headers: { link } } }));
    const result = await runSeoCheck("hreflang", { url: pageUrl });
    assert.equal(result.error, undefined);
    assert.equal(result.score, 100);
    assert.deepEqual(result.items?.map(item => item.label), ["x-default", "en", "fr-fr"]);
  });
});

describe("hreflang link parsing (#254)", () => {
  const run = async (body: string) => {
    const restore = installFetchStub({ ...reciprocalRoutes, [pageUrl]: { status: 200, body } });
    try {
      return await runSeoCheck("hreflang", { url: pageUrl });
    } finally {
      restore();
    }
  };
  const present = (result: { checks: { label: string; status: string; detail: string }[] }) =>
    result.checks.find((c) => c.label === "Hreflang annotations present");

  it("ignores a commented-out or <template> hreflang set", async () => {
    for (const body of [
      `<!-- <link rel="alternate" hreflang="fr" href="${ORIGIN}/fr/"> -->`,
      `<template><link rel="alternate" hreflang="fr" href="${ORIGIN}/fr/"></template>`,
    ]) {
      assert.equal(present(await run(body))?.status, "warn", body);
    }
  });

  it("does not read data-hreflang / data-href as hreflang / href", async () => {
    const result = await run(`<link rel="alternate" data-hreflang="fr" data-href="${ORIGIN}/fr/">`);
    assert.equal(present(result)?.status, "warn");
    const mixed = await run(`<link rel="alternate" data-hreflang="de" hreflang="en" data-href="${ORIGIN}/de/" href="${pageUrl}">`);
    assert.match(present(mixed)?.detail ?? "", /^1 hreflang alternate\(s\)/);
    assert.equal(mixed.checks.find((c) => c.label === "Self-referencing alternate")?.status, "pass");
  });

  it("reads unquoted attributes and a rel with other tokens", async () => {
    const body = [
      `<link rel=alternate hreflang=x-default href=${ORIGIN}/>`,
      `<link rel=alternate hreflang=en href=${pageUrl}>`,
      `<LINK REL="Alternate Prefetch" HREFLANG='fr-FR' HREF='${ORIGIN}/fr/'>`,
    ].join("\n");
    const result = await run(body);
    assert.equal(result.score, 100);
    assert.match(present(result)?.detail ?? "", /^3 hreflang alternate\(s\)/);
  });
});

describe("hreflang reciprocity (#255)", () => {
  const body = reciprocalBody;
  const reciprocal = (result: { checks: { label: string; status: string; detail: string }[] }) =>
    result.checks.find((c) => c.label === "Reciprocal return tags");

  it("fails a one-way set, naming the alternate that does not link back", async (t) => {
    t.after(installFetchStub({
      ...reciprocalRoutes,
      [pageUrl]: { status: 200, body },
      // The FR page declares no hreflang at all — the classic one-way set.
      [`${ORIGIN}/fr/`]: { status: 200, body: "<html><head><title>FR</title></head><body>Bonjour.</body></html>" },
    }));
    const result = await runSeoCheck("hreflang", { url: pageUrl });
    assert.equal(reciprocal(result)?.status, "fail");
    assert.match(reciprocal(result)?.detail ?? "", /fr-fr https:\/\/8\.8\.8\.8\/fr\/ \(no return hreflang to this page\)/);
    assert.equal(result.items?.find((i) => i.label === "fr-fr")?.status, "fail");
    assert.equal(result.items?.find((i) => i.label === "en")?.status, "pass");
    assert.equal(result.score, 82); // everything else passes: 9 of 11 weight
  });

  it("fails an alternate that cannot be fetched, naming the HTTP status", async (t) => {
    const routes: Record<string, { status: number; body: string }> = { ...reciprocalRoutes, [pageUrl]: { status: 200, body } };
    delete routes[`${ORIGIN}/fr/`]; // stub answers 404
    t.after(installFetchStub(routes));
    const result = await runSeoCheck("hreflang", { url: pageUrl });
    assert.equal(reciprocal(result)?.status, "fail");
    assert.match(reciprocal(result)?.detail ?? "", /fr-fr https:\/\/8\.8\.8\.8\/fr\/ \(HTTP 404\)/);
  });

  it("accepts a return tag from the Link header, trailing slash aside", async (t) => {
    t.after(installFetchStub({
      ...reciprocalRoutes,
      [pageUrl]: { status: 200, body },
      [`${ORIGIN}/fr/`]: {
        status: 200,
        body: "<html></html>",
        headers: { link: `<${ORIGIN}/en>; rel="alternate"; hreflang="en"` },
      },
    }));
    const result = await runSeoCheck("hreflang", { url: pageUrl });
    assert.equal(reciprocal(result)?.status, "pass");
    assert.equal(result.score, 100);
  });

  it("fails a return tag that claims the wrong language for this page", async (t) => {
    t.after(installFetchStub({
      ...reciprocalRoutes,
      [pageUrl]: { status: 200, body },
      [`${ORIGIN}/fr/`]: {
        status: 200,
        body: `<link rel="alternate" hreflang="de" href="${pageUrl}">`,
      },
    }));
    const result = await runSeoCheck("hreflang", { url: pageUrl });
    assert.equal(reciprocal(result)?.status, "fail");
    assert.match(reciprocal(result)?.detail ?? "", /fr-fr .*no return hreflang/);
  });

  it("caps the alternate fetches and marks unchecked alternates unverified", async (t) => {
    const langs = ["en-GB", "en-US", "fr", "de", "es", "it", "pt", "nl", "sv", "da", "fi", "pl"];
    const entries = [
      { lang: "x-default", href: `${ORIGIN}/` },
      { lang: "en", href: pageUrl },
      ...langs.map((lang, i) => ({ lang, href: `${ORIGIN}/l${i}/` })),
    ];
    const routes: Record<string, { status: number; body: string }> = {
      [pageUrl]: {
        status: 200,
        body: entries.map(e => `<link rel="alternate" hreflang="${e.lang}" href="${e.href}">`).join("\n"),
      },
      [`${ORIGIN}/`]: { status: 200, body },
    };
    // Only the first 9 locale alternates (plus x-default = 10 fetches) are
    // served; l9–l11 would 404, so a pass proves they were never fetched.
    for (let i = 0; i < 9; i++) routes[`${ORIGIN}/l${i}/`] = { status: 200, body };
    t.after(installFetchStub(routes));
    const result = await runSeoCheck("hreflang", { url: pageUrl });
    assert.equal(reciprocal(result)?.status, "pass");
    assert.match(reciprocal(result)?.detail ?? "", /10 of 13, capped at 10/);
    assert.equal(result.items?.find((i) => i.label === "fi")?.status, "warn");
    assert.equal(result.items?.find((i) => i.label === "fr")?.status, "pass");
  });
});
