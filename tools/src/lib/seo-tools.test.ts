/**
 * Tests for the pure helpers in ./seo-tools.ts: URL normalisation, the
 * private-IP SSRF guard, robots.txt parsing helpers and link collection,
 * plus input validation of the `runSeoCheck` dispatcher.
 *
 * These tests never touch the network except `assertSafeUrl`'s DNS lookup
 * for a public hostname (example.com), which the guard ignores when DNS
 * fails, so they stay green offline too.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  assertSafeUrl,
  collectLinks,
  isPrivateIp,
  normalizeUrl,
  runSeoCheck,
  SEO_TOOL_IDS,
} from "./seo-tools";
import { LINKS_HTML, ORIGIN } from "./fixtures";

describe("normalizeUrl", () => {
  it("adds https:// when the scheme is missing", () => {
    assert.equal(normalizeUrl("example.com"), "https://example.com/");
    assert.equal(normalizeUrl("example.com/path?q=1"), "https://example.com/path?q=1");
  });

  it("keeps an explicit http:// scheme", () => {
    assert.equal(normalizeUrl("http://example.com"), "http://example.com/");
  });

  it("trims surrounding whitespace", () => {
    assert.equal(normalizeUrl("  https://example.com/page  "), "https://example.com/page");
  });

  it("returns null for empty or unparseable input", () => {
    assert.equal(normalizeUrl(""), null);
    assert.equal(normalizeUrl("   "), null);
    assert.equal(normalizeUrl("::::"), null);
    assert.equal(normalizeUrl("not a url"), null);
  });

  it("lowercases the scheme and host", () => {
    assert.equal(normalizeUrl("HTTPS://EXAMPLE.COM/Path"), "https://example.com/Path");
  });
});

describe("isPrivateIp — IPv4", () => {
  const cases: [string, boolean][] = [
    ["10.0.0.1", true], // RFC 1918
    ["10.255.255.255", true],
    ["172.16.0.1", true], // RFC 1918
    ["172.31.255.255", true],
    ["172.32.0.1", false], // just outside 172.16/12
    ["192.168.1.1", true], // RFC 1918
    ["192.168.0.1", true],
    ["127.0.0.1", true], // loopback
    ["127.53.1.2", true],
    ["0.0.0.0", true], // "this host"
    ["169.254.1.1", true], // link-local
    ["169.253.1.1", false],
    ["100.64.0.1", true], // CGNAT shared space
    ["100.127.255.255", true],
    ["100.128.0.1", false],
    ["192.0.0.1", true], // 192.0.0.0/24
    ["192.0.2.1", true], // TEST-NET-1
    ["198.18.0.1", true], // benchmarking
    ["198.19.255.255", true],
    ["198.51.100.1", true], // TEST-NET-2
    ["203.0.113.5", true], // TEST-NET-3
    ["224.0.0.1", true], // multicast
    ["240.0.0.1", true], // reserved
    ["8.8.8.8", false],
    ["1.1.1.1", false],
    ["93.184.216.34", false], // example.com
  ];
  for (const [ip, expected] of cases) {
    it(`${ip} -> ${expected}`, () => {
      assert.equal(isPrivateIp(ip), expected);
    });
  }
});

describe("isPrivateIp — IPv6 and unparseable input", () => {
  const cases: [string, boolean][] = [
    ["::1", true], // loopback
    ["::", true], // unspecified
    ["fe80::1", true], // link-local
    ["fe9f::1", true],
    ["febf::1", true],
    ["fc00::1", true], // unique local
    ["fd12:3456::1", true],
    ["ff02::1", true], // multicast
    ["2001:db8::1", true], // documentation
    ["::ffff:10.0.0.1", true], // IPv4-mapped private
    ["::ffff:8.8.8.8", false], // IPv4-mapped public
    ["2001:4860:4860::8888", false], // Google public DNS
    ["2606:4700:4700::1111", false], // Cloudflare public DNS
    ["not-an-ip", true], // unparseable input is treated as unsafe
    ["", true],
  ];
  for (const [ip, expected] of cases) {
    it(`${ip || "(empty)"} -> ${expected}`, () => {
      assert.equal(isPrivateIp(ip), expected);
    });
  }
});

describe("assertSafeUrl — SSRF guard", () => {
  it("rejects localhost and local suffixes", async () => {
    assert.match((await assertSafeUrl(new URL("http://localhost/"))) ?? "", /Local and internal/);
    assert.match((await assertSafeUrl(new URL("http://app.localhost/"))) ?? "", /Local and internal/);
    assert.match((await assertSafeUrl(new URL("http://printer.lan/"))) ?? "", /Local and internal/);
    assert.match((await assertSafeUrl(new URL("http://intranet.home/"))) ?? "", /Local and internal/);
  });

  it("rejects private, loopback and reserved literal IPs", async () => {
    assert.match((await assertSafeUrl(new URL("http://127.0.0.1/"))) ?? "", /Private, loopback/);
    assert.match((await assertSafeUrl(new URL("http://10.0.0.5/"))) ?? "", /Private, loopback/);
    assert.match((await assertSafeUrl(new URL("http://192.168.0.1/"))) ?? "", /Private, loopback/);
    assert.match((await assertSafeUrl(new URL("http://[::1]/"))) ?? "", /Private, loopback/);
    assert.match((await assertSafeUrl(new URL("http://[fe80::1]/"))) ?? "", /Private, loopback/);
  });

  it("rejects non-http(s) schemes", async () => {
    assert.match((await assertSafeUrl(new URL("ftp://example.com/"))) ?? "", /Only http/);
    assert.match((await assertSafeUrl(new URL("file:///etc/passwd"))) ?? "", /Only http/);
  });

  it("allows a public literal IP", async () => {
    assert.equal(await assertSafeUrl(new URL("http://8.8.8.8/")), null);
  });

  it("allows a public hostname", async () => {
    assert.equal(await assertSafeUrl(new URL("https://example.com/")), null);
  });
});

describe("collectLinks", () => {
  it("classifies internal vs external, strips www, lowercases rel", () => {
    const links = collectLinks(LINKS_HTML, `${ORIGIN}/`);
    assert.equal(links.length, 7);
    const internal = links.filter((l) => l.internal);
    const external = links.filter((l) => !l.internal);
    assert.equal(internal.length, 4);
    assert.equal(external.length, 3);
    assert.deepEqual(
      internal.map((l) => l.href),
      [`${ORIGIN}/about`, `${ORIGIN}/services`, `${ORIGIN}/blog`, `${ORIGIN}/contact`],
    );
    assert.deepEqual(
      external.map((l) => l.domain),
      ["example.org", "moz.com", "example.org"],
    );
    assert.equal(external[2].rel, "nofollow");
    assert.equal(external[0].rel, "");
    assert.equal(external[0].anchor, "Example A");
  });

  it("skips fragments, mailto/tel/javascript and malformed hrefs", () => {
    const html = `<a href="#top">Top</a>
      <a href="mailto:a@example.com">Mail</a>
      <a href="tel:+123">Call</a>
      <a href="javascript:void(0)">JS</a>
      <a>No href</a>
      <a href="https://example.com/ok">OK</a>`;
    const links = collectLinks(html, `${ORIGIN}/`);
    assert.deepEqual(
      links.map((l) => l.href),
      [`${ORIGIN}/ok`],
    );
  });

  it("marks image-only links as having no anchor text", () => {
    const html = `<a href="https://example.org/"><img src="/x.png" alt="X"></a>`;
    const links = collectLinks(html, `${ORIGIN}/`);
    assert.equal(links.length, 1);
    assert.equal(links[0].anchor, "(no anchor text)");
  });

  it("resolves relative hrefs against the final URL", () => {
    const html = `<a href="sibling">Sibling</a><a href="../up">Up</a>`;
    const links = collectLinks(html, `${ORIGIN}/dir/page`);
    assert.deepEqual(
      links.map((l) => l.href),
      [`${ORIGIN}/dir/sibling`, `${ORIGIN}/up`],
    );
  });
});

describe("SEO_TOOL_IDS", () => {
  it("lists all 14 analyzers", () => {
    assert.equal(SEO_TOOL_IDS.length, 14);
    assert.deepEqual([...SEO_TOOL_IDS].sort(), [
      "ai-readiness",
      "backlinks",
      "brief",
      "competitor",
      "images",
      "internal",
      "keyword-traffic",
      "local",
      "metatags",
      "onpage",
      "robots",
      "schema",
      "sitemap",
      "technical",
    ]);
  });
});

describe("runSeoCheck — input validation (no fetch)", () => {
  it("returns an error for an invalid URL without fetching", async () => {
    const result = await runSeoCheck("technical", { url: "not a url" });
    assert.equal(result.score, 0);
    assert.match(result.error ?? "", /doesn't look like a valid URL/);
    assert.equal(result.checks.length, 0);
  });

  it("returns an error for a missing brief keyword", async () => {
    const result = await runSeoCheck("brief", { keyword: "   " });
    assert.match(result.error ?? "", /Enter a keyword/);
  });

  it("returns an error for a missing keyword-traffic keyword", async () => {
    const result = await runSeoCheck("keyword-traffic", { keyword: "   " });
    assert.match(result.error ?? "", /Enter a keyword to check traffic demand/);
  });

  it("returns an error for an invalid competitor URL", async () => {
    const result = await runSeoCheck("competitor", { url: `${ORIGIN}/`, url2: "not a url" });
    assert.match(result.error ?? "", /competitor URL doesn't look valid/);
  });
});
