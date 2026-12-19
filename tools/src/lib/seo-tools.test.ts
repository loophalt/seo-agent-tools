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
import http from "node:http";
import { gzipSync } from "node:zlib";
import {
  assertSafeUrl,
  createPinnedLookup,
  decodeBodyBytes,
  fetchSafe,
  requestPinnedAddress,
  resolveSafeUrl,
  collectHeadings,
  collectImages,
  collectLinks,
  extractMetaDescription,
  findBrokenFragmentLinks,
  isPrivateIp,
  normalizeUrl,
  runAnalyzer,
  runSeoCheck,
  SEO_TOOL_IDS,
  SeoFetchError,
} from "./seo-tools";
import { GOOD_HTML, installFetchStub, LINKS_HTML, makeFetchResult, ORIGIN, type StubRoute } from "./fixtures";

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

  it("refuses a URL with a username or password (#218)", () => {
    assert.equal(normalizeUrl("https://user:secret@example.com/"), null);
    assert.equal(normalizeUrl("user:secret@example.com"), null);
    assert.equal(normalizeUrl("https://user@example.com/"), null);
    assert.equal(normalizeUrl("https://:secret@example.com/"), null);
    assert.equal(normalizeUrl("https://example.com/@team/page"), "https://example.com/@team/page");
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
    ["::ffff:7f00:1", true], // IPv4-mapped loopback (hex form)
    ["::ffff:8.8.8.8", false], // IPv4-mapped public
    ["::127.0.0.1", true], // IPv4-compatible loopback
    ["::7f00:1", true], // IPv4-compatible loopback (hex form)
    ["::10.0.0.1", true], // IPv4-compatible private
    ["64:ff9b::7f00:1", true], // NAT64 embedded loopback
    ["64:ff9b::10.0.0.1", true], // NAT64 embedded private
    ["64:ff9b::8.8.8.8", false], // NAT64 embedded public
    ["64:ff9b:1::1", true], // NAT64 local-use
    ["2002:7f00:0001::", true], // 6to4 embedding 127.0.0.1 (#220)
    ["2002:0a00:0001::1", true], // 6to4 embedding 10.0.0.1
    ["2002:0808:0808::1", true], // 6to4 is special-use even for a public embedded IPv4
    ["2001::1", true], // Teredo 2001::/32
    ["2001:0000:4136:e378:8000:63bf:3fff:fdd2", true], // Teredo, fully expanded
    ["fec0::1", true], // site-local fec0::/10 (deprecated)
    ["feff::1", true], // top of fec0::/10
    ["100::1", true], // discard-only 100::/64
    ["0100::dead:beef", true], // discard-only, explicit leading zero
    ["2001:2::1", true], // benchmarking 2001:2::/48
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
    assert.match((await assertSafeUrl(new URL("http://[::127.0.0.1]/"))) ?? "", /Private, loopback/);
    assert.match((await assertSafeUrl(new URL("http://[64:ff9b::7f00:1]/"))) ?? "", /Private, loopback/);
    assert.match((await assertSafeUrl(new URL("http://[fe80::1]/"))) ?? "", /Private, loopback/);
    assert.match((await assertSafeUrl(new URL("http://[2002:7f00:1::]/"))) ?? "", /Private, loopback/);
    assert.match((await assertSafeUrl(new URL("http://[fec0::1]/"))) ?? "", /Private, loopback/);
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

describe("DNS-rebinding pinning (#217)", () => {
  const PROXY_KEYS = [
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
  ];
  /** Run with exactly these proxy env vars set (the rest cleared), then restore. */
  const withProxyEnv = async (vars: Record<string, string>, fn: () => Promise<void>) => {
    const saved = PROXY_KEYS.map((k) => [k, process.env[k]] as const);
    for (const k of PROXY_KEYS) delete process.env[k];
    Object.assign(process.env, vars);
    try {
      await fn();
    } finally {
      for (const [k, v] of saved) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  };

  it("resolveSafeUrl returns the validated address for a public literal IP, none for a private one", async () => {
    const ok = await resolveSafeUrl(new URL("http://8.8.8.8/"));
    assert.equal(ok.error, null);
    assert.deepEqual(ok.addresses, [{ address: "8.8.8.8", family: 4 }]);
    const blocked = await resolveSafeUrl(new URL("http://169.254.169.254/latest/meta-data/"));
    assert.match(blocked.error ?? "", /Private, loopback/);
    assert.deepEqual(blocked.addresses, []);
  });

  it("rejects credential URLs instead of silently dropping the credentials", async () => {
    const res = await resolveSafeUrl(new URL("https://user:secret@example.com/"));
    assert.match(res.error ?? "", /username or password/);
    assert.deepEqual(res.addresses, []);
  });

  it("the pinned lookup only ever answers with the validated address", async () => {
    const lookup = createPinnedLookup({ address: "93.184.216.34", family: 4 });
    // Whatever a rebinding DNS server would answer on a second resolution
    // is never consulted: every lookup, for any hostname, in both modes,
    // returns the one address that passed the guard.
    for (let i = 0; i < 3; i++) {
      const single = await new Promise((resolve, reject) =>
        lookup("rebind.example", {}, (err, address, family) =>
          err ? reject(err) : resolve([address, family]),
        ),
      );
      assert.deepEqual(single, ["93.184.216.34", 4]);
      const all = await new Promise((resolve, reject) =>
        lookup("rebind.example", { all: true }, (err, addresses) =>
          err ? reject(err) : resolve(addresses),
        ),
      );
      assert.deepEqual(all, [{ address: "93.184.216.34", family: 4 }]);
    }
  });

  it("connects to the pinned address while Host still names the site, and undoes gzip", async (t) => {
    let seenHost = "";
    const server = http.createServer((req, res) => {
      seenHost = req.headers.host ?? "";
      res.writeHead(200, { "content-type": "text/html", "content-encoding": "gzip" });
      res.end(gzipSync("<title>pinned</title>"));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(() => server.close());
    const { port } = server.address() as { port: number };
    // example.com does not resolve to 127.0.0.1: only the pin can get
    // this request to the local server, and the Host header must still
    // carry the site's name (as TLS SNI does on https).
    await withProxyEnv({}, async () => {
      const res = await requestPinnedAddress(
        new URL(`http://example.com:${port}/page`),
        [{ address: "127.0.0.1", family: 4 }],
        { "User-Agent": "test" },
      );
      assert.equal(res.status, 200);
      assert.equal(seenHost, `example.com:${port}`);
      const chunks: Uint8Array[] = [];
      for await (const chunk of res.body ?? []) chunks.push(chunk);
      assert.equal(Buffer.concat(chunks).toString(), "<title>pinned</title>");
    });
  });

  it("through an env proxy, http requests carry the pinned IP and the site's Host", async (t) => {
    let seenUrl = "";
    let seenHost = "";
    const proxy = http.createServer((req, res) => {
      seenUrl = req.url ?? "";
      seenHost = req.headers.host ?? "";
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<title>via proxy</title>");
    });
    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    t.after(() => proxy.close());
    const { port } = proxy.address() as { port: number };
    await withProxyEnv({ http_proxy: `http://127.0.0.1:${port}` }, async () => {
      const res = await requestPinnedAddress(
        new URL("http://example.com:8080/page"),
        [{ address: "93.184.216.34", family: 4 }],
        { "User-Agent": "test" },
      );
      assert.equal(res.status, 200);
      const chunks: Uint8Array[] = [];
      for await (const chunk of res.body ?? []) chunks.push(chunk);
      assert.equal(Buffer.concat(chunks).toString(), "<title>via proxy</title>");
    });
    // The proxy is told the validated address, never asked to resolve
    // the hostname itself; Host still names the site.
    assert.equal(seenUrl, "http://93.184.216.34:8080/page");
    assert.equal(seenHost, "example.com:8080");
  });

  it("through an env proxy, https CONNECTs to the pinned IP, not the hostname", async (t) => {
    let connectLine = "";
    const proxy = http.createServer();
    proxy.on("connect", (req, socket) => {
      connectLine = `CONNECT ${req.url}`;
      socket.end("HTTP/1.1 200 Connection Established\r\n\r\n");
      socket.destroy();
    });
    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    t.after(() => proxy.close());
    const { port } = proxy.address() as { port: number };
    await withProxyEnv({ https_proxy: `http://127.0.0.1:${port}` }, async () => {
      // The tunnel is torn down before TLS, so the request itself fails;
      // what matters is the authority the proxy was asked to connect to.
      await assert.rejects(
        requestPinnedAddress(
          new URL("https://example.com/page"),
          [{ address: "93.184.216.34", family: 4 }],
          { "User-Agent": "test" },
        ),
      );
    });
    assert.equal(connectLine, "CONNECT 93.184.216.34:443");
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

  it("names image, aria-labelled and titled links instead of '(no anchor text)' (#244)", () => {
    const html = `<a href="/pricing"><img src="p.png" alt="Pricing plans"></a>
      <a href="/about" aria-label="About us"><svg viewBox="0 0 1 1"><path d="M0 0"/></svg></a>
      <a href="/help" title="Help centre"><i class="icon-help"></i></a>
      <a href="/team" aria-label="Team page"><img src="t.png" alt="Our team"></a>
      <a href="/docs" aria-label="Docs link">Documentation</a>
      <a href="/both"><img src="a.png" alt="First"><img src="b.png" alt=""><img src="c.png" alt="Second"></a>
      <a href="/empty"><img src="e.png" alt=""></a>
      <a href="/blank" aria-label="  "></a>`;
    assert.deepEqual(
      collectLinks(html, `${ORIGIN}/`).map((l) => l.anchor),
      ["Pricing plans", "About us", "Help centre", "Our team", "Documentation", "First Second", "(no anchor text)", "(no anchor text)"],
    );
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

  it("uses an image-only link's alt as its anchor text, and marks it empty without one (#244)", () => {
    const html = `<a href="https://example.org/"><img src="/x.png" alt="X"></a><a href="https://example.org/y"><img src="/y.png"></a>`;
    const links = collectLinks(html, `${ORIGIN}/`);
    assert.equal(links.length, 2);
    assert.equal(links[0].anchor, "X");
    assert.equal(links[1].anchor, "(no anchor text)");
  });

  it("keeps a link when a quoted attribute value contains >", () => {
    const doubleQuoted = collectLinks(
      `<a title="a > b" href="/inside">Inside</a>`,
      `${ORIGIN}/`,
    );
    assert.deepEqual(
      doubleQuoted.map((l) => l.href),
      [`${ORIGIN}/inside`],
    );
    const singleQuoted = collectLinks(
      `<a title='a > b' href='/inside'>Inside</a>`,
      `${ORIGIN}/`,
    );
    assert.deepEqual(
      singleQuoted.map((l) => l.href),
      [`${ORIGIN}/inside`],
    );
  });

  it("resolves relative hrefs against the final URL", () => {
    const html = `<a href="sibling">Sibling</a><a href="../up">Up</a>`;
    const links = collectLinks(html, `${ORIGIN}/dir/page`);
    assert.deepEqual(
      links.map((l) => l.href),
      [`${ORIGIN}/dir/sibling`, `${ORIGIN}/up`],
    );
  });

  it("reports dead in-page anchors whose id/name target is missing (#246)", () => {
    const html = `<a href="#pricing">Pricing</a><a href="#faq">FAQ</a><a href="#pricing">Again</a>
      <section id="features"></section><a href="#features">Features</a>`;
    assert.deepEqual(findBrokenFragmentLinks(html, `${ORIGIN}/`), ["#pricing", "#faq"]);
  });

  it("accepts id and legacy name targets, bare # and #top (#246)", () => {
    const html = `<a href="#">Top</a><a href="#top">Back to top</a><a href="#team">Team</a>
      <a href="#legacy">Legacy</a><h2 id="team">Team</h2><a name="legacy">Old anchor</a>`;
    assert.deepEqual(findBrokenFragmentLinks(html, `${ORIGIN}/`), []);
  });

  it("does not count a commented-out or templated id as a target (#246)", () => {
    const html = `<a href="#pricing">Pricing</a><a href="#faq">FAQ</a>
      <!-- <section id="pricing"></section> --><template><section id="faq"></section></template>`;
    assert.deepEqual(findBrokenFragmentLinks(html, `${ORIGIN}/`), ["#pricing", "#faq"]);
  });

  it("decodes percent-escaped fragments and checks same-page URLs only (#246)", () => {
    const html = `<a href="#my%20section">Mine</a><a href="/other#missing">Other page</a>
      <a href="${ORIGIN}/guide#alsomissing">Same page, dead</a><section id="my section"></section>`;
    assert.deepEqual(findBrokenFragmentLinks(html, `${ORIGIN}/guide`), ["#alsomissing"]);
  });

  it("does not read data-href/data-rel as href/rel", () => {
    const html = `<a data-href="https://example.org/" data-rel="nofollow" href="/real">Real</a>`;
    const links = collectLinks(html, `${ORIGIN}/`);
    assert.equal(links.length, 1);
    assert.equal(links[0].href, `${ORIGIN}/real`);
    assert.equal(links[0].internal, true);
    assert.equal(links[0].rel, "");
  });
  it("treats www/apex and http/https forms of the site as internal (#245)", () => {
    const html = `<a href="https://www.example.com/pricing">Pricing</a>
      <a href="http://example.com/about">About</a>
      <a href="http://www.example.com./team">Team</a>
      <a href="/relative">Relative</a>`;
    const links = collectLinks(html, "https://example.com/");
    assert.deepEqual(
      links.map((l) => l.internal),
      [true, true, true, true],
    );
    // And the mirror image: a www page linking to the apex.
    const fromWww = collectLinks(
      `<a href="https://example.com/pricing">Pricing</a>`,
      "https://www.example.com/",
    );
    assert.equal(fromWww[0].internal, true);
  });

  it("still treats other subdomains, ports and domains as external (#245)", () => {
    const html = `<a href="https://blog.example.com/post">Blog</a>
      <a href="https://www.blog.example.com/post">Blog www</a>
      <a href="https://example.com:8443/admin">Admin</a>
      <a href="https://example.org/">Other</a>
      <a href="https://notexample.com/">Lookalike</a>
      <a href="https://example.com.evil.org/">Suffix</a>`;
    const links = collectLinks(html, "https://example.com/");
    assert.deepEqual(
      links.map((l) => l.internal),
      [false, false, false, false, false, false],
    );
  });

});

describe("collectImages — srcset and <picture>", () => {
  it("counts a <picture> WebP <source> as modern format", () => {
    const html = `<picture>
      <source type="image/webp" srcset="/hero.webp">
      <img src="/hero.jpg" alt="Hero" width="800" height="450">
    </picture>`;
    const images = collectImages(html, `${ORIGIN}/`);
    assert.equal(images.length, 1);
    assert.equal(images[0].format, "webp");
    assert.equal(images[0].src, `${ORIGIN}/hero.jpg`);
    assert.equal(images[0].alt, "Hero");
    assert.equal(images[0].hasDims, true);
  });

  it("counts an AVIF <source type> even without a file extension", () => {
    const html = `<picture><source type="image/avif" srcset="/hero">
      <img src="/hero.png" alt="Hero"></picture>`;
    assert.equal(collectImages(html, `${ORIGIN}/`)[0].format, "avif");
  });

  it("preserves CDN transforms when selecting the largest width", () => {
    const large = "/w_1200,h_900,c_fill/hero.jpg";
    const html = `<img srcset="/w_800,h_600,c_fill/hero.jpg 800w,${large} 1200w">`;
    const [image] = collectImages(html, ORIGIN);
    assert.equal(image.src, ORIGIN + large);
    assert.equal(image.format, "jpg");
  });

  it("keeps the comma and payload of a data URI", () => {
    const uri = "data:image/png;base64,AAAA";
    assert.equal(collectImages(`<img srcset="${uri} 2x, /small.png 1x">`, ORIGIN)[0].src, uri);
  });

  it("keeps descriptorless picture candidates in order", () => {
    const html = `<picture><source srcset="/w_400,h_300/a.jpg, /b.webp"><img></picture>`;
    const [image] = collectImages(html, ORIGIN);
    assert.equal(image.src, ORIGIN + "/w_400,h_300/a.jpg");
    assert.equal(image.format, "webp");
  });

  it("uses the largest srcset candidate when <img> has no src", () => {
    const html = `<img srcset="/hero-400.webp 400w, /hero-800.webp 800w" alt="Hero">`;
    const images = collectImages(html, `${ORIGIN}/page`);
    assert.equal(images.length, 1);
    assert.equal(images[0].src, `${ORIGIN}/hero-800.webp`);
    assert.notEqual(images[0].src, `${ORIGIN}/page`);
    assert.equal(images[0].format, "webp");
  });

  it("never resolves an empty src to the page URL", () => {
    const images = collectImages(`<img alt="No source">`, `${ORIGIN}/page`);
    assert.equal(images.length, 1);
    assert.equal(images[0].src, "");
    assert.equal(images[0].format, "unknown");
  });

  it("does not let data-src shadow src or data-alt count as alt", () => {
    const [image] = collectImages(
      `<img data-src="/lazy.jpg" src="/real.jpg" data-alt="tracking">`,
      `${ORIGIN}/`,
    );
    assert.equal(image.src, `${ORIGIN}/real.jpg`);
    assert.equal(image.alt, null);
  });

  it("still falls back to data-src when there is no src", () => {
    const [image] = collectImages(`<img data-src="/lazy.jpg" alt="Lazy">`, `${ORIGIN}/`);
    assert.equal(image.src, `${ORIGIN}/lazy.jpg`);
    assert.equal(image.alt, "Lazy");
  });

  it("entity-decodes attribute values like a browser (src, href, meta content)", () => {
    const [image] = collectImages(
      `<img src="/i.jpg?w=100&amp;h=50" alt="Fish &amp; Chips">`,
      `${ORIGIN}/`,
    );
    assert.equal(image.src, `${ORIGIN}/i.jpg?w=100&h=50`);
    assert.equal(image.alt, "Fish & Chips");

    const [link] = collectLinks(
      `<a href="/search?a=1&amp;b=2">Search</a>`,
      `${ORIGIN}/`,
    );
    assert.equal(link.href, `${ORIGIN}/search?a=1&b=2`);

    assert.equal(
      extractMetaDescription(
        `<meta name="description" content="Tom &amp; Jerry &quot;cartoon&quot; &#8212; classics">`,
      ),
      `Tom & Jerry "cartoon" — classics`,
    );
  });

  it("decodes entities in a single pass, never double-decoding", () => {
    const [image] = collectImages(
      `<img src="/a.jpg?x=&amp;lt;" alt="a &amp;lt; b">`,
      `${ORIGIN}/`,
    );
    assert.equal(image.src, `${ORIGIN}/a.jpg?x=&lt;`);
    assert.equal(image.alt, "a &lt; b");
  });

  it("keeps plain <img src> behaviour unchanged and in order", () => {
    const html = `<img src="/a.jpg" alt="A"><picture>
      <source srcset="/b.avif"><img src="/b.jpg" alt="B"></picture>
      <img src="/c.png" alt="C" loading="lazy">`;
    const images = collectImages(html, `${ORIGIN}/`);
    assert.deepEqual(images.map((i) => i.src), [`${ORIGIN}/a.jpg`, `${ORIGIN}/b.jpg`, `${ORIGIN}/c.png`]);
    assert.deepEqual(images.map((i) => i.format), ["jpg", "avif", "png"]);
    assert.equal(images[2].lazy, true);
  });
});

describe("quoted > inside attribute values", () => {
  it("keeps image src, format and dimensions after a quoted >", () => {
    const [doubleQuoted] = collectImages(
      `<img alt="2 > 1" src="/a.webp" width="10" height="10">`,
      `${ORIGIN}/`,
    );
    assert.equal(doubleQuoted.src, `${ORIGIN}/a.webp`);
    assert.equal(doubleQuoted.alt, "2 > 1");
    assert.equal(doubleQuoted.format, "webp");
    assert.equal(doubleQuoted.hasDims, true);

    const [singleQuoted] = collectImages(
      `<img alt='2 > 1' src='/a.webp' width='10' height='10'>`,
      `${ORIGIN}/`,
    );
    assert.equal(singleQuoted.src, `${ORIGIN}/a.webp`);
    assert.equal(singleQuoted.alt, "2 > 1");
    assert.equal(singleQuoted.format, "webp");
    assert.equal(singleQuoted.hasDims, true);
  });

  it("keeps meta and heading scans intact after a quoted >", () => {
    assert.equal(
      extractMetaDescription(`<meta content="2 > 1 reasons" name="description">`),
      "2 > 1 reasons",
    );
    assert.deepEqual(collectHeadings(`<h1 title="a > b">Hello</h1>`), [
      { level: 1, text: "Hello" },
    ]);
  });
});

describe("custom elements are not real tags (#221)", () => {
  it("does not read a meta description from <meta-x>", () => {
    assert.equal(
      extractMetaDescription(`<meta-x name="description" content="hi">`),
      null,
    );
    assert.equal(
      extractMetaDescription(`<meta name="description" content="hi">`),
      "hi",
    );
  });

  it("does not collect <img-foo> as an image or <source-x> as a picture source", () => {
    assert.deepEqual(collectImages(`<img-foo src="/x.jpg" alt="x">`, `${ORIGIN}/`), []);
    const [image] = collectImages(
      `<picture><source-x type="image/webp" srcset="/x.webp"><img src="/x.jpg" alt="x"></picture>`,
      `${ORIGIN}/`,
    );
    assert.equal(image.format, "jpg");
  });

  it("does not collect <h1-x> as a heading", () => {
    assert.deepEqual(collectHeadings(`<h1-x>Custom</h1-x><h1>Real</h1>`), [
      { level: 1, text: "Real" },
    ]);
  });

  it("does not collect <a-x> as a link", () => {
    const links = collectLinks(
      `<a-x href="/custom">Custom</a-x><a href="/real">Real</a>`,
      `${ORIGIN}/`,
    );
    assert.deepEqual(links.map((l) => l.href), [`${ORIGIN}/real`]);
  });
});

describe("SEO_TOOL_IDS", () => {
  it("lists all 19 analyzers", () => {
    assert.equal(SEO_TOOL_IDS.length, 19);
    assert.deepEqual([...SEO_TOOL_IDS].sort(), [
      "ai-readiness",
      "backlinks",
      "brief",
      "competitor",
      "headings",
      "hreflang",
      "images",
      "internal",
      "keyword-traffic",
      "local",
      "metatags",
      "onpage",
      "readability",
      "robots",
      "schema",
      "security-headers",
      "serp-preview",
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

  it("returns an error for an invalid competitor URL", async () => {
    const result = await runSeoCheck("competitor", { url: `${ORIGIN}/`, url2: "not a url" });
    assert.match(result.error ?? "", /competitor URL doesn't look valid/);
  });

  it("rejects credentials in the URL with a clear error and never echoes the password (#218)", async (t) => {
    let fetched = 0;
    const original = globalThis.fetch;
    globalThis.fetch = (async () => {
      fetched++;
      return new Response("<html></html>");
    }) as typeof fetch;
    t.after(() => {
      globalThis.fetch = original;
    });
    for (const [tool, input] of [
      ["technical", { url: "https://user:secret@example.com/" }],
      ["metatags", { url: "user:secret@example.com/page" }],
      ["brief", { keyword: "seo audit", url: "https://user:secret@example.com/" }],
    ] as const) {
      const result = await runSeoCheck(tool, input);
      assert.match(result.error ?? "", /Remove the username and password/, tool);
      assert.doesNotMatch(JSON.stringify(result), /secret|user:/, tool);
    }
    const technical = await runSeoCheck("technical", { url: "https://user:secret@example.com/path" });
    assert.equal(technical.url, "https://example.com/path");
    assert.equal(fetched, 0);
  });

  it("rejects credentials in the competitor URL without echoing them (#218)", async () => {
    const page = makeFetchResult("<html><head><title>T</title></head><body></body></html>");
    const result = await runAnalyzer("competitor", page, { url: `${ORIGIN}/`, url2: "https://user:secret@example.org/" });
    assert.match(result.error ?? "", /^Competitor URL: Remove the username and password/);
    assert.doesNotMatch(JSON.stringify(result), /secret/);
  });
});

describe("non-rendered markup in images and links", () => {
  const base = "https://example.com/";

  it("collectImages skips <img> inside <template>, comments and <noscript>", () => {
    const html =
      `<template><img src="/t.png"></template><!-- <img src="/c.png"> -->` +
      `<noscript><img src="/n.png"></noscript><img src="/real.png" alt="r">`;
    assert.deepEqual(
      collectImages(html, base).map((i) => i.src),
      ["https://example.com/real.png"],
    );
  });

  it("collectLinks skips <a> inside <template> and comments", () => {
    const html =
      `<template><a href="/t">t</a></template><!-- <a href="/c">c</a> -->` +
      `<svg><a href="/s"><text>s</text></a></svg><a href="/real">r</a>`;
    assert.deepEqual(
      collectLinks(html, base).map((l) => l.href),
      ["https://example.com/real"],
    );
  });
});

describe("fetchSafe redirect limit (#219)", () => {
  /** /hop-0 -> /hop-1 -> ... -> /hop-<hops> (200): `hops` redirects in all. */
  function redirectChain(hops: number): Record<string, StubRoute> {
    const routes: Record<string, StubRoute> = {};
    for (let i = 0; i < hops; i++) {
      routes[`${ORIGIN}/hop-${i}`] = { status: 302, body: "", headers: { location: `/hop-${i + 1}` } };
    }
    routes[`${ORIGIN}/hop-${hops}`] = { status: 200, body: GOOD_HTML };
    return routes;
  }

  it("follows a chain of exactly 5 redirects to the page", async (t) => {
    const restore = installFetchStub(redirectChain(5));
    t.after(restore);
    const page = await fetchSafe(`${ORIGIN}/hop-0`);
    assert.equal(page.status, 200);
    assert.equal(page.redirects, 5);
    assert.equal(page.finalUrl, `${ORIGIN}/hop-5`);
    assert.match(page.body, /SEO Audit Checklist/);
  });

  it("throws SeoFetchError on the 6th redirect instead of returning the 3xx stub", async (t) => {
    const restore = installFetchStub(redirectChain(6));
    t.after(restore);
    await assert.rejects(fetchSafe(`${ORIGIN}/hop-0`), (err: unknown) => {
      assert.ok(err instanceof SeoFetchError);
      assert.match(err.message, /Too many redirects/);
      return true;
    });
  });

  it("surfaces the chain as a runSeoCheck error, not a scored stub page", async (t) => {
    const restore = installFetchStub(redirectChain(6));
    t.after(restore);
    const result = await runSeoCheck("technical", { url: `${ORIGIN}/hop-0` });
    assert.match(result.error ?? "", /Too many redirects/);
    assert.equal(result.score, 0);
    assert.equal(result.checks.length, 0);
  });

  it("leaves a direct 200 page unaffected", async (t) => {
    const restore = installFetchStub({ [`${ORIGIN}/`]: { status: 200, body: GOOD_HTML } });
    t.after(restore);
    const page = await fetchSafe(`${ORIGIN}/`);
    assert.equal(page.status, 200);
    assert.equal(page.redirects, 0);
    assert.match(page.body, /SEO Audit Checklist/);
  });
});

describe("decodeBodyBytes — declared charsets (#216)", () => {
  // "Café — déjà vu" in windows-1252 bytes (é = e9, — = 97, à = e0).
  const cafe1252 = Uint8Array.from([
    0x43, 0x61, 0x66, 0xe9, 0x20, 0x97, 0x20, 0x64, 0xe9, 0x6a, 0xe0, 0x20, 0x76, 0x75,
  ]);
  const ascii = (text: string) => Uint8Array.from([...text].map((c) => c.charCodeAt(0)));
  const concat = (...parts: Uint8Array[]) =>
    Uint8Array.from(parts.flatMap((part) => [...part]));

  it("decodes with the Content-Type charset instead of assuming UTF-8", () => {
    assert.equal(
      decodeBodyBytes(cafe1252, "text/html; charset=windows-1252"),
      "Café — déjà vu",
    );
    assert.equal(
      decodeBodyBytes(cafe1252, 'text/html; charset="windows-1252"'),
      "Café — déjà vu",
    );
    // iso-8859-1 is windows-1252 in browsers: 93/94 are smart quotes.
    assert.equal(
      decodeBodyBytes(Uint8Array.from([0x93, ...ascii("quoted"), 0x94]), "text/html; charset=iso-8859-1"),
      "“quoted”",
    );
  });

  it("decodes Shift_JIS declared in the header", () => {
    // こんにちは in Shift_JIS.
    const bytes = Uint8Array.from([0x82, 0xb1, 0x82, 0xf1, 0x82, 0xc9, 0x82, 0xbf, 0x82, 0xcd]);
    assert.equal(decodeBodyBytes(bytes, "text/html; charset=Shift_JIS"), "こんにちは");
  });

  it("falls back to <meta charset> and http-equiv when the header has none", () => {
    assert.equal(
      decodeBodyBytes(concat(ascii('<meta charset="windows-1252">'), cafe1252), "text/html"),
      '<meta charset="windows-1252">Café — déjà vu',
    );
    assert.equal(
      decodeBodyBytes(
        concat(ascii('<meta http-equiv="Content-Type" content="text/html; charset=windows-1252">'), cafe1252),
        null,
      ),
      '<meta http-equiv="Content-Type" content="text/html; charset=windows-1252">Café — déjà vu',
    );
  });

  it("lets the header win over <meta>, and skips unknown labels", () => {
    const html = concat(ascii('<meta charset="utf-8">'), cafe1252);
    assert.match(decodeBodyBytes(html, "text/html; charset=windows-1252"), /Café — déjà vu$/);
    // A bogus header charset does not block a valid <meta charset>.
    const meta1252 = concat(ascii('<meta charset="windows-1252">'), cafe1252);
    assert.match(decodeBodyBytes(meta1252, "text/html; charset=bogus-charset"), /Café — déjà vu$/);
    assert.equal(decodeBodyBytes(ascii("plain"), "text/html; charset=bogus-charset"), "plain");
  });

  it("ignores a commented-out <meta charset> and reads a later real one", () => {
    const html = concat(
      ascii('<!-- <meta charset="utf-8"> --><meta charset="windows-1252">'),
      cafe1252,
    );
    assert.match(decodeBodyBytes(html, "text/html"), /Café — déjà vu$/);
  });

  it("honours a byte-order mark over the declared charset", () => {
    // "Hi" in UTF-16LE with BOM, mislabelled as UTF-8.
    const bytes = Uint8Array.from([0xff, 0xfe, 0x48, 0x00, 0x69, 0x00]);
    assert.equal(decodeBodyBytes(bytes, "text/html; charset=utf-8"), "Hi");
  });

  it("reads an XML declaration encoding (sitemaps)", () => {
    const xml = concat(ascii('<?xml version="1.0" encoding="windows-1252"?><loc>'), cafe1252);
    assert.match(decodeBodyBytes(xml, "application/xml"), /Café — déjà vu$/);
  });

  it("fetchSafe returns the page decoded with its declared charset", async (t) => {
    const body = concat(ascii("<html><head><title>"), cafe1252, ascii("</title></head></html>"));
    t.after(installFetchStub({
      [`${ORIGIN}/`]: { status: 200, body, headers: { "content-type": "text/html; charset=windows-1252" } },
      [`${ORIGIN}/meta`]: {
        status: 200,
        body: concat(ascii('<meta charset="windows-1252"><title>'), cafe1252, ascii("</title>")),
        headers: { "content-type": "text/html" },
      },
    }));
    const fromHeader = await fetchSafe(`${ORIGIN}/`);
    assert.match(fromHeader.body, /<title>Café — déjà vu<\/title>/);
    assert.doesNotMatch(fromHeader.body, /�/);
    const fromMeta = await fetchSafe(`${ORIGIN}/meta`);
    assert.match(fromMeta.body, /<title>Café — déjà vu<\/title>/);
  });
});
