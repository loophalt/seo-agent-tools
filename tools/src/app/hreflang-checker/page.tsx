import SeoToolPage from "@/components/SeoToolPage";

export const metadata = {
  title: "Hreflang Checker — Language & Region Alternates Audit",
  description:
    "Free hreflang checker: audit any URL for hreflang alternates — x-default, language-code validity, duplicates, self-reference and absolute URLs, from the HTML link tags and the HTTP Link header.",
  keywords: ["hreflang checker", "hreflang test", "hreflang audit", "x-default checker", "multilingual seo checker"],
  alternates: { canonical: "https://frinjo.me/hreflang-checker" },
  openGraph: {
    images: [{ url: "/og-default.jpg", width: 1200, height: 630, alt: "WebStore Pro — Frinjo" }],
    title: "Hreflang Checker | WebStore Pro",
    description: "Do the right language versions reach the right markets — alternates, x-default, code validity and self-reference, checked.",
    url: "https://frinjo.me/hreflang-checker",
    type: "website",
  },
};

export default async function Page({ searchParams }: { searchParams: Promise<{ url?: string }> }) {
  const { url } = await searchParams;
  return (
    <SeoToolPage
      initialUrl={url ?? ""}
      cfg={{
        slug: "hreflang-checker",
        name: "Hreflang Checker",
        tool: "hreflang",
        tagline: "The right language version for every market",
        intro:
          "Hreflang tells Google which language or regional version of a page to show each visitor — without it, the wrong version reaches the wrong market. This checker reads the live page's hreflang annotations, from the HTML link tags and the HTTP Link header, and scores the six things that decide whether Google trusts the set. A single-language site legitimately has no annotations, so absence is a warning, not a fail.",
        checksTitle: "What does the Hreflang Checker audit?",
        checksSub: "Six checks over the page's hreflang annotations — from the link tags and the Link header.",
        cards: [
          { title: "Alternates & x-default", desc: "Counts the declared hreflang alternates, then checks for an x-default fallback — the version users get when no language or region matches." },
          { title: "Codes & duplicates", desc: "Every value must be a valid ISO 639-1 language code with an optional ISO 3166-1 region (or x-default), and each language declared exactly once — Google ignores annotations it cannot parse." },
          { title: "Self-reference & absolute URLs", desc: "The page's own URL must be among the alternates, and every href must be fully qualified. A set that is not self-referencing and fully reciprocal gets discarded." },
        ],
        faqs: [
          ["My site is single-language — do I need hreflang?", "No. Absence is a warning, not a fail — a single-language site legitimately has no annotations. Hreflang matters when the same content serves multiple languages or regions; without it, Google picks the version for each market itself."],
          ["Why must the hreflang set be self-referencing?", "The page's own URL has to be listed among its alternates, and the set has to be fully reciprocal across versions. A set that is not self-referencing gets discarded by Google, so the annotations do nothing."],
          ["Where can hreflang annotations live?", "In HTML <link rel=\"alternate\" hreflang=\"…\"> tags, or in the HTTP Link response header. The checker reads both, so annotations declared either way are counted."],
        ],
      }}
    />
  );
}
