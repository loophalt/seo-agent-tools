import SeoToolPage from "@/components/SeoToolPage";

export const metadata = {
  title: "Keyword Traffic Checker — Free Keyword Demand Check",
  description:
    "Free keyword traffic checker: enter a keyword to check its demand signals — buying intent, specificity and question form — plus live ranking signals on your existing page (title, headings, density, depth, schema). No invented search-volume figures.",
  keywords: ["keyword traffic checker", "keyword demand checker", "keyword research tool", "search volume checker", "keyword difficulty"],
  alternates: { canonical: "https://frinjo.me/keyword-traffic-checker" },
  openGraph: {
    images: [{ url: "/og-default.jpg", width: 1200, height: 630, alt: "WebStore Pro — Frinjo" }],
    title: "Keyword Traffic Checker | WebStore Pro",
    description: "Keyword demand and live ranking-signal checks before you commit to a topic.",
    url: "https://frinjo.me/keyword-traffic-checker",
    type: "website",
  },
};

export default async function Page({ searchParams }: { searchParams: Promise<{ url?: string }> }) {
  const { url } = await searchParams;
  return (
    <SeoToolPage
      initialUrl={url ?? ""}
      cfg={{
        slug: "keyword-traffic-checker",
        name: "Keyword Traffic Checker",
        tool: "keyword-traffic",
        mode: "brief",
        tagline: "Keyword demand and live ranking signals before you commit to a topic",
        intro:
          "Enter a target keyword and get its demand signals: buying intent, how specific (and winnable) the phrase is, and whether it is question-shaped for AI Overview citations. Add your existing page URL and the checker also runs the live ranking signals — keyword in the title, H1 and H2s, density, page depth and schema — so you can see whether that page can actually win the keyword.",
        checksTitle: "What does the Keyword Traffic Checker test?",
        checksSub: "Demand signals from the keyword itself, plus live ranking signals when you add a URL.",
        cards: [
          { title: "Buying intent (BOFU)", desc: "Checks for buying-intent words — cost, price, best, vs, near me, hire — so you know whether the keyword brings buyers or browsers before you build for it." },
          { title: "Untapped demand", desc: "Scores the phrase's specificity: longer, modified phrases face fewer strong competing pages, so they are winnable without big authority." },
          { title: "Live ranking signals (with URL)", desc: "Your page is fetched and checked for the keyword in its title, H1 and H2s, its density, its word count and its schema — the signals that decide whether it can rank." },
        ],
        faqs: [
          ["Does it show exact search volume?", "No — this tool reports demand signals, not a volume number. Exact monthly volume comes from a keyword-data provider, which is not bundled in this repo; the live Frinjo tool's volume data stays in the main Frinjo codebase. What you get here is honest: intent, specificity and the live ranking signals, with no invented figures."],
          ["What makes a keyword worth targeting?", "Buying intent plus specificity: a phrase people search when they are ready to buy, specific enough that the ranking pages are beatable. A broad single word usually needs authority you may not have yet; a 2–5 word phrase with a modifier (a place, a use case, a year) is the sweet spot."],
          ["Why does question form matter?", "AI Overviews answer question-shaped queries and cite the pages they quote. A keyword phrased as a question — or a matching FAQ section on your page — is how a smaller page gets cited."],
        ],
      }}
    />
  );
}
