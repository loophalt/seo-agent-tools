import { NextRequest, NextResponse } from "next/server";
import { runSeoCheck, SEO_TOOL_IDS, type SeoToolId } from "@/lib/seo-tools";
import { clientIp, createRateLimiter } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// Simple in-memory throttle: max 30 checks per client IP per minute (per
// instance). The key comes from clientIp(), which never trusts a raw
// client-supplied X-Forwarded-For (see lib/rate-limit.ts, issue #258), and
// the limiter evicts expired keys so its map stays bounded.
const limiter = createRateLimiter({ windowMs: 60_000, maxHits: 30 });

export async function GET(req: NextRequest) {
  if (limiter.check(clientIp(req.headers))) {
    return NextResponse.json(
      { error: "Too many checks from this network — please wait a minute and try again." },
      { status: 429 },
    );
  }
  const sp = req.nextUrl.searchParams;
  const tool = (sp.get("tool") ?? "") as SeoToolId;
  if (!SEO_TOOL_IDS.includes(tool)) {
    return NextResponse.json(
      { error: `Unknown tool. Use ?tool= one of: ${SEO_TOOL_IDS.join(", ")}.` },
      { status: 400 },
    );
  }
  const url = sp.get("url") ?? "";
  const url2 = sp.get("url2") ?? "";
  const keyword = sp.get("keyword") ?? "";
  if (tool !== "brief" && tool !== "keyword-traffic" && !url) {
    return NextResponse.json({ error: "Missing ?url= parameter." }, { status: 400 });
  }
  try {
    const result = await runSeoCheck(tool, { url, url2, keyword });
    return NextResponse.json(result, {
      status: result.error ? 422 : 200,
      headers: { "Cache-Control": "no-store" },
    });
  } catch {
    return NextResponse.json(
      { error: "The check failed unexpectedly. Please try again." },
      { status: 500 },
    );
  }
}
