# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Keyword Traffic Checker (fixes #6, 2026-12-05): the 14th tool's page
  and analyzer now live in `tools/src/` — `keyword-traffic-checker/page.tsx`
  plus a `keyword-traffic` analyzer in `seo-tools.ts` (keyword length /
  shape / intent from the Keyword Research Agent's signal words, and live
  ranking-signal checks against an optional page URL). No search-volume
  figures are reported: this repo has no keyword-volume API, and the
  original Frinjo volume-data source was not ported.
- Competitor-study wave 2 (2026-11-30): the Images checker now
  fetches the actual image files (up to 12 unique srcs) — broken
  images (HTTP ≥ 400 / unreachable) and file weight (>200 KB) are
  scored, instead of trusting the markup alone. BotView's site
  overview now detects duplicate titles and meta descriptions
  across the sampled pages (check_page returns the parsed title /
  description it used to discard; overview aggregates and reports
  the duplicates).
- Competitor-study wave 4 (2026-12-01): BotView's site overview now
  detects orphan pages — sampled pages with no inbound internal
  links from any other sampled page (PageParser collects anchor
  hrefs; check_page returns same-host link targets).
- Competitor-study wave 3 (2026-12-01): the Technical checker now
  validates the canonical TARGET (fetches it when it is not
  self-referencing; broken or noindexed targets fail) and counts
  HTML-declared resource requests (scripts + stylesheets + images)
  as a first-paint weight proxy.
- Competitor-study wave (2026-11-30, vs Lighthouse / SiteOne / SEOnaut):
  a new **Hreflang Checker** (18 analyzers total — alternates, x-default,
  code validity, duplicates, self-reference); the AI crawler lists in
  the engine and BotView are current again (retired Claude-Web out,
  OAI-SearchBot / Claude-SearchBot / Meta-ExternalAgent in) and the AI
  Readiness checker now scores **search bots separately from training
  bots**; the Technical checker reads the **X-Robots-Tag header**; the
  Schema checker validates nested requirements (Product offer price +
  currency, FAQ answers, breadcrumb items).
- Four new checker tools in the engine (17 analyzers total): Heading
  Structure Checker, Readability Checker (Flesch + grade level), SERP
  Preview Checker (title/description pixel width) and Security Headers
  Checker — each with unit tests for its pure helpers (2026-11-30).
- Two new full-format skills: `programmatic-seo` (pilot-then-scale page
  generation) and `ecommerce-seo` (money pages, facet traps, dead
  products, feeds) — the suite is now 10 skills, all passing the format
  validator (2026-11-30).

### Fixed
- `skills/.expected-incomplete` still listed schema-gaps after its
  expansion merged, which failed the skill-format validator on main;
  the list is now empty (2026-11-30).
- BotView counted text chunks inside a single `<h1>` as multiple headings,
  falsely flagging pages whose heading text is split across nested markup.
  `PageParser` now counts `<h1>` elements (2026-11-30).
- Nested `<h1>` before the previous one closes, an empty unclosed `<h1>`
  at end-of-file, and words split across inline markup ("Hel<b>lo</b>")
  are now counted/joined correctly in `PageParser`.
- The sitemap check now says `fetch failed (HTTP …)` when the fetch
  fails, instead of the same "missing/empty" as a genuinely empty sitemap.
- README sample-audit score corrected to 100/100; the ai-visibility skill
  no longer says BotView counts H1 text nodes (2026-11-30).
- Re-ran the frinjo.me sample audit with the fix: 100/100 (was 94/100);
  `examples/sample-audit-report.md` updated from the real re-run
  (2026-11-30).

### Added
- CI now runs the BotView Python unit tests (`tools/test_botview_overview.py`,
  10 tests) on every push and PR (#58) (2026-11-30).
- Test suite for the 18 analyzers in `tools/src/lib/seo-tools.ts`:
  123 tests, all passing (#34) (2026-11-30).
- Sample BotView audit report at `examples/sample-audit-report.md`,
  showing the findings format (#30) (2026-11-30).
- `package.json` and `tsconfig.json` under `tools/`, so the tools can be
  installed and type-checked standalone (#26) (2026-11-30).
- Issue and pull-request templates under `.github/` (#25) (2026-11-30).
- CI workflow (`.github/workflows/ci.yml`): BotView smoke test plus a
  guarded typecheck/test pass (#22) (2026-11-30).
- GitHub Pages site at `docs/index.html` (2026-11-30).
- Merged the former `seo-agent-kit` repository into `seo-agent-tools`: 8 agent
  skills at the time (now 10), the BotView Python auditor, and `CONTRIBUTING` + `CODE_OF_CONDUCT`
  (2026-11-30).
- Live tools source code: 13 checkers at the time (now 18 analyzers) across `lib`, the API route, the runner,
  and pages (2026-11-26).
- Agent suite (`agents/SKILL.md`) and the MIT license (2026-11-26).
- Initial project README (2026-11-26).

### Changed
- Five skills expanded into full step-by-step workflows: brand-mentions
  (#24), technical-audit (#29), ai-visibility (#31), llms-txt (#32), and
  gsc-regex (#33) (2026-11-30).
- `AI_CRAWLERS` in `tools/src/lib/seo-tools.ts` expanded from 4 to the
  10 bots BotView checks: OAI-SearchBot, ChatGPT-User, Claude-SearchBot,
  PerplexityBot, GPTBot, ClaudeBot, Google-Extended, CCBot, Bytespider,
  and Meta-ExternalAgent (#27) (2026-11-30). Claude-Web was retired by
  Anthropic and is not in the list (see Added above).

### Fixed
- Robots.txt parser verified against RFC 9309 and the gaps found were
  fixed (#23) (2026-11-30).

[Unreleased]: https://github.com/rootsiemen/seo-agent-tools/commits/main