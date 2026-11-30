# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- BotView counted text chunks inside a single `<h1>` as multiple headings,
  falsely flagging pages whose heading text is split across nested markup.
  `PageParser` now counts `<h1>` elements (2026-11-30).
- Re-ran the frinjo.me sample audit with the fix: 100/100 (was 94/100);
  `examples/sample-audit-report.md` updated from the real re-run
  (2026-11-30).

### Added
- Keyword Traffic Checker, the missing 14th tool: page at
  `tools/src/app/keyword-traffic-checker/page.tsx` plus a `keyword-traffic`
  analyzer in `tools/src/lib/seo-tools.ts` (buying intent, specificity and
  question form, with live ranking signals when a URL is given). Reports
  demand signals only — no invented search-volume figures, since no volume
  provider ships in this repo (#6) (2026-11-30).
- Test suite for the 13 analyzers in `tools/src/lib/seo-tools.ts`:
  107 tests, all passing (#34) (2026-11-30).
- Sample BotView audit report at `examples/sample-audit-report.md`,
  showing the findings format (#30) (2026-11-30).
- `package.json` and `tsconfig.json` under `tools/`, so the tools can be
  installed and type-checked standalone (#26) (2026-11-30).
- Issue and pull-request templates under `.github/` (#25) (2026-11-30).
- CI workflow (`.github/workflows/ci.yml`): BotView smoke test plus a
  guarded typecheck/test pass (#22) (2026-11-30).
- GitHub Pages site at `docs/index.html` (2026-11-30).
- Merged the former `seo-agent-kit` repository into `seo-agent-tools`: 8 agent
  skills, the BotView Python auditor, and `CONTRIBUTING` + `CODE_OF_CONDUCT`
  (2026-11-30).
- Live tools source code: 13 checkers across `lib`, the API route, the runner,
  and pages (2026-11-26).
- Agent suite (`agents/SKILL.md`) and the MIT license (2026-11-26).
- Initial project README (2026-11-26).

### Changed
- Five skills expanded into full step-by-step workflows: brand-mentions
  (#24), technical-audit (#29), ai-visibility (#31), llms-txt (#32), and
  gsc-regex (#33) (2026-11-30).
- `AI_CRAWLERS` in `tools/src/lib/seo-tools.ts` expanded from 4 to the
  8 bots BotView checks: GPTBot, ChatGPT-User, ClaudeBot, Claude-Web,
  PerplexityBot, Google-Extended, CCBot, and Bytespider (#27)
  (2026-11-30).

### Fixed
- Robots.txt parser verified against RFC 9309 and the gaps found were
  fixed (#23) (2026-11-30).

[Unreleased]: https://github.com/rootsiemen/seo-agent-tools/commits/main