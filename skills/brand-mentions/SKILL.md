# Brand Mentions & AI Citations

AI answers are assembled from what the web says about you — and most of it isn't your website. If your brand exists only on its own domain, models have nothing third-party to cite, and they cite whoever else shows up. This skill builds that footprint deliberately.

## Preconditions

Before running this skill, confirm:

1. A domain you control exists (`https://[domain]`) and is the canonical home for the brand.
2. The brand name is decided and will be written as `Name (domain)` everywhere (see Step 2).
3. You have accounts you can edit on LinkedIn, Crunchbase, Medium, Quora, and YouTube (Tier-1), plus the niche directories relevant to the site (Tier-2). If you do not control these accounts, stop — this skill requires profile edits, not just advice.
4. The brand's niche is known (e.g. attorneys, local services, products) so the right Tier-2 directories can be selected.

## How to run this skill (numbered steps)

Execute in order. Do not skip a step; each step's evidence feeds the next.

### Step 1 — Audit the baseline (expect zero)

Search the open web for your brand name and domain, exactly as an AI would encounter them:

1. Search `"BrandName"` alone.
2. Search `"branddomain.com"` alone.
3. Search brand + niche (`"BrandName reviews"`).
4. Record: how many third-party mentions exist at all, and **name collisions** (real case: "Frinjo" collides with FriendJo/FriendMe apps; the attorney directory's domain is drowned out by a similarly-named `.com`).

**Evidence to capture:** a list of each search query run, the number of third-party results found for each, and any name collisions observed. A verified baseline of "≈zero third-party footprint" is the normal starting point, not an embarrassment.

### Step 2 — The naming rule

**Always write "Name (domain)" together** — in profiles, posts, author bios, video descriptions, everywhere: `USA Attorneys (usaattorneys.company)`. This teaches both humans and models that the name and the domain are the same entity, and disambiguates you from collisions.

**Evidence to capture:** the exact `Name (domain)` string you will use, confirmed consistent across every profile edited in this run.

### Step 3 — Tier-1 profiles (do these first)

One afternoon, in this order. Keep name, description, logo, and links identical across all of them.

1. **LinkedIn company page** — the profile AI models weight heavily for "is this a real business".
2. **Crunchbase** — free basic profile; entity data feeds multiple AI pipelines.
3. **Medium publication/account** — 1–2 genuinely useful articles in your niche (not ads), each linking the brand naturally.
4. **Quora** — answer real questions in your niche with substance; brand in the credential line, link only where it truly helps.
5. **YouTube channel description + every video description** — if you publish video at all, this is free, indexed brand text.

**Evidence to capture:** for each profile edited, the profile URL and the `Name (domain)` string used.

### Profile copy structure (fill once, reuse everywhere)

```
[Name] ([domain]) is a [one-line what-it-is] for [audience].
It provides [2–3 concrete things], covering [scope/coverage].
[One verifiable fact: listing count, coverage, founding context.]
Website: https://[domain]
```

### Step 4 — Tier-2 (niche-specific)

Wherever your niche verifies credibility: for attorneys — Avvo/Justia/FindLaw-style directories; for local services — Yelp, Bing Places, industry associations; for products — Product Hunt, AlternativeTo, app directories. Ten accurate niche listings beat a hundred generic ones.

**Evidence to capture:** each niche directory URL created or claimed, and the `Name (domain)` string used on it.

### Step 5 — Earn mentions, don't plant spam

1. Answer questions (Quora/Reddit/forums) with the data your site uniquely has — directories and original guides are quotable assets.
2. Publish the artifact others cite: benchmark posts, fee tables, survey summaries (see the [content-clusters skill](../content-clusters/SKILL.md)).
3. Re-check the baseline monthly: new third-party mentions, new collisions, whether "Name (domain)" is being picked up verbatim.

**Evidence to capture:** each answer/post URL where the brand is mentioned, and the date of the monthly baseline re-check.

## What this is not

Not link buying, not fake reviews, not comment spam. The footprint has to survive a human reading it — because increasingly, a human (or a model judging like one) does.

## Output format (return exactly this)

```
## Brand Mentions & AI Citations — Skill Run
### Baseline
- Queries run: "BrandName", "branddomain.com", "BrandName reviews"
- Third-party mentions found: N
- Name collisions observed: <list or "none">
### Name (domain) used
- <exact string, e.g. USA Attorneys (usaattorneys.company)>
### Tier-1 profiles edited
- LinkedIn: <url> — Name (domain): <string>
- Crunchbase: <url> — Name (domain): <string>
- Medium: <url> — Name (domain): <string>
- Quora: <url> — Name (domain): <string>
- YouTube: <url> — Name (domain): <string>
### Tier-2 niche directories
- <url> — Name (domain): <string>
### Earned mentions
- <url of answer/post citing the brand>
### Next baseline re-check due
- <date one month from today>
```
