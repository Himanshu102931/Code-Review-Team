# DESIGN.md — Code Review Team Thin Client (Phase 3)

## Aesthetic Polarity: Light-First Editorial Workbench
Fuse three deliberate visual references without AI-slop defaults:
- Oversized condensed display masthead + warm paper-and-forest palette + clean hairline rules.
- Direct above-the-fold single-line repo URL input with high-contrast CTA button.
- Crisp monospace utility bar with `/` keyboard-shortcut search, bracketed micro-controls (`[ 1.4s · 2 CALLS ]`, `[ FULL REPORT ]`), and a color-coded vertical **file/module spine strip** for navigating analyzed files.

## Exact Color Tokens (CSS Variables)
- `--bg-canvas`: `#F6F2E9` (warm editorial cream paper)
- `--bg-surface`: `#FFFDF8` (clean elevated card / sheet)
- `--bg-subtle`: `#EDE7D9` (input fill / inactive chip / code gutter)
- `--border`: `#D8D1C2` (1px crisp hairline divider)
- `--ink-primary`: `#1D1B18` (espresso black body text)
- `--ink-brand`: `#14452F` (deep forest green display masthead & primary button)
- `--ink-muted`: `#635E54` (quiet metadata, WCAG AA+ on cream)
- `--accent-perf`: `#B45309` (amber — Big-O / latency warnings)
- `--accent-bug`: `#B91C1C` (crimson — bugs / security / `-` diff lines)
- `--accent-ok`: `#0F6A46` (emerald — verified / clean / `+` diff lines)
- `--accent-focus`: `#1D4ED8` (strictly for the single focused file spine / active ring — never decorative gradients)

## Typography
- **Display Masthead:** Bold condensed uppercase grotesk (e.g., `Anton` or `Barlow Condensed` 800, tight tracking `-0.02em`) strictly for the brand header (`REVIEW TEAM` / app title).
- **UI Body:** Clean grotesk (`Plus Jakarta Sans` or `DM Sans`, weights 400/500/600).
- **Code, Diffs, Metrics & Micro-Controls:** `JetBrains Mono` with `font-variant-numeric: tabular-nums`.

## Layout Skeleton (Single Thin Client Screen — Zero Analysis Logic in UI)
1. **Top Utility Bar:** Brand mark (left) · compact pill mode selector (`Auto`, `Overview`, `Bugs`, `Security`, `Big-O`) + `/` search jump (center) · `API Key` popover & optional `Dark` token toggle (right).
2. **Hero / Input Band (collapses smoothly after first scan):** Condensed display wordmark + direct Repo URL / ZIP drop bar (`https://github.com/owner/repo` + `Analyze →`). Real telemetry pills (`FILES`, `LANGUAGES`, `LATENCY`, `CACHE`) appear **only after a real scan completes**.
3. **Working Workbench (after scan):**
   - **Live SSE Pipeline Rail:** Compact horizontal/stacked status strip streaming backend steps (`CLONING` → `AST + GITLEAKS` → `STATIC CHECKS` → `AGENT REVIEW`).
   - **File/Module Spine Strip:** Flat color-coded vertical bars keyed by issue severity/category — click to open that file's exact cited lines and findings.
   - **Finding Cards & Q&A Panel:** Ranked by severity with clickable `file:line` citation badges, exact Big-O (`What / Where / How`), and copyable unified diffs (`+` / `-`). Right slide-out inspector shows exact syntax-highlighted lines from the backend.
   - **Footer Telemetry Strip:** Bracketed mono readout (`[ LATENCY: 1.4s · TTFT: 0.4s · CALLS: 2 · TOKENS: 4,210 · CACHE: MISS ]`).

## Motion
- Tight, mechanical transitions only (`150ms–220ms`, `opacity`/`transform`). Shared `layoutId` pill transition for mode tabs. Subtle pulse on the active SSE pipeline step. Zero bouncy springs or staggered fade-in spam.

## Hard Bans
- No purple/indigo/blue glow gradients or dark neon haze.
- No small `"✨ AI-Powered"` / `"Beta"` pill badge above headlines.
- No two fonts mixed inside a single headline.
- No empty `-` placeholder stat cards or fake demo numbers.
- No redundant helper sentences explaining obvious inputs.