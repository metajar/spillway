---
name: Spillway Public Site & Documentation
description: Signal Track Schedule visual design system for the Spillway public product site and technical documentation hub.
colors:
  prussian-deep: "#091426"
  prussian-navy: "#102340"
  prussian-rail: "#173157"
  prussian-steel: "#234473"
  signal-ochre: "#f0b429"
  signal-ochre-hover: "#f7c64d"
  signal-ochre-soft: "#fef6df"
  signal-ochre-border: "#d89b12"
  signal-blue: "#18519c"
  signal-blue-hover: "#103b75"
  signal-blue-soft: "#eaf1fb"
  signal-blue-border: "#b6cdec"
  signal-drop: "#c82829"
  signal-drop-ink: "#961b1c"
  signal-drop-soft: "#fdecec"
  signal-drop-border: "#e7aaaa"
  signal-clean: "#157347"
  signal-clean-ink: "#0f5132"
  signal-clean-soft: "#e6f4ec"
  signal-clean-border: "#a3d5b9"
  schedule-ground: "#f8f9fa"
  plate-surface: "#ffffff"
  platform-slate: "#eef1f5"
  platform-deep: "#e2e7ee"
  ink-primary: "#0f1c2e"
  ink-secondary: "#2c3c52"
  ink-muted: "#46576e"
  ink-on-navy: "#f3f7fc"
  ink-on-navy-muted: "#afc2dc"
  rule-hairline: "#cfd7e2"
  rule-strong: "#9fb0c6"
typography:
  display:
    fontFamily: "\"Archivo\", -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "clamp(2.15rem, 3.6vw, 3.25rem)"
    fontWeight: 800
    lineHeight: 1.06
    letterSpacing: "-0.028em"
  docs-title:
    fontFamily: "\"Archivo\", -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "clamp(1.8rem, 2.8vw, 2.4rem)"
    fontWeight: 800
    lineHeight: 1.16
    letterSpacing: "-0.024em"
  headline:
    fontFamily: "\"Archivo\", -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "clamp(1.55rem, 2.5vw, 2.15rem)"
    fontWeight: 800
    lineHeight: 1.16
    letterSpacing: "-0.02em"
  title:
    fontFamily: "\"Archivo\", -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "1.06rem"
    fontWeight: 700
    lineHeight: 1.16
    letterSpacing: "-0.02em"
  lead:
    fontFamily: "\"Source Sans 3\", -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "1.125rem"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0em"
  body:
    fontFamily: "\"Source Sans 3\", -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "1.03125rem"
    fontWeight: 400
    lineHeight: 1.62
    letterSpacing: "0em"
  label:
    fontFamily: "\"Archivo\", -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "0.9rem"
    fontWeight: 700
    lineHeight: 1
    letterSpacing: "0em"
  mono:
    fontFamily: "\"Chivo Mono\", ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.84rem"
    fontWeight: 400
    lineHeight: 1.56
    letterSpacing: "0em"
    fontFeature: "\"tnum\" 1"
  stamp:
    fontFamily: "\"Chivo Mono\", ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.78rem"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0em"
    fontFeature: "\"tnum\" 1"
rounded:
  xs: "2px"
  sm: "4px"
  md: "6px"
spacing:
  2xs: "4px"
  xs: "8px"
  sm: "12px"
  md: "16px"
  lg: "24px"
  xl: "32px"
  2xl: "48px"
  3xl: "64px"
components:
  header-bar:
    backgroundColor: "{colors.prussian-navy}"
    textColor: "{colors.ink-on-navy}"
    height: "64px"
  button-signal:
    backgroundColor: "{colors.signal-ochre}"
    textColor: "{colors.prussian-navy}"
    typography: "{typography.label}"
    rounded: "{rounded.xs}"
    padding: "11px 18px"
  button-signal-hover:
    backgroundColor: "{colors.signal-ochre-hover}"
    textColor: "{colors.prussian-deep}"
  button-navy:
    backgroundColor: "{colors.prussian-navy}"
    textColor: "{colors.plate-surface}"
    typography: "{typography.label}"
    rounded: "{rounded.xs}"
    padding: "11px 18px"
  button-navy-hover:
    backgroundColor: "{colors.prussian-rail}"
    textColor: "{colors.plate-surface}"
  button-outline-light:
    backgroundColor: "transparent"
    textColor: "{colors.ink-on-navy}"
    typography: "{typography.label}"
    rounded: "{rounded.xs}"
    padding: "11px 18px"
  button-outline-dark:
    backgroundColor: "{colors.plate-surface}"
    textColor: "{colors.prussian-navy}"
    typography: "{typography.label}"
    rounded: "{rounded.xs}"
    padding: "11px 18px"
  stamp-neutral:
    backgroundColor: "{colors.platform-slate}"
    textColor: "{colors.ink-secondary}"
    typography: "{typography.stamp}"
    rounded: "{rounded.xs}"
    padding: "3px 8px"
  stamp-ochre:
    backgroundColor: "{colors.signal-ochre-soft}"
    textColor: "#704b00"
    typography: "{typography.stamp}"
    rounded: "{rounded.xs}"
    padding: "3px 8px"
  stamp-drop:
    backgroundColor: "{colors.signal-drop-soft}"
    textColor: "{colors.signal-drop-ink}"
    typography: "{typography.stamp}"
    rounded: "{rounded.xs}"
    padding: "3px 8px"
  stamp-clean:
    backgroundColor: "{colors.signal-clean-soft}"
    textColor: "{colors.signal-clean-ink}"
    typography: "{typography.stamp}"
    rounded: "{rounded.xs}"
    padding: "3px 8px"
  stamp-blue:
    backgroundColor: "{colors.signal-blue-soft}"
    textColor: "{colors.signal-blue}"
    typography: "{typography.stamp}"
    rounded: "{rounded.xs}"
    padding: "3px 8px"
  stamp-navy:
    backgroundColor: "{colors.prussian-navy}"
    textColor: "{colors.ink-on-navy}"
    typography: "{typography.stamp}"
    rounded: "{rounded.xs}"
    padding: "3px 8px"
  quickstart-rail:
    backgroundColor: "{colors.prussian-deep}"
    textColor: "{colors.ink-on-navy}"
    typography: "{typography.mono}"
    rounded: "{rounded.sm}"
    padding: "14px 16px"
  quickstart-tab-active:
    backgroundColor: "{colors.signal-ochre}"
    textColor: "{colors.prussian-deep}"
    padding: "10px 12px"
  switch-board:
    backgroundColor: "{colors.prussian-deep}"
    textColor: "{colors.ink-on-navy}"
    rounded: "{rounded.sm}"
  plate-stage:
    backgroundColor: "{colors.plate-surface}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.sm}"
  callout-warn:
    backgroundColor: "{colors.signal-ochre-soft}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.xs}"
    padding: "15px 18px"
  callout-danger:
    backgroundColor: "{colors.signal-drop-soft}"
    textColor: "{colors.signal-drop-ink}"
    rounded: "{rounded.xs}"
    padding: "15px 18px"
  callout-info:
    backgroundColor: "{colors.signal-blue-soft}"
    textColor: "{colors.signal-blue}"
    rounded: "{rounded.xs}"
    padding: "15px 18px"
  docs-search-input:
    backgroundColor: "{colors.plate-surface}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.xs}"
    padding: "8px 11px"
    width: "100%"
  code-frame:
    backgroundColor: "{colors.prussian-deep}"
    textColor: "{colors.ink-on-navy}"
    typography: "{typography.mono}"
    rounded: "{rounded.sm}"
    padding: "15px 16px"
---

# Design System: Spillway Public Site & Documentation

## Overview
**Creative North Star: "The Signal Track Schedule"**

Spillway routes hostile volumetric surges off the clean mainline onto isolated drop sidings while legitimate traffic runs on time. Its public site and technical documentation hub (`pubhtml/`) translate that exact packet-switching discipline into the visual grammar of a European railway departure board and track-switching schematic—pairing authoritative Prussian signal navy mastheads with high-visibility ochre routing controls and uncoated daylight paper schedules built for sustained reading.

The system explicitly rejects the near-black neon cybersecurity shield cliché, glowing radial gradients, boxed marketing hero cards, decorative red accents, and external font or icon CDNs. Every structural surface earns its place as operational evidence: full-bleed departure mastheads, an interactive track-switch routing simulator, unframed live Web UI exhibition plates, paired attack-vector-to-CLI timetables, and zero-dependency self-hosted documentation.

**Key Characteristics:**
- Full-bleed Prussian signal navy (`#102340`) departure mastheads and table headers anchored by crisp `2px` signal-ochre (`#f0b429`) horizontal rails.
- High-legibility uncoated schedule paper (`#f8f9fa`, `#ffffff`, `#eef1f5`) for long-form DDoS scrubbing guides, match matrices, and operational reference tables.
- Strict chromatic discipline: signal crimson (`#c82829`) is reserved exclusively for active drop verdicts, mitigation pressure, and danger callouts.
- Three self-hosted WOFF2 typefaces (`Archivo`, `Source Sans 3`, `Chivo Mono`) with tabular numerals across every CIDR, rule order, counter, and CLI command.
- Architectural micro-radii (`2px` and `4px`), hairline borders, and flat tonal layering—lifting shadows only for real Web UI exhibition plates and the full-resolution lightbox.

## Colors
A daylight-first architectural palette that pairs deep Prussian signal navy mastheads and high-visibility ochre controls with crisp uncoated paper grounds and strictly scoped traffic-verdict semantics.

### Primary
- **Prussian Deep** (`#091426`, `--navy-950`): Recessed dark instrument housing for the quickstart command rail, interactive track-switch board, code block frames, diagram canvases, lightbox body, and site footer.
- **Prussian Signal Navy** (`#102340`, `--navy-900`): Primary structural ground for the sticky station header, full-bleed hero masthead, closing signal band, timetable and doc-table headers, active sidebar chapter states, and `2px` section heading rules.
- **Prussian Rail** (`#173157`, `--navy-800`): Secondary dark header bar inside dark instruments (`.switch-board-head`, `.code-frame-head`) and hover surface for `.btn-navy`.
- **Prussian Steel** (`#234473`, `--navy-700`): Subtle structural framing borders separating Prussian navy regions, code frames, diagram boxes, and navy stamps.
- **Signal Ochre** (`#f0b429`, `--signal-ochre`): High-visibility routing accent for primary CTA buttons (`.btn-signal`), active quickstart and packet-selector tabs, `2px` header/footer signal rails, active nav underline, focus rings, text selection, and challenge-track indicators.
- **Signal Ochre Hover** (`#f7c64d`, `--signal-ochre-hover`): Brightened hover surface for `.btn-signal`, paired with `#091426` ink.
- **Signal Ochre Soft** (`#fef6df`, `--signal-ochre-soft`) & **Signal Ochre Border** (`#d89b12`, `--signal-ochre-border`): Tinted warning callout and ochre provenance stamp ground paired with dark amber ink (`#704b00` on stamps, `#6e4800` on warning callout headings).

### Secondary
- **Signal Blue** (`#18519c`, `--signal-blue`): Informational hyperlink accent on light schedule surfaces, inline roster syntax tokens, and RFC provenance stamps; deepens to **Signal Blue Hover** (`#103b75`, `--signal-blue-hover`) on pointer hover.
- **Signal Blue Soft** (`#eaf1fb`, `--signal-blue-soft`) & **Signal Blue Border** (`#b6cdec`, `--signal-blue-border`): Informational callout surface, RFC stamp fill, and hover highlight for `.learning-link` and `.pager-link` rows.

### Tertiary
- **Signal Drop Crimson** (`#c82829`, `--signal-drop`): Active drop track strokes, emblem drop siding, and mitigation emphasis—strictly withheld from general brand chrome.
- **Signal Drop Ink** (`#961b1c`, `--signal-drop-ink`), **Signal Drop Soft** (`#fdecec`, `--signal-drop-soft`), & **Signal Drop Border** (`#e7aaaa`, `--signal-drop-border`): High-contrast accessible trio for `DROP` verdict stamps and `.callout-danger` alerts on light paper.
- **Signal Clean Green** (`#157347`, `--signal-clean`): Clean egress track framing and `"Copied"` clipboard confirmation state on `.copy-btn.copied`.
- **Signal Clean Ink** (`#0f5132`, `--signal-clean-ink`), **Signal Clean Soft** (`#e6f4ec`, `--signal-clean-soft`), & **Signal Clean Border** (`#a3d5b9`, `--signal-clean-border`): Accessible semantic trio for `PERMIT` / `Actions` stamps on light surfaces.

### Neutral
- **Schedule Ground** (`#f8f9fa`, `--ground`): Default uncoated page canvas, table zebra rows, callout default surface, plate caption footers, and documentation on-page TOC rail.
- **Plate Surface** (`#ffffff`, `--surface`): Pure white primary reading column (`.docs-main`), exhibition plate stage, capability strip, timetable cells, search input, and outline-dark buttons.
- **Platform Slate** (`#eef1f5`, `--platform`) & **Platform Deep** (`#e2e7ee`, `--platform-deep`): Alternating landing band ground (`.band-platform`), sticky documentation sidebar rail, inline code pills, and neutral stamps; deepens to `#e2e7ee` on sidebar link hover.
- **Primary Ink** (`#0f1c2e`, `--ink-900`), **Secondary Ink** (`#2c3c52`, `--ink-700`), & **Muted Ink** (`#46576e`, `--ink-600`): Three-tier daylight ink hierarchy for headlines/prose, navigation/captions, and metadata/sub-labels.
- **Ink on Navy** (`#f3f7fc`, `--ink-on-navy`) & **Muted Ink on Navy** (`#afc2dc`, `--ink-on-navy-muted`): Crisp high-contrast light inks on Prussian navy surfaces, complemented by translucent structural hairlines `rgba(215, 229, 248, 0.16)` (`--navy-line`) and `rgba(215, 229, 248, 0.28)` (`--navy-line-strong`).
- **Hairline Rule** (`#cfd7e2`, `--rule`) & **Strong Rule** (`#9fb0c6`, `--rule-strong`): Light-ground dividers separating table rows, sidebar groups, roster cells, inputs, and bordered frames.

### Named Rules
**The Drop-Siding Crimson Rule.** Never use Signal Drop Crimson (`#c82829`) or its soft fill (`#fdecec`) for marketing badges, generic links, or decorative accents; crimson appears exclusively when communicating an active packet drop, mitigation siding, or operational danger alert. Audit test: every crimson pixel on a page maps directly to a drop verdict, drop-siding track path, or `.callout-danger` block.

**The Ochre Signal Rule.** Reserve solid Signal Ochre (`#f0b429`) fills for primary routing actions (`.btn-signal`), the currently selected mode/packet control, the `2px` header/footer departure rail, and `:focus-visible` keyboard outlines—always pairing solid ochre fills with Prussian Navy (`#102340`) or Prussian Deep (`#091426`) ink rather than white text.

**The Daylight Paper vs. Station Navy Rule.** Keep all long-form documentation reading columns and tabular ledgers on light paper grounds (`#ffffff`, `#f8f9fa`, `#eef1f5`); use Prussian navy (`#102340`, `#091426`) only for full-bleed structural mastheads, table header rows, dark CLI/diagram instruments, and the site footer.

## Typography
**Display / Body / Label-Mono Fonts:** Self-hosted WOFF2 variable/multi-weight families served from `pubhtml/assets/fonts/` with `font-display: swap`: **Archivo** (`500–800`, fallback `-apple-system, BlinkMacSystemFont, sans-serif`) for compact railway-signage headings and controls; **Source Sans 3** (`400–700` normal and italic, fallback `-apple-system, BlinkMacSystemFont, sans-serif`) for fatigue-free long-form technical prose; and **Chivo Mono** (`400–700`, fallback `ui-monospace, SFMono-Regular, Menlo, monospace`) for tabular telemetry, CIDRs, provenance tags, and executable VPP CLI snippets.

### Hierarchy
- **Display** (`Archivo`, `800`, `clamp(2.15rem, 3.6vw, 3.25rem)`, `1.06` line-height, `-0.028em` tracking, `17ch` max measure): Full-bleed masthead hero `<h1>` only, set in `#ffffff` on Prussian navy with `text-wrap: balance`.
- **Docs Title** (`Archivo`, `800`, `clamp(1.8rem, 2.8vw, 2.4rem)`, `1.16` line-height, `-0.024em` tracking): Documentation chapter `<h1>` inside `.docs-header`, anchored above a `2px` Prussian navy bottom rule.
- **Headline** (`Archivo`, `800`, `clamp(1.55rem, 2.5vw, 2.15rem)` on landing / `1.62rem` in docs articles, `1.16` line-height, `-0.02em` tracking): Major section `<h2>` headings; documentation `<h2>` adds `2.6rem` top margin vs `0.8rem` bottom margin so each heading binds tightly to the paragraph it introduces.
- **Title** (`Archivo`, `700`, `1.02rem`–`1.2rem`, `1.16` line-height, `-0.02em` tracking): Capability strip cells (`1.06rem`), match roster headings (`1.02rem`), learning-path rows (`1.02rem`), and docs `<h3>` (`1.2rem` with `1.85rem` top / `0.55rem` bottom margin).
- **Lead** (`Source Sans 3`, `400`, `1.12rem`–`1.125rem`, `1.55`–`1.58` line-height): Masthead summary (`54ch` max measure in `#afc2dc`) and documentation chapter opening summary (`#46576e`).
- **Body** (`Source Sans 3`, `400`, `1.03125rem` / `16.5px`, `1.62` line-height): Default page prose across landing descriptions and `72ch`-measured documentation articles (`#0f1c2e`), with `1rem` paragraph spacing.
- **Label** (`Archivo`, `600`–`700`, `0.82rem`–`0.92rem`, `1`–`1.2` line-height): Buttons (`0.9rem`, `700`), compact buttons (`0.82rem`), top navigation links (`0.9rem`, `600`), and uppercase timetable headers (`0.78rem`–`0.8rem`, `0.03em`–`0.04em` tracking).
- **Mono** (`Chivo Mono`, `400`, `0.8rem`–`0.84rem`, `1.5`–`1.56` line-height, `tabular-nums`): Quickstart CLI blocks (`0.82rem`), code frames (`0.84rem`), simulator CLI readouts (`0.8rem`), inline prose code (`0.84em` with `#eef1f5` fill and `1px` `#cfd7e2` border), and table command cells (`0.78rem`).
- **Stamp** (`Chivo Mono`, `600`–`700`, `0.76rem`–`0.78rem`, `1.2` line-height, `tabular-nums`): Provenance badges, semantic verdict stamps, chapter index codes (`00`–`07`), uppercase sidebar group labels (`0.06em` tracking), and schedule codes.

### Named Rules
**The Tabular Ledger Rule.** Set every CIDR, packet counter, byte offset, rule order, chapter code, and CLI command in `Chivo Mono` with `font-variant-numeric: tabular-nums` so numeric columns align vertically across timetables, code frames, and sidebar lists without horizontal jitter.

## Layout
Spillway separates its `persuade` landing layout and its `read` documentation layout through two disciplined, hairline-ruled container systems sharing one `64px` sticky station header (`--nav-h`).

- **Landing Container & Band Rhythm:** Standard `.container` caps width at `1280px` (`--max-w`) with `28px` horizontal padding (`18px` below `680px`). Full-bleed bands alternate between `#102340` masthead/closing bars, `#ffffff` capability strips, `#f8f9fa` default bands, and `#eef1f5` platform bands (`64px` vertical padding per `.band`), separated by `1px` `#cfd7e2` borders or `2px` `#f0b429` signal borders.
- **First-Viewport Masthead Grid:** `.masthead-grid` uses an asymmetric two-column split (`minmax(0, 1.05fr) minmax(0, 1.15fr)`, `36px` gap, `36px` top / `44px` bottom padding) pairing the headline, provenance tags, and 60-second quickstart rail on the left with the live interactive Track-Switch Simulator on the right.
- **Dense Ledger Grids:** `.schedule-strip-grid` and `.roster-grid` form whole-cell `4`-column hairline-divided matrices (`repeat(4, minmax(0, 1fr))`) with zero outer card gutters; `.split-ledger` pairs the 7-chapter documentation path (`1.1fr`) against the 32-worker `startup.conf` hardware tuning ledger (`0.9fr`, `32px` gap); `.footer-grid` uses `1.5fr 1fr 1fr 1fr` (`32px` gap).
- **Three-Column Documentation Shell:** `.docs-shell` caps at `1420px` and divides into a sticky `272px` Platform Slate chapter sidebar (`.docs-sidebar`), a flexible white reading column (`.docs-main`, `36px 48px 64px` padding) constraining `.docs-article` to a `72ch` optimal measure, and a sticky `220px` on-page Table of Contents (`.docs-toc`).
- **Observed Breakpoints:**
  - `1180px` (`docs-toc-hide`): Hides `.docs-toc`, narrows `.docs-sidebar` to `252px`, tightens `.docs-main` padding to `32px 32px 56px`.
  - `1080px` (`tablet-wide`): Collapses `.masthead-grid` and `.split-ledger` to `1` column; steps `.schedule-strip-grid`, `.roster-grid`, and `.footer-grid` down to `2` columns.
  - `860px` (`docs-sidebar-collapse`): Reveals `.docs-mobile-bar`, stacks `.docs-shell` and `.docs-pager` to `1` column, toggles `.docs-sidebar` as an inline collapsible drawer.
  - `820px` (`nav-drawer`): Switches `.site-nav` into a fixed full-width Prussian Deep dropdown drawer beneath the `64px` header, shows `.nav-toggle`, hides secondary header outline CTA, stacks `.readout-meta` and `.section-head`.
  - `680px` (`container-compact`): Reduces `.container` horizontal gutters from `28px` to `18px`.
  - `600px` (`mobile`): Collapses all remaining multi-column grids to `1` column, hides `.brand-tag` and `.qs-time` badges, compacts `.masthead` padding (`22px 0 30px`) and `.learning-link` rows.
- **Spacing Scale:** Built on a `4px` / `8px` architectural increment (`4px`, `8px`, `12px`, `16px`, `24px`, `32px`, `48px`, `64px`) with consistent asymmetric heading margins in long-form docs (`2.6rem` above `h2`, `0.8rem` below).

## Elevation & Depth
The surface architecture is predominantly **flat and hairline-ruled**, communicating hierarchy through crisp tonal stepping (`#f8f9fa` schedule ground → `#ffffff` reading plate → `#eef1f5` platform slate → `#102340` station navy) and `1px`/`2px` borders rather than pervasive drop shadows. Ambient shadows are withheld for real captured UI plates and modal overlays so screenshots read as physical exhibition plates resting above the timetable.

**Shadow Vocabulary:**
- **Plate Shadow** (`0 14px 36px rgba(9, 20, 38, 0.14), 0 2px 6px rgba(9, 20, 38, 0.08)`, `--shadow-plate`): Applied exclusively to `.plate-stage` housing live 1600×960 Web UI screenshots.
- **Lift Shadow** (`0 8px 20px rgba(9, 20, 38, 0.10)`, `--shadow-lift`): Secondary low-altitude lift token reserved for elevated interactive overlays on light paper.
- **Lightbox Modal Shadow** (`0 24px 60px rgba(0, 0, 0, 0.55)`): Deep framing shadow on `dialog.lightbox` paired with a `2px` `#f0b429` border and `rgba(9, 20, 38, 0.82)` backdrop scrim.
- **Active Nav Inset Rule** (`inset 0 -2px 0 #f0b429`): Flat structural underline inset on `.site-nav a[aria-current="page"]` with zero blur.

### Named Rules
**The Ruled-Flat, Lifted-Plate Rule.** Keep timetable rows, roster matrices, callout boxes, learning-path ledgers, and sidebar rails completely shadow-free (`box-shadow: none`), using `1px` `#cfd7e2` / `#9fb0c6` rules to partition space; apply `--shadow-plate` only to real application screenshot exhibition plates.

## Shapes
Every geometric decision reinforces precision railway signage and hardware schematics: crisp micro-radii, full-perimeter borders, and zero pill-shaped buttons or decorative curved blobs.

- **Corner Radius Hierarchy:** Tight architectural corners (`2px` `--radius-xs` on buttons, stamps, badges, nav links, tabs, search inputs, callouts, pagination links, and inline code; `4px` `--radius-sm` on composite frames including `.quickstart-rail`, `.switch-board`, `.plate-stage`, `.code-frame`, `.doc-figure`, `.diagram-box`, and `dialog.lightbox`; `6px` `--radius-md` ceiling). Zero rounded pills (`9999px`) anywhere in the system.
- **Structural Borders & Rules:** `2px` solid `#f0b429` borders terminate the sticky station header (bottom) and closing/footer bands (top). `2px` solid `#102340` underlines ground major `.section-head` blocks, `.docs-header`, `.learning-list` tops, and `.docs-pager` dividers. Tables and whole-cell `.roster-grid` blocks use collapsed `1px` `#9fb0c6` outer boundaries and `#cfd7e2` internal cell dividers.
- **Schematic Vector Grammar:** Inline SVG emblems, icons, and track-switch diagrams use `stroke-linecap="square"` and crisp `3px`-radius node rectangles so schematic geometry matches the CSS radius scale.

### Named Rules
**The Full-Perimeter Border Rule.** Frame every callout box (`.callout`, `.callout-warn`, `.callout-danger`, `.callout-info`) with a complete `1px` border on all four sides (`2px` radius) and an uppercase leading `.stamp` in `.callout-head`—never a thick left-only accent bar on a rounded card.

## Components

### Buttons
Crisp, non-pill routing controls (`2px` radius, `Archivo` `700`, `0.9rem`, `line-height: 1`, `1.5px` border, `11px 18px` padding; `.btn-sm` compacts to `7px 12px` at `0.82rem`) engineered for high-contrast action scanning on both Prussian navy and white paper.
- **Signal Primary (`.btn-signal`):** `#f0b429` fill with `#102340` ink and border; hovers to `#f7c64d` with `#091426` ink.
- **Navy Primary (`.btn-navy`):** `#102340` fill with `#ffffff` ink; hovers to `#173157`.
- **Outline Light (`.btn-outline-light`):** Transparent on navy grounds with `#f3f7fc` ink and `rgba(215, 229, 248, 0.28)` border; hovers to `rgba(255, 255, 255, 0.08)` with `#ffffff` border and ink.
- **Outline Dark (`.btn-outline-dark`):** `#ffffff` fill with `#102340` ink and `#9fb0c6` border; hovers to `#eef1f5` with `#102340` border.
- **Clipboard Copy Button (`.copy-btn`):** Compact `Chivo Mono` `0.76rem` `600` (`5px 11px` padding, `2px` radius) on dark code frames (`rgba(255, 255, 255, 0.08)` fill); hovers to `#f0b429` / `#091426`; switches to `.copied` (`#157347` fill, `#ffffff` ink) for `1600ms` after copy.
- **Shared States:** `:active` depresses `translateY(1px)` over `150ms cubic-bezier(0.16, 1, 0.3, 1)`; `:focus-visible` draws a `2.5px solid #f0b429` outline with `2px` offset.

### Provenance & Semantic Stamps
Dense `Chivo Mono` metadata tags (`0.78rem`, `600`, `line-height: 1.2`, `3px 8px` padding, `2px` radius, `1px` border) carrying RFC provenance, mitigation verdicts, and documentation badges.
- **Variants:** Neutral (`.stamp`: `#eef1f5` / `#2c3c52` / `#cfd7e2`), Navy (`.stamp-navy`: `#102340` / `#f3f7fc` / `#234473`), Ochre (`.stamp-ochre`: `#fef6df` / `#704b00` / `#d89b12`), Drop (`.stamp-drop`: `#fdecec` / `#961b1c` / `#e7aaaa`), Clean (`.stamp-clean`: `#e6f4ec` / `#0f5132` / `#a3d5b9`), and Blue (`.stamp-blue`: `#eaf1fb` / `#18519c` / `#b6cdec`).
- **Dark-Ground Provenance Tags (`.prov-tag`):** Used inside the masthead with `rgba(255, 255, 255, 0.06)` fill, `rgba(215, 229, 248, 0.28)` border, `#f3f7fc` ink, and `4px 10px` padding.

### Station Header & Documentation Navigation
Sticky `64px` Prussian navy departure header (`.site-header`, `2px solid #f0b429` bottom border) paired with a `272px` sticky Platform Slate chapter rail (`.docs-sidebar`) on documentation pages.
- **Brand Mark & Primary Links:** `30×30px` recessed `#091426` emblem box holding the 3-stroke inline SVG turnout logo (white mainline, crimson drop siding, ochre switch pivot), `Archivo` `800` `1.15rem` wordmark, ochre-tinted `.brand-tag`, and `Archivo` `600` `0.9rem` links (`8px 12px` padding, `2px` radius). Hover and `aria-current="page"` apply `rgba(255, 255, 255, 0.09)` and `#ffffff` ink; active page adds `inset 0 -2px 0 #f0b429`.
- **Docs Chapter Sidebar & On-Page TOC:** Chapter links (`7px 10px` padding, `2px` radius) pair a `Chivo Mono` `0.76rem` two-digit `.nav-code` with `0.92rem` chapter titles; hover uses `#e2e7ee`, active `aria-current="page"` flips to `#102340` fill with `#ffffff` title and `#f0b429` `.nav-code`. Right-rail `.docs-toc` highlights the intersecting heading in `#102340` `600` weight via `IntersectionObserver`.

### 60-Second Quickstart Rail (Signature Component)
Above-the-fold dark command launcher (`.quickstart-rail`: `#091426` ground, `1px solid rgba(215, 229, 248, 0.28)` border, `4px` radius) letting operators switch between `Demo Simulator (15s)`, `Docker + GoBGP (60s)`, and `Build VPP Plugin (CMake)` without leaving the masthead.
- **Tab Bar & Body:** Full-width horizontal `.qs-tabs` divided by `1px` `--navy-line` rules; `.qs-tab` uses `Archivo` `700` `0.82rem` (`10px 12px` padding) and switches to solid `#f0b429` fill with `#091426` ink when `aria-selected="true"`. `.qs-body` (`14px 16px` padding) displays the copyable `Chivo Mono` `0.82rem` command (`#f8fafc`), `.copy-btn`, and contextual deployment link in `#f0b429`.

### Inline Track-Switch Packet Router (Signature Component)
Interactive schematic simulator (`.switch-board`: `#091426`, `1px` `--navy-line-strong`, `4px` radius) demonstrating real VPP packet classification verdicts right inside the hero masthead.
- **Controls & Canvas:** `.switch-board-head` (`#173157`, `11px 16px`) displays title and live flow profile; `.packet-selector` (`12px 16px`) houses compact `Chivo Mono` `0.78rem` `.pkt-btn` toggles (`6px 10px` padding, `2px` radius) activating to `#f0b429` / `#091426` when `aria-pressed="true"`. `.track-svg-wrap` (`#081222`) renders the pivoting turnout switch-blade and animated dashed track flow (`track-flow` `1.1s linear infinite`, disabled under `prefers-reduced-motion: reduce`).
- **Verdict Readout:** 3-column `.readout-meta` (`Verdict`, `Data-Plane Cost`, `Pipeline Stage`) over a `#060e1a` `.readout-cli` bar printing the exact executable `fastacl rule add` / `fastacl scrub` command, coloring verdicts `#ff8b8b` (drop), `#6ee7b7` (clean), or `#f0b429` (challenge).

### Exhibition Plate Showcase & Lightbox
Unframed live-capture showcase (`.plate-stage`: `#ffffff`, `1px` `#9fb0c6`, `4px` radius, `--shadow-plate`) controlled by numbered `.plate-tabs` (`01`–`06`, `Archivo` `700` `0.84rem`, `8px 13px` padding, active `#102340` fill with `#f0b429` `.plate-num`). Clicking `.plate-image-wrap` (`cursor: zoom-in`) opens native `dialog.lightbox` (`2px solid #f0b429` border, `#091426` shell, `rgba(9, 20, 38, 0.82)` backdrop) at full 1600×960 resolution.

### Timetables, Whole-Cell Roster & Learning Path
Hairline-partitioned information schedules replacing generic marketing card grids:
- **Timetables (`.timetable`, `.doc-table`):** Full-width collapsed borders (`1px solid #9fb0c6`) topped by `#102340` uppercase `Archivo` `700` headers; landing rows hover to `#f3f6fa`, doc tables zebra-stripe even rows in `#f8f9fa`.
- **Whole-Cell Match Roster (`.roster-grid`):** 4-column collapsed-grid matrix (`1px` `#9fb0c6` outer/cell dividers, `#ffffff` fill, `16px 16px 18px` cell padding) pairing title, explanation, `#18519c` mono `.roster-syntax`, and bottom-pinned `.roster-meta` rule ID + RFC/v2 stamp.
- **Learning Path Ledger (`.learning-list`):** Vertical `#ffffff` stack crowned by a `2px solid #102340` top rule; each `.learning-link` (`16px 18px` padding) pairs a `#102340` / `#f0b429` `DOC 01–07` badge with chapter title, summary, and `#18519c` arrow, hovering to `#eaf1fb`.

### Documentation Search Input, Callouts, Code Frames & Pager
- **Chapter Filter Input (`.docs-search`):** Full-width `Source Sans 3` `0.9rem` search box (`8px 11px` padding, `#ffffff` fill, `1px solid #9fb0c6` border, `2px` radius); focus switches border to `#102340` and adds `0 0 0 2px rgba(240, 180, 41, 0.45)`.
- **Callout Boxes (`.callout`):** Full `1px` perimeter border (`2px` radius, `15px 18px` padding) with leading `.stamp` in `.callout-head`; available in neutral (`#f8f9fa` / `#9fb0c6`), warning (`.callout-warn`: `#fef6df` / `#d89b12`), danger (`.callout-danger`: `#fdecec` / `#e7aaaa`), and info (`.callout-info`: `#eaf1fb` / `#b6cdec`).
- **Code Frames (`.code-frame`) & Diagram Boxes (`.diagram-box`):** Recessed `#091426` frames (`1px solid #234473`, `4px` radius) with `#173157` or `#102340` mono headers, `15px 16px` code padding (`#edf3fc`), and integrated `.copy-btn`.
- **Chapter Pagination (`.docs-pager`):** 2-column grid beneath a `2px solid #102340` rule with `#f8f9fa` bordered `.pager-link` tiles (`14px 16px` padding, `2px` radius) hovering to `#eaf1fb` with `#102340` border.

## Do's and Don'ts

### Do:
- **Do** self-host `Archivo`, `Source Sans 3`, and `Chivo Mono` WOFF2 files in `pubhtml/assets/fonts/` and enable `font-variant-numeric: tabular-nums` on every CLI block, CIDR, counter, and stamp.
- **Do** pair solid Signal Ochre (`#f0b429`) surfaces exclusively with dark Prussian ink (`#102340` or `#091426`) to guarantee crisp daylight and masthead contrast.
- **Do** use full `1px` four-sided borders and a leading `.stamp` for documentation callouts (`.callout-warn`, `.callout-danger`, `.callout-info`) instead of left-only accent bars.
- **Do** keep long-form documentation articles constrained to `72ch` on `#ffffff` plate surfaces with `2.6rem` spacing above `h2` headings and `0.8rem` below.
- **Do** honor `prefers-reduced-motion: reduce` by disabling smooth scrolling and collapsing track-flow animations and transitions to `0.01ms`.
- **Do** frame real captured Web UI screenshots inside `.plate-stage` with `--shadow-plate` and wire `data-zoom-img` to `dialog.lightbox` for full 1600×960 inspection.

### Don't:
- **Don't** use Signal Drop Crimson (`#c82829` or `#fdecec`) for brand decoration, generic call-to-action buttons, or informational badges; keep crimson strictly scoped to drop verdicts and danger callouts.
- **Don't** introduce dark-mode neon gradients, glowing radial blurs, cyberpunk shields, or floating boxed hero cards inside the Prussian navy masthead.
- **Don't** exceed the `6px` (`--radius-md`) architectural radius ceiling or apply pill radii (`9999px`) to buttons, stamps, or tabs.
- **Don't** apply drop shadows to timetable rows, `.roster-grid` cells, `.learning-list` rows, callout boxes, or navigation sidebars.
- **Don't** load external font CDNs, third-party icon packs, or client-side CSS frameworks; keep `pubhtml/` 100% static, self-hosted, and zero-dependency.
- **Don't** merge or overwrite the separate Web UI design system in root `DESIGN.md` (`IBM Plex Sans`/`Mono`, `#f5f4f0` stone / `#14191f` slate-ink console) with these public-site tokens.
