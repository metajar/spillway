# Design System — Spillway Web UI

<!-- impeccable:design-schema 1 -->

## Direction

- **Mode**: `operate` (network operations console)
- **Visual world**: Swiss telecom dispatch manifest — warm stone canvas (`#f5f4f0`) anchored by a deep slate-ink navigation rail (`#14191f`), hairline-ruled tabular columns, high-contrast semantic stamps, and zero glows or gradients.
- **Secondary theme**: Calibrated Carbon Graphite (`#14171c` / `#1b1f26`) for low-light NOC environments.

## Typography

Self-hosted WOFF2 in `webui/static/fonts/`:
- **Sans**: `IBM Plex Sans` (400–700)
- **Mono**: `IBM Plex Mono` (400, 500, 600) with `tabular-nums` for CIDRs, orders, counters, and CLI

## Colors

All text/surface pairs meet WCAG AA (`>= 4.5:1`):
- **Ground / Surface**: `#f5f4f0` / `#ffffff` (dark: `#14171c` / `#1b1f26`)
- **Rail**: `#14191f` with `#f1f4f8` text and `#9aa6b5` muted labels
- **Primary Accent**: `#1d4ed8` on `#ffffff` (dark: `#60a5fa` on `#0b1120`)
- **Semantic Stamps**: `DROP` `#991b1b`/`#fee2e2`, `PERMIT` `#166534`/`#dcfce7`, `Sample/Tie` `#92400e`/`#fef3c7`, `IPv6` `#3730a3`/`#e0e7ff`, `IPv4` `#1e40af`/`#dbeafe`

## Components

- **Shell**: Fixed `232px` ink navigation rail + single hairline telemetry ledger strip with a proportional Passed-vs-Mitigated composition bar (no 4-card hero KPI strip or sparklines).
- **FlowSpec Table**: Dedicated columns (`Order`, `Action`, `Destination`, `Source`, `Protocol & Match`, `Rate & Counters`, `Actions`), inline order edits, drag-and-drop reordering, unified `1.75px` SVG icons.
- **Composer Drawer**: Right slide-over drawer (`600px`) keeping active rule orders visible; flat hairline-separated sections (no nested cards).
- **Feedback**: Full-border toasts with leading SVG icons; focused confirm dialog for destructive actions only.
