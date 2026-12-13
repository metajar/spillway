# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Network and infrastructure operators managing FD.io VPP scrubbing nodes over a local network or VPN, both during routine allowlist/policy maintenance and under active volumetric DDoS mitigation when speed, clarity, and zero-error rule ordering matter.

## Product Purpose

Provide a fast, trustworthy browser console for Spillway (a 100 Gbps inline VPP packet-filtering and DDoS scrubbing platform implementing RFC 8955/8956 FlowSpec) so operators can inspect exact rule evaluation precedence, add rules through multiple authoring flows, reorder rules without dropping live protection, toggle per-interface filtering, and monitor real-time match/drop counters and TupleMerge/TSS classifier health.

## Positioning

Unlike CLI-only VPP administration (`vppctl` / `vpp_papi` scripts) or heavy multi-service controller stacks, Spillway's built-in console runs directly alongside VPP with zero external runtime dependencies and performs hitless add-before-delete rule edits and reordering synchronized through VPP's worker-safe binary API.

## Operating Context

- Accessed from operator workstations across a LAN or Tailscale/VPN (plain HTTP or behind a TLS reverse proxy).
- Used side-by-side with traffic graphs, BGP FlowSpec feeds, and VPP/FastNetMon detection workflows.
- Must work cleanly on desktop monitors (primary) and remain usable on narrower laptop/tablet screens.
- Supports both live VPP (`--backend vpp` via `/run/vpp/api.sock`) and an in-memory simulator (`--backend mock --demo`).

## Capabilities and Constraints

- **Authentication**: username/password login (signed HttpOnly cookie + HTTP Basic Auth for scripts).
- **Rule Authoring**: Visual FlowSpec builder (all 12 RFC 8955/8956 match criteria, IPv4/IPv6, `drop`/`permit`, `psample` ratio/group, live VPP CLI preview), 10 DDoS mitigation templates, multi-line CLI/JSON batch import (`fastacl_rule_add_batch`), and bulk CIDR list builder.
- **Precedence & Reordering**: Exact VPP evaluation order (`order` asc → RFC 8955/8956 canonical tie-break → `rule_index`), drag-and-drop reordering, move up/down, inline order edit, and renumber (10, 20, 30…).
- **Operations**: Per-interface `fastacl` enable/disable, per-rule stats toggle, global `psample` toggle, counter reset, and TSS/TupleMerge tuple inspection.
- **Technical constraints**: Zero-build-step frontend (HTML5, CSS3, ES modules) served by Python 3 standard library; no external CDN calls at runtime (CSP `default-src 'self'`; any custom fonts must be self-hosted under `webui/static/`).

## Brand Commitments

- Name: `Spillway` (Apache 2.0 derivative built on FastACL — Community Edition; keeps `fastacl` VPP plugin/CLI/API compatibility).
- Voice: Direct, operational, technically exact; uses real networking terminology (`order`, `CIDR`, `pps`, `L3/L1 bps`, `TupleMerge`, `psample`) with zero marketing fluff.

## Evidence on Hand

- Live VPP plugin source (`src/plugins/fastacl/`) and 100% passing VPP 25.10 / 26.06 integration tests (`tests/`).
- Working REST API and simulator (`webui/backend.py`, `webui/server.py`) with realistic DDoS seed rules and simulated counter rates.

## Product Principles

1. **Precedence clarity first**: An operator must be able to read exact rule evaluation order and spot `permit` vs `drop` interactions in under two seconds.
2. **Hitless confidence**: Every mutation (add, edit, reorder, delete, flush) communicates exact impact and protects against accidental outage.
3. **Zero-friction multi-mode authoring**: Whether clicking a template during an attack, dragging a rule above another, pasting 50 CIDRs, or authoring a TCP flag mask, the workflow stays inline and fast.
4. **Honest operational density**: Show real numbers, real prefixes, and real classifier state without decorative chrome or inflated hero cards.
