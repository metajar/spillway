---
version: 1
slug: "pubhtml-index-html"
primary_target: "pubhtml/index.html"
related_targets: ["pubhtml/docs/index.html"]
---

# Surface Brief — Spillway Public Site & Documentation (`pubhtml/`)

- **Scope**: Public product site (`pubhtml/index.html`) and comprehensive DDoS scrubbing + Spillway documentation hub (`pubhtml/docs/`) deployed to `spillway.henrynetworks.com`.
- **Mode**: `persuade` on landing (`pubhtml/index.html`), `read` across documentation (`pubhtml/docs/**/*.html`).
- **Audience**: Network engineers, ISP/transit operators, infrastructure SREs, and newcomers learning DDoS scrubbing from scratch (volumetric floods, amplification, BGP diversion, dirty/clean paths, FD.io VPP tuning).
- **Job**: Prove Spillway is a real, production-grade 100 Gbps inline VPP DDoS scrubber & FlowSpec control plane, let visitors launch the 60-second Docker/demo stack immediately, showcase real captured Web UI screens, and teach both DDoS scrubbing fundamentals and full Spillway operations end to end.
- **Proof**: Real screenshots captured from the live running Spillway Web UI (Ruleset, Datapath & Active Scrubbing, IP Sets & Feeds, VIPs & GoBGP, Packet Lab & Auto-Signature Finder, Classifier & Admin), exact VPP CLI & binary API examples, real `startup.conf` 100 GbE ConnectX-7 tuning from the repo, and verifiable Docker/Python quickstarts.
- **Constraints**: Zero-build static HTML5/CSS3/ES modules in `pubhtml/`; self-hosted fonts and screenshots (no external CDNs); ready for `spillway.henrynetworks.com` with `nginx.conf`, `Dockerfile`, and `404.html`; Apache 2.0 attribution to FastACL — Community Edition preserved honestly.
- **Build path**: Code-led (headless SSH session with no inline image display; visual decision handled via structured question tool).

## Direction contract

- **THESIS:** Spillway routes hostile volumetric surges off the main line onto isolated drop sidings while clean traffic runs on time—refusing the near-black neon cybersecurity shield cliché in favor of a European railway departure board and track-switching schematic.
- **OWN-WORLD:** Deep Prussian signal navy (`#102340`) structural mastheads and timetable headers, high-visibility signal ochre-yellow (`#f0b429`) routing actions and active track indicators, crisp uncoated schedule white (`#f8f9fa`) and platform slate (`#eef1f5`) for long-form documentation legibility, and signal crimson (`#c82829`) strictly reserved for active drop/mitigation states—set in `Archivo` (signage headings), `Source Sans 3` (reading prose), and `Chivo Mono` (tabular counters, CIDRs, CLI).
- **STORY:** A visitor immediately understands what Spillway is (100 Gbps VPP RFC 8955/8956 FlowSpec scrubber + active SYN/DNS/UDP scrubbing + GoBGP + zero-dependency Web UI), believes it via real captured Web UI screens and exact CLI/config provenance, and copies the 60-second Docker/Demo quickstart or enters the DDoS Scrubbing 101 & Spillway docs.
- **FIRST VIEWPORT:** Full-bleed Prussian-navy departure masthead (`100%` width, zero boxed hero cards) pairing an unmistakable one-line value proposition, an interactive 60-second Quickstart mode rail (`Demo UI` / `Docker Stack` / `VPP Build`) as the primary action above the fold, and a live interactive track-switch diagram (`Dirty Ingress → Spillway Classifier & Active Scrub → Drop Siding / Clean Egress`) showing real rule/verdict routing beside the masthead, leading directly into unframed real Web UI application plates below.
- **FORM:** Signal Track Schedule (European railway departure board & track-switching system), candidate 3 of 7, `seed:fd92ebc2df983a3e`. Raised by declined challengers: inline RFC/VPP/GoBGP provenance tags (`textiles-weave-drape-fashion-memory-quilt-atlas`), signal crimson strictly reserved for active drops (`clay-ceramics-fracture-raku-smoke-flash`), finite scannable 17-template & 12-match roster (`pop-culture-shelf-character-goods-catalog`), paired attack-vector-to-CLI verdicts (`vernacular-ephemera-loteria-tabla-night`), and one-click copy / interactive pipeline controls (`medium-native-hypercard-stack-shoebox`).
- **FINISH:** "unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance"
