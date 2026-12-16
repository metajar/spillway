/* Spillway Public Site & Docs Interactive Controller (Zero External Dependencies) */

// 1. Mobile Primary Navigation Drawer
const navToggle = document.getElementById("nav-toggle");
const siteNav = document.getElementById("site-nav");
if (navToggle && siteNav) {
  navToggle.addEventListener("click", () => {
    const open = siteNav.classList.toggle("open");
    navToggle.setAttribute("aria-expanded", String(open));
  });
}

// 2. Mobile Docs Sidebar Toggle
const docsToggle = document.getElementById("docs-sidebar-toggle");
const docsSidebar = document.getElementById("docs-sidebar");
if (docsToggle && docsSidebar) {
  docsToggle.addEventListener("click", () => {
    const open = docsSidebar.classList.toggle("open");
    docsToggle.setAttribute("aria-expanded", String(open));
  });
}

// 3. Copy-to-Clipboard for all [data-copy] buttons & code frames
document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const selector = btn.getAttribute("data-copy");
    const target = selector ? document.querySelector(selector) : null;
    const text = target ? target.textContent.trim() : btn.getAttribute("data-copy-text") || "";
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    const prev = btn.textContent;
    btn.textContent = "Copied";
    btn.classList.add("copied");
    window.setTimeout(() => {
      btn.textContent = prev;
      btn.classList.remove("copied");
    }, 1600);
  });
});

// 4. 60-Second Quickstart Mode Switcher
const QS_MODES = {
  demo: {
    cmd: "git clone https://github.com/metajar/spillway.git && cd spillway\npython3 -m webui --backend mock --demo --host 127.0.0.1 --user admin --password changeme",
    note: "Zero VPP or DPDK install required — opens live simulator at <code>http://127.0.0.1:8080</code> with active counters, rules, VIPs, and Packet Lab. Without <code>--host 127.0.0.1</code> it is reachable from the network over plain HTTP, so put a TLS proxy in front.",
    linkHref: "docs/quickstart.html#demo-mode",
    linkLabel: "Full Demo Guide →",
  },
  docker: {
    cmd: "git clone https://github.com/metajar/spillway.git && cd spillway\nFASTACL_UI_BACKEND=mock FASTACL_UI_PASS=replace-with-strong-password docker compose up --build",
    note: "Builds and runs the all-in-one container with <code>FD.io VPP</code> + <code>GoBGP v4.12.0</code> (TCP/179) + <code>Spillway Web UI</code> (port 8080). With <code>mock</code>, the Web UI uses the simulator. Leave it out for live VPP.",
    linkHref: "docs/quickstart.html#docker-compose",
    linkLabel: "Docker & GoBGP Setup →",
  },
  vpp: {
    cmd: "cmake -S . -B build -DCMAKE_BUILD_TYPE=Release\nmake -C build -j\"$(nproc)\"\n# Load build/lib/vpp_plugins/fastacl_plugin.so in /etc/vpp/startup.conf",
    note: "Out-of-tree C plugin build against <code>VPP 25.10</code> or <code>26.06</code> dev headers + <code>libnl-genl-3-dev</code> for kernel psample.",
    linkHref: "docs/quickstart.html#build-vpp",
    linkLabel: "Bare-Metal Build →",
  },
};

const qsTabs = document.querySelectorAll(".qs-tab");
const qsCmdEl = document.getElementById("qs-cmd");
const qsNoteEl = document.getElementById("qs-note-text");
const qsLinkEl = document.getElementById("qs-note-link");

if (qsTabs.length && qsCmdEl) {
  qsTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const key = tab.dataset.qs;
      const spec = QS_MODES[key];
      if (!spec) return;
      qsTabs.forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
      qsCmdEl.textContent = spec.cmd;
      if (qsNoteEl) qsNoteEl.innerHTML = spec.note;
      if (qsLinkEl) {
        qsLinkEl.href = spec.linkHref;
        qsLinkEl.textContent = spec.linkLabel;
      }
    });
  });
}

// 5. Interactive Packet Routing Simulator
const PACKET_CASES = {
  https: {
    track: "clean",
    verdict: "PERMIT → Clean Egress",
    verdictClass: "verdict-clean",
    lookup: "1 hash probe (8B key)",
    engine: "TupleMerge + L3 FIB",
    cli: "fastacl rule add order 10 dst 198.51.100.0/24 src 203.0.113.0/24 action permit",
    flowLabel: "198.51.100.10:443 · TCP ACK",
  },
  dns: {
    track: "drop",
    verdict: "DROP → Drop Siding",
    verdictClass: "verdict-drop",
    lookup: "1 probe + 1b payload check",
    engine: "FlowSpec + Bit Offset + psample 1:1000",
    cli: "fastacl rule add order 20 dst 198.51.100.0/24 proto 17 src-port 53 pkt-len 512-65535 offset payload 2.0 bits 1 value 0x1 action drop sample 1000",
    flowLabel: "UDP/53 QR=1 · 1,420B reflection",
  },
  syn: {
    track: "challenge",
    verdict: "SYN-ACK COOKIE → Verify",
    verdictClass: "verdict-challenge",
    lookup: "Stateless keyed cookie",
    engine: "Active L4 Scrub (C data plane)",
    cli: 'PUT /api/scrub\n{"syn_cookie_enabled":true,"verified_ttl_sec":300,"syn_dst_ipset_id":1}',
    flowLabel: "TCP SYN → 198.51.100.10:443 (spoofed src)",
  },
  ntp: {
    track: "drop",
    verdict: "DROP (SHADOW) → Tap",
    verdictClass: "verdict-drop",
    lookup: "1 probe + 4B payload offset",
    engine: "Payload Offset + Auto-Signature",
    cli: "fastacl rule add order 50 dst 198.51.100.0/24 proto 17 dst-port 123 offset payload 0 bytes 4 value 0x1700032a mask 0x07ffffff action drop shadow",
    flowLabel: "UDP/123 · monlist 0x1700032a",
  },
  v6udp: {
    track: "drop",
    verdict: "POLICE 250 pps/src",
    verdictClass: "verdict-challenge",
    lookup: "1 hash probe (16B IPv6 key)",
    engine: "TupleMerge IPv6 + Per-Src RL",
    cli: "fastacl rule add order 60 dst6 2001:db8:2::/64 proto 17 dst-port 1000-2000 action police per-src-pps 250 per-src-burst 500",
    flowLabel: "IPv6 UDP flood → 2001:db8:2::/64",
  },
};

const pktButtons = document.querySelectorAll(".pkt-btn");
const trackClean = document.getElementById("track-active-clean");
const trackDrop = document.getElementById("track-active-drop");
const trackChallenge = document.getElementById("track-active-challenge");
const switchBlade = document.getElementById("switch-blade");
const switchFlowLabel = document.getElementById("switch-flow-label");
const roVerdict = document.getElementById("ro-verdict");
const roLookup = document.getElementById("ro-lookup");
const roEngine = document.getElementById("ro-engine");
const roCli = document.getElementById("ro-cli");

function setTrackCase(key) {
  const c = PACKET_CASES[key];
  if (!c) return;
  pktButtons.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.pkt === key)));
  if (trackClean) trackClean.style.opacity = c.track === "clean" ? "1" : "0.14";
  if (trackDrop) trackDrop.style.opacity = c.track === "drop" ? "1" : "0.14";
  if (trackChallenge) trackChallenge.style.opacity = c.track === "challenge" ? "1" : "0.14";
  if (switchBlade) {
    if (c.track === "clean") {
      switchBlade.setAttribute("x2", "362");
      switchBlade.setAttribute("y2", "62");
      switchBlade.setAttribute("stroke", "#34d399");
    } else if (c.track === "challenge") {
      switchBlade.setAttribute("x2", "354");
      switchBlade.setAttribute("y2", "104");
      switchBlade.setAttribute("stroke", "#f0b429");
    } else {
      switchBlade.setAttribute("x2", "346");
      switchBlade.setAttribute("y2", "118");
      switchBlade.setAttribute("stroke", "#ef4444");
    }
  }
  if (switchFlowLabel) switchFlowLabel.textContent = c.flowLabel;
  if (roVerdict) {
    roVerdict.textContent = c.verdict;
    roVerdict.className = c.verdictClass;
  }
  if (roLookup) roLookup.textContent = c.lookup;
  if (roEngine) roEngine.textContent = c.engine;
  if (roCli) roCli.textContent = c.cli;
}

if (pktButtons.length) {
  pktButtons.forEach((btn) => {
    btn.addEventListener("click", () => setTrackCase(btn.dataset.pkt));
  });
  setTrackCase("dns");
}

// 6. Live Application Screenshot Plate Switcher
const PLATES = {
  ruleset: {
    src: "assets/screenshots/webui-ruleset.png",
    title: "FlowSpec Ruleset — Exact Evaluation Precedence & Hitless Reordering",
    badge: "Tab 01 · Daylight Theme",
    desc: "Drag-and-drop hitless rule ordering (add-before-delete via VPP binary API), live PPS/L1-bps counters per rule, @ipset references, psample ratios, shadow dry-run flags, and TTL countdowns.",
  },
  "ruleset-dark": {
    src: "assets/screenshots/webui-ruleset-dark.png",
    title: "FlowSpec Ruleset — Calibrated Graphite NOC Dark Theme",
    badge: "Tab 01 · NOC Dark",
    desc: "Built-in low-light NOC theme preserving full WCAG AA contrast across drop, police, permit, and IPv4/IPv6 semantic stamps.",
  },
  composer: {
    src: "assets/screenshots/webui-composer.png",
    title: "Visual FlowSpec Rule Composer — 12 RFC Types + Bit/Byte Offsets + Live CLI",
    badge: "Tab 01 · Composer Drawer",
    desc: "Right slide-over composer keeping active rule orders visible while authoring IPv4/IPv6 prefixes, negation (!not), interactive TCP/fragment bitmasks, L3/L4/Payload offsets, 17 templates, CLI batch import, or bulk CIDRs.",
  },
  datapath: {
    src: "assets/screenshots/webui-datapath.png",
    title: "Datapath & Active Scrubbing — Live Dirty-In to Clean-Out Flow",
    badge: "Tab 02 · C Data Plane",
    desc: "Real-time SVG scrubbing map showing Dirty Ingress interfaces, inline VPP TupleMerge mitigation share, Clean Egress ports (routed L3 FIB + bridged L2 BD), and active SYN cookie / DNS TC=1 / UDP knock / tunnel decap engines.",
  },
  ipsets: {
    src: "assets/screenshots/webui-ipsets.png",
    title: "Named IP Sets & Threat Feed Subscriptions",
    badge: "Tab 03 · O(prefix lengths)",
    desc: "Manage dynamic IPv4/IPv6 prefix sets referenced by name inside FlowSpec rules, and sync Spamhaus DROP, FireHOL netsets, or air-gapped inline CIDR lists automatically.",
  },
  bgp: {
    src: "assets/screenshots/webui-vips-bgp.png?v=1.0",
    title: "Protected VIPs, Autonomous Incident Timeline & Live GoBGP",
    badge: "Tab 04 · GoBGP v4.12.0",
    desc: "Per-VIP PPS/BPS/drop-ratio anomaly detection triggers SYN cookies, auto-policers, and GoBGP unicast diversion routes — with 1-click Resolve & Withdraw and RFC 8955/8956 FlowSpec announcement.",
  },
  lab: {
    src: "assets/screenshots/webui-packet-lab.png",
    title: "Packet Lab & Auto-Signature Finder — Dry-Run & Hex Diffing",
    badge: "Tab 05 · Signature Synthesis",
    desc: "Evaluate synthetic or raw Ethernet/IP hex packets against the live ruleset with L3/L4/Payload byte highlighting, or diff attack vs clean payload samples to synthesize 1-click Shadow Offset rules.",
  },
  engine: {
    src: "assets/screenshots/webui-engine.png?v=1.0",
    title: "Classifier Tuples, Snapshots, NIC Offload Requests & Cluster Admin",
    badge: "Tab 06 · Fleet & RBAC",
    desc: "Inspect live TupleMerge hash shapes (show fastacl tuples), toggle per-rule stats & psample, take rollback snapshots, sync multi-node fleets, and audit RBAC actions. NIC offload requests are only recorded; all rules run in software.",
  },
};

const plateTabs = document.querySelectorAll(".plate-tab");
const plateImg = document.getElementById("plate-img");
const plateTitle = document.getElementById("plate-title");
const plateBadge = document.getElementById("plate-badge");
const plateDesc = document.getElementById("plate-desc");

if (plateTabs.length && plateImg) {
  plateTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const p = PLATES[tab.dataset.plate];
      if (!p) return;
      plateTabs.forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
      plateImg.src = p.src;
      plateImg.alt = p.title;
      if (plateTitle) plateTitle.textContent = p.title;
      if (plateBadge) plateBadge.textContent = p.badge;
      if (plateDesc) plateDesc.textContent = p.desc;
    });
  });
}

// 7. Full-Resolution Screenshot Lightbox (<dialog>)
const lightbox = document.getElementById("img-lightbox");
const lightboxBody = document.getElementById("lightbox-body");
const lightboxTitle = document.getElementById("lightbox-title");
const lightboxClose = document.getElementById("lightbox-close");

if (lightbox && lightboxBody) {
  document.querySelectorAll("[data-zoom-img]").forEach((el) => {
    el.addEventListener("click", () => {
      const img = el.tagName === "IMG" ? el : el.querySelector("img");
      if (!img || !img.src) return;
      lightboxBody.replaceChildren();
      const fullImg = document.createElement("img");
      fullImg.src = img.src;
      fullImg.alt = img.alt || "Spillway Web UI";
      lightboxBody.appendChild(fullImg);
      if (lightboxTitle) lightboxTitle.textContent = img.alt || "Spillway Web UI";
      lightbox.showModal();
    });
  });
  if (lightboxClose) {
    lightboxClose.addEventListener("click", () => lightbox.close());
  }
  lightbox.addEventListener("click", (e) => {
    if (e.target === lightbox) lightbox.close();
  });
}

// 8. Documentation Sidebar Filter
const docsSearch = document.getElementById("docs-search");
if (docsSearch) {
  const navLinks = Array.from(document.querySelectorAll(".docs-nav-list li"));
  docsSearch.addEventListener("input", () => {
    const q = docsSearch.value.trim().toLowerCase();
    navLinks.forEach((li) => {
      const text = li.textContent.toLowerCase();
      li.style.display = !q || text.includes(q) ? "" : "none";
    });
  });
}

// 9. Active On-Page TOC Scroll Highlighting
const tocLinks = Array.from(document.querySelectorAll(".toc-list a"));
if (tocLinks.length && "IntersectionObserver" in window) {
  const sections = tocLinks
    .map((a) => document.querySelector(a.getAttribute("href")))
    .filter(Boolean);
  const obs = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          const id = entry.target.getAttribute("id");
          tocLinks.forEach((a) =>
            a.classList.toggle("active", a.getAttribute("href") === `#${id}`)
          );
        }
      });
    },
    { rootMargin: "-80px 0px -70% 0px", threshold: 0 }
  );
  sections.forEach((s) => obs.observe(s));
}
