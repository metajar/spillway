// SPDX-License-Identifier: Apache-2.0
// Interactive SVG Dirty (Ingress) -> Spillway -> Clean (Egress) datapath diagram.

import { escapeHtml, fmtBps, fmtCount, fmtPps } from "./format.js";

function truncate(str, max) {
  if (!str) return "";
  return str.length > max ? `${str.slice(0, max - 1)}…` : str;
}

function formatModeSub(iface) {
  if (iface.mode === "l2-xconnect") {
    return `L2 xconnect → ${iface.xconnect_peer || "?"}`;
  }
  if (iface.mode === "l2-bridge") {
    return `L2 Bridge · BD ${iface.bridge_domain ?? "?"}`;
  }
  if (iface.addresses && iface.addresses.length) {
    const shown = iface.addresses.slice(0, 2).join(", ");
    return `L3 · ${truncate(shown, 32)}`;
  }
  return "L3 Routed";
}

function strokeWidthFor(value, maxVal) {
  if (!value || !maxVal) return 2;
  const ratio = Math.min(1, value / maxVal);
  return +(2 + ratio * 4).toFixed(1);
}

/**
 * Render the SVG datapath diagram into `containerEl`.
 * Clicking any interface node invokes `onSelectInterface(swIfIndex)`.
 */
export function renderDatapathDiagram(containerEl, dp, { onSelectInterface } = {}) {
  if (!containerEl || !dp) return;

  const dirty = dp.dirty || [];
  const clean = dp.clean || [];
  const f = dp.filter || {};

  const W = 1040;
  const cardW = 286;
  const cardH = 80;
  const cardGap = 16;
  const topPad = 48;

  const leftCount = Math.max(1, dirty.length);
  const rightCount = Math.max(1, clean.length);
  const maxSideCount = Math.max(leftCount, rightCount);
  const sideStackH = maxSideCount * cardH + (maxSideCount - 1) * cardGap;

  // Center filter box + drop sink below it need ~260px height
  const contentH = Math.max(sideStackH, 260);
  const H = topPad + contentH + 30;

  const leftX = 20;
  const centerW = 236;
  const centerX = Math.round((W - centerW) / 2);
  const rightX = W - cardW - 20;

  const filterH = 122;
  const filterY = topPad + Math.max(0, Math.round((contentH - 244) / 2));
  const filterMidY = filterY + Math.round(filterH / 2);

  const sinkW = 236;
  const sinkH = 74;
  const sinkX = centerX;
  const sinkY = filterY + filterH + 48;

  const computePositions = (items) => {
    const n = Math.max(1, items.length);
    const totalH = n * cardH + (n - 1) * cardGap;
    const startY = topPad + Math.round((contentH - totalH) / 2);
    return items.map((item, idx) => ({
      item,
      y: startY + idx * (cardH + cardGap),
      midY: startY + idx * (cardH + cardGap) + Math.round(cardH / 2),
    }));
  };

  const dirtyPos = computePositions(dirty);
  const cleanPos = computePositions(clean);

  const maxRx = Math.max(...dirty.map((d) => d.rx_pps || d.rx_packets || 0), 1);
  const maxTx = Math.max(...clean.map((c) => c.tx_pps || c.tx_packets || 0), 1);
  const hasLiveFlow = (f.total_pps || 0) > 0;
  const hasDrops = (f.dropped_pps || 0) > 0 || (f.total_dropped || 0) > 0;

  // Column zone headers
  const parts = [];
  parts.push(`
    <defs>
      <marker id="arr-dirty" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" class="dp-arr-dirty"/>
      </marker>
      <marker id="arr-clean" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" class="dp-arr-clean"/>
      </marker>
      <marker id="arr-drop" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" class="dp-arr-drop"/>
      </marker>
    </defs>
  `);

  // Subtle column guide labels
  parts.push(`
    <g class="dp-headers">
      <text x="${leftX}" y="24" class="dp-col-head">DIRTY INGRESS &middot; FASTACL ON (${dirty.length})</text>
      <text x="${centerX + centerW / 2}" y="24" text-anchor="middle" class="dp-col-head">INLINE SCRUBBER</text>
      <text x="${rightX + cardW}" y="24" text-anchor="end" class="dp-col-head">CLEAN EGRESS &middot; FORWARDED (${clean.length})</text>
      <line x1="${leftX}" y1="34" x2="${leftX + cardW}" y2="34" class="dp-col-rule"/>
      <line x1="${centerX}" y1="34" x2="${centerX + centerW}" y2="34" class="dp-col-rule"/>
      <line x1="${rightX}" y1="34" x2="${rightX + cardW}" y2="34" class="dp-col-rule"/>
    </g>
  `);

  // Curves: Dirty -> Center filter
  for (let i = 0; i < dirtyPos.length; i++) {
    const { item, midY } = dirtyPos[i];
    const x1 = leftX + cardW;
    const y1 = midY;
    const x2 = centerX - 4;
    const spread = dirtyPos.length > 1 ? ((i / (dirtyPos.length - 1)) - 0.5) * 44 : 0;
    const y2 = filterMidY + spread;
    const cx1 = x1 + (x2 - x1) * 0.48;
    const cx2 = x2 - (x2 - x1) * 0.48;
    const sw = strokeWidthFor(item.rx_pps || item.rx_packets, maxRx);
    const activeCls = hasLiveFlow && (item.rx_pps || 0) > 0 ? " dp-flow-active" : "";
    const d = `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`;
    parts.push(`<path d="${d}" class="dp-line dp-line-dirty" stroke-width="${sw}" marker-end="url(#arr-dirty)"/>`);
    if (activeCls) {
      parts.push(`<path d="${d}" class="dp-pulse dp-pulse-dirty" stroke-width="2"/>`);
    }
  }

  // Curves: Center filter -> Clean egress
  const linkLabelsByTo = new Map();
  for (const lk of dp.links || []) {
    if (!linkLabelsByTo.has(lk.to)) linkLabelsByTo.set(lk.to, lk.label);
  }
  for (let i = 0; i < cleanPos.length; i++) {
    const { item, midY } = cleanPos[i];
    const x1 = centerX + centerW;
    const spread = cleanPos.length > 1 ? ((i / (cleanPos.length - 1)) - 0.5) * 44 : 0;
    const y1 = filterMidY + spread;
    const x2 = rightX - 4;
    const y2 = midY;
    const cx1 = x1 + (x2 - x1) * 0.48;
    const cx2 = x2 - (x2 - x1) * 0.48;
    const sw = strokeWidthFor(item.tx_pps || item.tx_packets, maxTx);
    const activeCls = hasLiveFlow && (item.tx_pps || 0) > 0 ? " dp-flow-active" : "";
    const d = `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`;
    parts.push(`<path d="${d}" class="dp-line dp-line-clean" stroke-width="${sw}" marker-end="url(#arr-clean)"/>`);
    if (activeCls) {
      parts.push(`<path d="${d}" class="dp-pulse dp-pulse-clean" stroke-width="2"/>`);
    }
    const label = linkLabelsByTo.get(item.name);
    if (label) {
      const lx = Math.round((x1 + x2) / 2);
      const ly = Math.round((y1 + y2) / 2) - 8;
      parts.push(`
        <g class="dp-link-tag">
          <rect x="${lx - 34}" y="${ly - 11}" width="68" height="17" rx="3" class="dp-tag-bg"/>
          <text x="${lx}" y="${ly + 1}" text-anchor="middle" class="dp-tag-text">${escapeHtml(label)}</text>
        </g>
      `);
    }
  }

  // Vertical branch: Center filter -> Dropped sink
  const dropCx = centerX + Math.round(centerW / 2);
  const dropLineD = `M ${dropCx} ${filterY + filterH} L ${dropCx} ${sinkY - 4}`;
  const dropSw = hasDrops ? 3.5 : 2;
  parts.push(`<path d="${dropLineD}" class="dp-line dp-line-drop" stroke-width="${dropSw}" marker-end="url(#arr-drop)"/>`);
  if (hasLiveFlow && (f.dropped_pps || 0) > 0) {
    parts.push(`<path d="${dropLineD}" class="dp-pulse dp-pulse-drop" stroke-width="2"/>`);
  }
  const dropPct = ((f.drop_ratio || 0) * 100).toFixed(1);
  parts.push(`
    <g class="dp-link-tag">
      <rect x="${dropCx + 10}" y="${filterY + filterH + 13}" width="84" height="20" rx="3" class="dp-drop-pill-bg"/>
      <text x="${dropCx + 52}" y="${filterY + filterH + 27}" text-anchor="middle" class="dp-drop-pill-text">${dropPct}% drop</text>
    </g>
  `);

  // Left boxes: Dirty Ingress Interfaces
  if (!dirtyPos.length) {
    const emptyY = topPad + Math.round((contentH - cardH) / 2);
    parts.push(`
      <g class="dp-empty-node">
        <rect x="${leftX}" y="${emptyY}" width="${cardW}" height="${cardH}" rx="6" class="dp-card-empty"/>
        <text x="${leftX + 14}" y="${emptyY + 30}" class="dp-node-title">No Dirty Ingress Enabled</text>
        <text x="${leftX + 14}" y="${emptyY + 50}" class="dp-node-sub">Toggle FastACL ON for an interface below</text>
      </g>
    `);
  } else {
    for (const { item, y } of dirtyPos) {
      const linkCls = item.link_up ? "dp-dot-up" : "dp-dot-down";
      const rateStr = item.rx_pps > 0
        ? `RX ${fmtPps(item.rx_pps)} · ${fmtBps(item.rx_bps)}`
        : `RX ${fmtCount(item.rx_packets)} pkts`;
      parts.push(`
        <g class="dp-node dp-node-dirty" data-swif="${item.sw_if_index}" tabindex="0" role="button" aria-label="Dirty ingress interface ${escapeHtml(item.name)}">
          <rect x="${leftX}" y="${y}" width="${cardW}" height="${cardH}" rx="6" class="dp-card dp-card-dirty"/>
          <circle cx="${leftX + 16}" cy="${y + 22}" r="4" class="${linkCls}"/>
          <text x="${leftX + 27}" y="${y + 26}" class="dp-node-title">${escapeHtml(truncate(item.name, 26))}</text>
          <text x="${leftX + 14}" y="${y + 45}" class="dp-node-sub">${escapeHtml(formatModeSub(item))}</text>
          <text x="${leftX + 14}" y="${y + 66}" class="dp-node-metric dp-metric-dirty">${escapeHtml(rateStr)}</text>
          <circle cx="${leftX + cardW}" cy="${y + cardH / 2}" r="4" class="dp-port dp-port-dirty"/>
        </g>
      `);
    }
  }

  // Center box: Spillway Engine
  parts.push(`
    <g class="dp-engine-node">
      <rect x="${centerX}" y="${filterY}" width="${centerW}" height="${filterH}" rx="6" class="dp-card-engine"/>
      <text x="${centerX + 16}" y="${filterY + 27}" class="dp-engine-title">Spillway</text>
      <text x="${centerX + centerW - 16}" y="${filterY + 26}" text-anchor="end" class="dp-engine-mode">${f.tuple_merge ? "TupleMerge" : "Plain TSS"}</text>
      <line x1="${centerX + 16}" y1="${filterY + 38}" x2="${centerX + centerW - 16}" y2="${filterY + 38}" class="dp-engine-rule"/>
      <text x="${centerX + 16}" y="${filterY + 59}" class="dp-engine-metric">${escapeHtml(fmtPps(f.total_pps))} in</text>
      <text x="${centerX + 16}" y="${filterY + 78}" class="dp-engine-sub">${escapeHtml(fmtBps(f.total_l1_bps))} L1 &middot; ${escapeHtml(fmtCount(f.total_processed))} pkts</text>
      <text x="${centerX + 16}" y="${filterY + 104}" class="dp-engine-rules">${f.rules_count ?? 0} rules (${f.drop_rules_count ?? 0} drop, ${f.permit_rules_count ?? 0} permit) &middot; ${f.tuples_count ?? 0} tuples</text>
      <circle cx="${centerX}" cy="${filterMidY}" r="4" class="dp-port dp-port-engine"/>
      <circle cx="${centerX + centerW}" cy="${filterMidY}" r="4" class="dp-port dp-port-engine"/>
      <circle cx="${dropCx}" cy="${filterY + filterH}" r="4" class="dp-port dp-port-drop"/>
    </g>
  `);

  // Bottom center box: Dropped / Mitigated Sink
  parts.push(`
    <g class="dp-sink-node">
      <rect x="${sinkX}" y="${sinkY}" width="${sinkW}" height="${sinkH}" rx="6" class="dp-card-sink"/>
      <text x="${sinkX + 16}" y="${sinkY + 24}" class="dp-sink-label">DROPPED / MITIGATED</text>
      <text x="${sinkX + 16}" y="${sinkY + 46}" class="dp-sink-metric">${escapeHtml(fmtPps(f.dropped_pps))} &middot; ${escapeHtml(fmtBps(f.dropped_l1_bps))}</text>
      <text x="${sinkX + 16}" y="${sinkY + 63}" class="dp-sink-sub">${escapeHtml(fmtCount(f.total_dropped))} packets discarded inline</text>
    </g>
  `);

  // Right boxes: Clean Egress Interfaces
  if (!cleanPos.length) {
    const emptyY = topPad + Math.round((contentH - cardH) / 2);
    parts.push(`
      <g class="dp-empty-node">
        <rect x="${rightX}" y="${emptyY}" width="${cardW}" height="${cardH}" rx="6" class="dp-card-empty"/>
        <text x="${rightX + 14}" y="${emptyY + 30}" class="dp-node-title">No Clean Egress Interface</text>
        <text x="${rightX + 14}" y="${emptyY + 50}" class="dp-node-sub">Bring up an egress interface in VPP</text>
      </g>
    `);
  } else {
    for (const { item, y } of cleanPos) {
      const linkCls = item.link_up ? "dp-dot-up" : "dp-dot-down";
      const rateStr = item.tx_pps > 0
        ? `TX ${fmtPps(item.tx_pps)} · ${fmtBps(item.tx_bps)}`
        : `TX ${fmtCount(item.tx_packets)} pkts`;
      parts.push(`
        <g class="dp-node dp-node-clean" data-swif="${item.sw_if_index}" tabindex="0" role="button" aria-label="Clean egress interface ${escapeHtml(item.name)}">
          <rect x="${rightX}" y="${y}" width="${cardW}" height="${cardH}" rx="6" class="dp-card dp-card-clean"/>
          <circle cx="${rightX + 16}" cy="${y + 22}" r="4" class="${linkCls}"/>
          <text x="${rightX + 27}" y="${y + 26}" class="dp-node-title">${escapeHtml(truncate(item.name, 26))}</text>
          <text x="${rightX + 14}" y="${y + 45}" class="dp-node-sub">${escapeHtml(formatModeSub(item))}</text>
          <text x="${rightX + 14}" y="${y + 66}" class="dp-node-metric dp-metric-clean">${escapeHtml(rateStr)}</text>
          <circle cx="${rightX}" cy="${y + cardH / 2}" r="4" class="dp-port dp-port-clean"/>
        </g>
      `);
    }
  }

  containerEl.innerHTML = `<svg class="datapath-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Dirty ingress to Spillway to clean egress traffic diagram">${parts.join("")}</svg>`;

  if (onSelectInterface) {
    containerEl.querySelectorAll(".dp-node[data-swif]").forEach((el) => {
      const select = () => onSelectInterface(Number(el.dataset.swif));
      el.addEventListener("click", select);
      el.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          select();
        }
      });
    });
  }
}
