// SPDX-License-Identifier: Apache-2.0
// Formatting helpers, protocol/flag tables, SVG icons, and FlowSpec v2 token renderers.

export const PROTO_NAMES = {
  1: "ICMP",
  2: "IGMP",
  4: "IPIP",
  6: "TCP",
  17: "UDP",
  41: "IPv6",
  47: "GRE",
  50: "ESP",
  51: "AH",
  58: "ICMPv6",
  89: "OSPF",
  132: "SCTP",
};

export const TCP_BITS = [
  { name: "FIN", bit: 0x01 },
  { name: "SYN", bit: 0x02 },
  { name: "RST", bit: 0x04 },
  { name: "PSH", bit: 0x08 },
  { name: "ACK", bit: 0x10 },
  { name: "URG", bit: 0x20 },
  { name: "ECE", bit: 0x40 },
  { name: "CWR", bit: 0x80 },
];

export const FRAG_BITS = [
  { name: "DF", label: "Don't Frag", bit: 0x01 },
  { name: "ISF", label: "Is Frag", bit: 0x02 },
  { name: "FF", label: "First Frag", bit: 0x04 },
  { name: "LF", label: "Last Frag", bit: 0x08 },
];

export const ICONS = {
  grip: `<svg viewBox="0 0 16 16" width="14" height="14" fill="currentColor" aria-hidden="true"><circle cx="5.5" cy="3.5" r="1.15"/><circle cx="10.5" cy="3.5" r="1.15"/><circle cx="5.5" cy="8" r="1.15"/><circle cx="10.5" cy="8" r="1.15"/><circle cx="5.5" cy="12.5" r="1.15"/><circle cx="10.5" cy="12.5" r="1.15"/></svg>`,
  up: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="18 15 12 9 6 15"/></svg>`,
  down: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>`,
  edit: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4Z"/></svg>`,
  clone: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
  terminal: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  trash: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>`,
  check: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`,
  alert: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`,
  info: `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`,
  shield: `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
};

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export async function copyToClipboard(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand("copy");
  ta.remove();
  if (!ok) throw new Error("Copy failed");
}

export function fmtCount(n) {
  const num = Number(n) || 0;
  if (num >= 1e12) return `${(num / 1e12).toFixed(2)}T`;
  if (num >= 1e9) return `${(num / 1e9).toFixed(2)}G`;
  if (num >= 1e6) return `${(num / 1e6).toFixed(2)}M`;
  if (num >= 1e3) return `${(num / 1e3).toFixed(1)}K`;
  return String(Math.round(num));
}

export function fmtBytes(n) {
  const num = Number(n) || 0;
  if (num >= 1e12) return `${(num / 1e12).toFixed(2)} TB`;
  if (num >= 1e9) return `${(num / 1e9).toFixed(2)} GB`;
  if (num >= 1e6) return `${(num / 1e6).toFixed(2)} MB`;
  if (num >= 1e3) return `${(num / 1e3).toFixed(1)} KB`;
  return `${Math.round(num)} B`;
}

export function fmtPps(pps) {
  const num = Number(pps) || 0;
  if (num >= 1e6) return `${(num / 1e6).toFixed(2)} Mpps`;
  if (num >= 1e3) return `${(num / 1e3).toFixed(1)} kpps`;
  return `${num.toFixed(num > 0 && num < 10 ? 1 : 0)} pps`;
}

export function fmtBps(bps) {
  const num = Number(bps) || 0;
  if (num >= 1e9) return `${(num / 1e9).toFixed(2)} Gbps`;
  if (num >= 1e6) return `${(num / 1e6).toFixed(2)} Mbps`;
  if (num >= 1e3) return `${(num / 1e3).toFixed(1)} kbps`;
  return `${Math.round(num)} bps`;
}

export function fmtDuration(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  if (s >= 60) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${s}s`;
}

export function fmtTime(ts) {
  if (!ts) return "—";
  try {
    return new Date(Number(ts) * 1000).toLocaleString();
  } catch {
    return String(ts);
  }
}

export function fmtRange(r) {
  if (!r || !Array.isArray(r)) return "";
  return r[0] === r[1] ? `${r[0]}` : `${r[0]}-${r[1]}`;
}

export function fmtProto(proto) {
  if (proto === null || proto === undefined) return "";
  const name = PROTO_NAMES[proto];
  return name ? `${name} (${proto})` : `proto ${proto}`;
}

export function fmtBitmaskShort(value, mask, bitsDef) {
  const effMask = mask || value;
  const parts = [];
  for (const b of bitsDef) {
    if (effMask & b.bit) {
      parts.push(value & b.bit ? b.name : `!${b.name}`);
    }
  }
  return parts.length
    ? parts.join(" ")
    : `0x${value.toString(16).padStart(2, "0")}/0x${mask.toString(16).padStart(2, "0")}`;
}

export function renderMatchTokens(match, { includePrefixes = false } = {}) {
  const tokens = [];
  const negSet = new Set(Array.isArray(match.negate) ? match.negate : []);
  const push = (field, label, value, title = "") => {
    const isNeg = negSet.has(field);
    const titleAttr = title ? ` title="${escapeHtml(title)}"` : "";
    const negPrefix = isNeg ? "!" : "";
    tokens.push(
      `<span class="mtok${isNeg ? " mtok-neg" : ""}"${titleAttr}><span class="mtok-k">${escapeHtml(negPrefix + label)}</span><span class="mtok-v">${escapeHtml(value)}</span></span>`
    );
  };

  if (includePrefixes) {
    const isV6 = match.ip_version === 6;
    tokens.push(`<span class="stamp ${isV6 ? "stamp-v6" : "stamp-v4"}">${isV6 ? "v6" : "v4"}</span>`);
    if (match.dst) push("dst", "dst", match.dst);
    if (match.src) push("src", "src", match.src);
    if (match.dst_ipset_id !== null && match.dst_ipset_id !== undefined) {
      push("dst_ipset", "dst-set", `@${match.dst_ipset_name || match.dst_ipset_id}`);
    }
    if (match.src_ipset_id !== null && match.src_ipset_id !== undefined) {
      push("src_ipset", "src-set", `@${match.src_ipset_name || match.src_ipset_id}`);
    }
  }

  if (match.proto !== null && match.proto !== undefined) push("proto", "proto", fmtProto(match.proto));
  if (match.dst_port) push("dst_port", "dport", fmtRange(match.dst_port));
  if (match.src_port) push("src_port", "sport", fmtRange(match.src_port));
  if (match.either_port) push("either_port", "port", fmtRange(match.either_port));
  if (match.icmp_type !== null && match.icmp_type !== undefined) push("icmp_type", "icmp-t", match.icmp_type);
  if (match.icmp_code !== null && match.icmp_code !== undefined) push("icmp_code", "icmp-c", match.icmp_code);
  if (match.tcp_flags) {
    const hex = `value 0x${match.tcp_flags.value.toString(16).padStart(2, "0")} mask 0x${match.tcp_flags.mask.toString(16).padStart(2, "0")}`;
    push("tcp_flags", "tcp", fmtBitmaskShort(match.tcp_flags.value, match.tcp_flags.mask, TCP_BITS), hex);
  }
  if (match.pkt_len) push("pkt_len", "len", `${fmtRange(match.pkt_len)}B`);
  if (match.dscp !== null && match.dscp !== undefined) push("dscp", "dscp", match.dscp);
  if (match.ttl) push("ttl", "ttl", fmtRange(match.ttl));
  if (match.ip_id) push("ip_id", "ip-id", fmtRange(match.ip_id));
  if (match.vlan !== null && match.vlan !== undefined) push("vlan", "vlan", match.vlan);
  if (match.fragment) {
    const hex = `flags 0x${match.fragment.flags.toString(16)} mask 0x${match.fragment.mask.toString(16)}`;
    push("fragment", "frag", fmtBitmaskShort(match.fragment.flags, match.fragment.mask, FRAG_BITS), hex);
  }
  if (Array.isArray(match.offsets) && match.offsets.length) {
    for (const t of match.offsets) {
      const bitLen = Number(t.bit_len) || 8;
      const bitOff = Number(t.bit_offset) || 0;
      const byteOff = Number(t.byte_offset) || 0;
      const pos = bitOff ? `${byteOff}.${bitOff}` : String(byteOff);
      const lenStr = bitOff === 0 && bitLen % 8 === 0 ? `${bitLen / 8}B` : `${bitLen}b`;
      const valStr = typeof t.value === "string" ? t.value : `0x${Number(t.value || 0).toString(16)}`;
      const maskStr = t.mask && t.mask !== "0" && t.mask !== "0x0" ? `/${t.mask}` : "";
      push("offsets", "offset", `${t.base}+${pos}/${lenStr}=${valStr}${maskStr}`);
    }
  }
  if (match.substr) {
    const d = match.substr_max_depth ? ` (<= ${match.substr_max_depth}B)` : "";
    push("substr", "substr", `"${match.substr}"${d}`);
  }

  if (!tokens.length) {
    return `<span class="prefix-any">any L4 / header</span>`;
  }
  return tokens.join("");
}

export function buildCliPreview(spec, ipsetNames = {}) {
  const m = spec.match || {};
  const a = spec.action || { type: "drop" };
  const neg = new Set(Array.isArray(m.negate) ? m.negate : []);
  const isV6 = Number(m.ip_version) === 6;
  const parts = ["fastacl rule add", "order", String(spec.order ?? 100)];
  const add = (field, ...toks) => {
    if (neg.has(field)) parts.push("not");
    parts.push(...toks);
  };

  if (m.dst) add("dst", isV6 ? "dst6" : "dst", m.dst);
  if (m.src) add("src", isV6 ? "src6" : "src", m.src);
  if (m.dst_ipset_id !== null && m.dst_ipset_id !== undefined && m.dst_ipset_id !== "") {
    add("dst_ipset", "dst-set", ipsetNames[m.dst_ipset_id] || String(m.dst_ipset_id));
  }
  if (m.src_ipset_id !== null && m.src_ipset_id !== undefined && m.src_ipset_id !== "") {
    add("src_ipset", "src-set", ipsetNames[m.src_ipset_id] || String(m.src_ipset_id));
  }
  if (m.proto !== null && m.proto !== undefined && m.proto !== "") add("proto", "proto", String(m.proto));
  if (m.dst_port) add("dst_port", "dst-port", Array.isArray(m.dst_port) ? fmtRange(m.dst_port) : String(m.dst_port));
  if (m.src_port) add("src_port", "src-port", Array.isArray(m.src_port) ? fmtRange(m.src_port) : String(m.src_port));
  if (m.either_port) add("either_port", "either-port", Array.isArray(m.either_port) ? fmtRange(m.either_port) : String(m.either_port));
  if (m.icmp_type !== null && m.icmp_type !== undefined && m.icmp_type !== "") add("icmp_type", "icmp-type", String(m.icmp_type));
  if (m.icmp_code !== null && m.icmp_code !== undefined && m.icmp_code !== "") add("icmp_code", "icmp-code", String(m.icmp_code));
  if (m.tcp_flags) {
    const v = Number(m.tcp_flags.value) || 0;
    const mk = Number(m.tcp_flags.mask) || 0;
    add("tcp_flags", "tcp-flags", "value", `0x${v.toString(16).padStart(2, "0")}`, "mask", `0x${mk.toString(16).padStart(2, "0")}`);
  }
  if (m.pkt_len) add("pkt_len", "pkt-len", Array.isArray(m.pkt_len) ? fmtRange(m.pkt_len) : String(m.pkt_len));
  if (m.dscp !== null && m.dscp !== undefined && m.dscp !== "") add("dscp", "dscp", String(m.dscp));
  if (m.ttl) add("ttl", "ttl", Array.isArray(m.ttl) ? fmtRange(m.ttl) : String(m.ttl));
  if (m.ip_id) add("ip_id", "ip-id", Array.isArray(m.ip_id) ? fmtRange(m.ip_id) : String(m.ip_id));
  if (m.vlan !== null && m.vlan !== undefined && m.vlan !== "") add("vlan", "vlan", String(m.vlan));
  if (m.fragment) {
    const fl = Number(m.fragment.flags) || 0;
    const mk = Number(m.fragment.mask) || 0;
    if (fl === mk) add("fragment", "fragment", `0x${fl.toString(16)}`);
    else add("fragment", "fragment", "flags", `0x${fl.toString(16)}`, "mask", `0x${mk.toString(16)}`);
  }
  if (Array.isArray(m.offsets)) {
    m.offsets.forEach((t, idx) => {
      const bitLen = Number(t.bit_len) || 8;
      const bitOff = Number(t.bit_offset) || 0;
      const byteOff = Number(t.byte_offset) || 0;
      const pos = bitOff ? `${byteOff}.${bitOff}` : String(byteOff);
      const val = String(t.value ?? "0x0").trim() || "0x0";
      const mask = String(t.mask ?? "").trim();
      if (idx === 0 && neg.has("offsets")) parts.push("not");
      if (bitOff === 0 && bitLen % 8 === 0) {
        parts.push("offset", t.base || "payload", pos, "bytes", String(bitLen / 8), "value", val);
      } else {
        parts.push("offset", t.base || "payload", pos, "bits", String(bitLen), "value", val);
      }
      if (mask && mask !== "0" && mask !== "0x0") parts.push("mask", mask);
    });
  }
  if (m.substr) {
    const toks = ["substr", m.substr];
    if (Number(m.substr_max_depth) > 0) toks.push("depth", String(m.substr_max_depth));
    add("substr", ...toks);
  }

  parts.push("action", a.type || "drop");
  if (a.shadow) parts.push("shadow");
  if (Number(a.rate_pps) > 0) parts.push("rate-pps", String(a.rate_pps));
  if (Number(a.rate_bps) > 0) parts.push("rate-bps", String(a.rate_bps));
  if (Number(a.burst_packets) > 0) parts.push("burst-pkts", String(a.burst_packets));
  if (Number(a.burst_bytes) > 0) parts.push("burst-bytes", String(a.burst_bytes));
  if (Number(a.per_src_pps) > 0) parts.push("per-src-pps", String(a.per_src_pps));
  if (Number(a.per_src_burst) > 0) parts.push("per-src-burst", String(a.per_src_burst));
  if (a.set_dscp !== null && a.set_dscp !== undefined && a.set_dscp !== "") {
    parts.push("set-dscp", String(a.set_dscp));
  }
  if (a.redirect_sw_if_index !== null && a.redirect_sw_if_index !== undefined && a.redirect_sw_if_index !== "") {
    parts.push("redirect-if", String(a.redirect_sw_if_index));
  }
  if (Number(a.ttl_sec) > 0) parts.push("ttl-sec", String(a.ttl_sec));
  if (Number(a.sample_ratio) > 0) {
    parts.push("sample", String(a.sample_ratio));
    if (Number(a.sample_group) > 0) parts.push("group", String(a.sample_group));
  }
  return parts.join(" ");
}
