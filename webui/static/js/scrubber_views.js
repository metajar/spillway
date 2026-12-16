// SPDX-License-Identifier: Apache-2.0
// Controllers for Active Scrubbing, IP Sets & Feeds, VIPs/Anomaly/BGP, Packet Lab & Auto-Sig,
// Snapshots/Rollback, NIC Hardware Offload, Multi-Node Cluster Sync, RBAC, and Audit Log.

import { api } from "./api.js";
import { TCP_BITS, copyToClipboard, escapeHtml, fmtBps, fmtCount, fmtPps, fmtTime } from "./format.js";

export class ScrubberViews {
  constructor({ onMutated, confirm, toast }) {
    this.onMutated = onMutated;
    this.confirm = confirm;
    this.toast = toast;
    this.lastSuggestedRule = null;
    this.scrubDirty = false;
    this._bindAll();
  }

  _bindAll() {
    this._bindScrubbing();
    this._bindIpsetsAndFeeds();
    this._bindAutomationAndBgp();
    this._bindLabAndAutoSig();
    this._bindAdminAndCluster();
  }

  // =========================================================================
  // 1. ACTIVE SCRUBBING (inside Datapath tab)
  // =========================================================================

  _bindScrubbing() {
    document.getElementById("scrub-config-form")?.addEventListener("input", () => {
      this.scrubDirty = true;
    });
    document.getElementById("scrub-config-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        syn_cookie_enabled: document.getElementById("sc-syn-cookie").checked,
        dns_tc_enabled: document.getElementById("sc-dns-tc").checked,
        udp_knock_enabled: document.getElementById("sc-udp-knock").checked,
        tunnel_decap_enabled: document.getElementById("sc-tunnel-decap").checked,
        verified_ttl_sec: Number(document.getElementById("sc-verified-ttl").value || 300),
        udp_knock_window_ms: Number(document.getElementById("sc-knock-window").value || 5000),
        syn_dst_ipset_id: document.getElementById("sc-syn-ipset").value || null,
        dns_dst_ipset_id: document.getElementById("sc-dns-ipset").value || null,
        udp_knock_dst_ipset_id: document.getElementById("sc-udp-ipset").value || null,
      };
      try {
        await api.setScrub(payload);
        this.scrubDirty = false;
        this.toast("Active scrubbing configuration saved", "success");
        await this.refreshScrub();
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });
  }

  async refreshScrub(ipsets = null) {
    const [scrubRes, setsRes] = await Promise.all([
      api.getScrub(),
      ipsets ? Promise.resolve({ ipsets }) : api.listIpsets(),
    ]);
    const cfg = scrubRes.scrub || {};
    const c = scrubRes.counters || {};
    const sets = setsRes.ipsets || [];

    const setOpts =
      `<option value="">All destinations</option>` +
      sets.map((s) => `<option value="${s.set_id}">@${escapeHtml(s.name)} (${s.is_ip6 ? "IPv6" : "IPv4"})</option>`).join("");
    for (const [id, key] of [
      ["sc-syn-ipset", "syn_dst_ipset_id"],
      ["sc-dns-ipset", "dns_dst_ipset_id"],
      ["sc-udp-ipset", "udp_knock_dst_ipset_id"],
    ]) {
      const sel = document.getElementById(id);
      if (sel) {
        const unsaved = sel.value;
        sel.innerHTML = setOpts;
        const saved = cfg[key] === null || cfg[key] === undefined ? "" : String(cfg[key]);
        sel.value = this.scrubDirty ? unsaved : saved;
      }
    }

    // Polling must not revert edits that have not been applied yet.
    if (!this.scrubDirty) {
      document.getElementById("sc-syn-cookie").checked = !!cfg.syn_cookie_enabled;
      document.getElementById("sc-dns-tc").checked = !!cfg.dns_tc_enabled;
      document.getElementById("sc-udp-knock").checked = !!cfg.udp_knock_enabled;
      document.getElementById("sc-tunnel-decap").checked = !!cfg.tunnel_decap_enabled;
      document.getElementById("sc-verified-ttl").value = String(cfg.verified_ttl_sec ?? 300);
      document.getElementById("sc-knock-window").value = String(cfg.udp_knock_window_ms ?? 5000);
    }

    const metrics = [
      ["SYN Challenges", fmtCount(c.syn_challenges_sent)],
      ["SYN Passed / Failed", `${fmtCount(c.syn_cookies_passed)} / ${fmtCount(c.syn_cookies_failed)}`],
      ["DNS TC=1 Sent", fmtCount(c.dns_tc_sent)],
      ["UDP Knock Drop / Ver", `${fmtCount(c.udp_knock_dropped)} / ${fmtCount(c.udp_knock_verified)}`],
      ["Policed / Per-Src RL", `${fmtCount(c.total_policed)} / ${fmtCount(c.total_per_src_rl)}`],
      ["Shadow / Redirect", `${fmtCount(c.total_shadow)} / ${fmtCount(c.total_redirected)}`],
    ];
    const bar = document.getElementById("scrub-counters-row");
    if (bar) {
      bar.innerHTML = metrics
        .map(
          ([lbl, val]) =>
            `<div class="scrub-stat"><span class="scrub-stat-label">${escapeHtml(lbl)}</span><span class="scrub-stat-val mono">${escapeHtml(val)}</span></div>`
        )
        .join("");
    }
  }

  // =========================================================================
  // 2. NAMED IP SETS & THREAT FEEDS
  // =========================================================================

  _bindIpsetsAndFeeds() {
    document.getElementById("ipset-create-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = document.getElementById("ipset-name").value.trim();
      const is_ip6 = document.getElementById("ipset-family").value === "6";
      const rawEntries = document.getElementById("ipset-initial-entries").value.trim();
      const entries = rawEntries ? rawEntries.split(/[\s,;]+/).filter(Boolean) : [];
      try {
        await api.createIpset({ name, is_ip6, entries });
        document.getElementById("ipset-name").value = "";
        document.getElementById("ipset-initial-entries").value = "";
        this.toast(`IP set @${name} created`, "success");
        await this.refreshIpsetsAndFeeds();
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("ipsets-tbody")?.addEventListener("click", async (e) => {
      const addBtn = e.target.closest("[data-ipset-add]");
      if (addBtn) {
        const sid = Number(addBtn.dataset.ipsetAdd);
        const input = document.getElementById(`ipset-pfx-${sid}`);
        const prefix = input?.value.trim();
        if (!prefix) return;
        try {
          await api.updateIpsetEntries(sid, { prefix, is_add: true });
          input.value = "";
          this.toast("Prefix(es) added to IP set", "success");
          await this.refreshIpsetsAndFeeds();
        } catch (err) {
          this.toast(err.message, "error");
        }
        return;
      }
      const rmPfx = e.target.closest("[data-ipset-rm-pfx]");
      if (rmPfx) {
        const sid = Number(rmPfx.dataset.setId);
        const prefix = rmPfx.dataset.ipsetRmPfx;
        try {
          await api.updateIpsetEntries(sid, { prefix, is_add: false });
          this.toast(`Removed ${prefix}`, "info");
          await this.refreshIpsetsAndFeeds();
        } catch (err) {
          this.toast(err.message, "error");
        }
        return;
      }
      const clrBtn = e.target.closest("[data-ipset-clear]");
      if (clrBtn) {
        const sid = Number(clrBtn.dataset.ipsetClear);
        if (!(await this.confirm("Clear IP Set", `Remove every prefix from IP set #${sid}? Rules that reference it will stop matching them.`))) return;
        try {
          await api.clearIpset(sid);
          this.toast("IP set cleared", "success");
          await this.refreshIpsetsAndFeeds();
        } catch (err) {
          this.toast(err.message, "error");
        }
        return;
      }
      const delBtn = e.target.closest("[data-ipset-del]");
      if (delBtn) {
        const sid = Number(delBtn.dataset.ipsetDel);
        const ok = await this.confirm("Delete IP Set", `Delete IP set #${sid}? Rules referencing it must be removed first.`);
        if (!ok) return;
        try {
          await api.deleteIpset(sid);
          this.toast("IP set deleted", "success");
          await this.refreshIpsetsAndFeeds();
          await this.onMutated();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });

    document.getElementById("feed-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        name: document.getElementById("feed-name").value.trim(),
        ipset_name: document.getElementById("feed-ipset-name").value.trim(),
        is_ip6: document.getElementById("feed-family").value === "6",
        url: document.getElementById("feed-url").value.trim(),
        inline_cidrs: document.getElementById("feed-inline").value,
      };
      try {
        const res = await api.saveFeed(payload);
        this.toast(`Threat feed "${res.feed.name}" saved`, "success");
        document.getElementById("feed-form").reset();
        await this.refreshIpsetsAndFeeds();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("feeds-tbody")?.addEventListener("click", async (e) => {
      const syncBtn = e.target.closest("[data-feed-sync]");
      if (syncBtn) {
        const fid = Number(syncBtn.dataset.feedSync);
        syncBtn.disabled = true;
        try {
          const res = await api.syncFeed(fid);
          this.toast(`Synced ${res.synced_count} prefixes into @${res.ipset_name}`, "success");
          await this.refreshIpsetsAndFeeds();
          await this.onMutated();
        } catch (err) {
          this.toast(err.message, "error");
          await this.refreshIpsetsAndFeeds().catch(() => {});
        } finally {
          syncBtn.disabled = false;
        }
        return;
      }
      const delBtn = e.target.closest("[data-feed-del]");
      if (delBtn) {
        const fid = Number(delBtn.dataset.feedDel);
        if (!(await this.confirm("Delete Threat Feed", `Delete threat feed #${fid}?`))) return;
        try {
          await api.deleteFeed(fid);
          this.toast("Threat feed deleted", "success");
          await this.refreshIpsetsAndFeeds();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });
  }

  async refreshIpsetsAndFeeds() {
    const [setsRes, feedsRes] = await Promise.all([api.listIpsets(), api.listFeeds()]);
    const sets = setsRes.ipsets || [];
    const feeds = feedsRes.feeds || [];

    const tbody = document.getElementById("ipsets-tbody");
    if (tbody) {
      if (!sets.length) {
        tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No named IP sets created yet.</td></tr>`;
      } else {
        const typed = [...tbody.querySelectorAll("input")].filter((i) => i.value || i === document.activeElement);
        const focusedId = document.activeElement?.id;
        tbody.innerHTML = sets
          .map((s) => {
            const entries = s.entries || [];
            const chips = entries.length
              ? entries
                  .slice(0, 20)
                  .map(
                    (p) =>
                      `<span class="mtok mono"><span class="mtok-v">${escapeHtml(p)}</span><button type="button" class="chip-x" data-set-id="${s.set_id}" data-ipset-rm-pfx="${escapeHtml(p)}" title="Remove ${escapeHtml(p)}">&times;</button></span>`
                  )
                  .join("") + (entries.length > 20 ? `<span class="hint">+${entries.length - 20} more</span>` : "")
              : `<span class="prefix-any">empty</span>`;
            return `
            <tr>
              <td class="mono">${s.set_id}</td>
              <td class="mono"><strong>@${escapeHtml(s.name)}</strong></td>
              <td><span class="stamp ${s.is_ip6 ? "stamp-v6" : "stamp-v4"}">${s.is_ip6 ? "IPv6" : "IPv4"}</span> <span class="mono">(${s.n_entries})</span></td>
              <td>
                <div class="match-list">${chips}</div>
                <div class="inline-entry-row mt-xs">
                  <input id="ipset-pfx-${s.set_id}" type="text" class="mono input-xs" placeholder="${s.is_ip6 ? "2001:db8:bad::/48" : "203.0.113.0/24"}">
                  <button type="button" class="btn btn-secondary btn-xs" data-ipset-add="${s.set_id}">Add CIDR</button>
                </div>
              </td>
              <td class="num">
                <button type="button" class="btn btn-ghost btn-xs" data-ipset-clear="${s.set_id}">Clear</button>
                <button type="button" class="btn btn-danger-ghost btn-xs" data-ipset-del="${s.set_id}">Delete</button>
              </td>
            </tr>`;
          })
          .join("");
        // Polling re-renders the table; keep what the user is typing.
        for (const old of typed) {
          const input = document.getElementById(old.id);
          if (!input) continue;
          input.value = old.value;
          if (old.id === focusedId) input.focus();
        }
      }
    }

    const ftbody = document.getElementById("feeds-tbody");
    if (ftbody) {
      if (!feeds.length) {
        ftbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No threat feed subscriptions configured.</td></tr>`;
      } else {
        ftbody.innerHTML = feeds
          .map(
            (f) => `
          <tr>
            <td><strong>${escapeHtml(f.name)}</strong></td>
            <td class="mono">@${escapeHtml(f.ipset_name)} <span class="stamp ${f.is_ip6 ? "stamp-v6" : "stamp-v4"}">${f.is_ip6 ? "v6" : "v4"}</span></td>
            <td class="mono">${escapeHtml(f.url || "(inline list)")}</td>
            <td class="mono">${f.last_count} prefixes</td>
            <td><span class="stamp ${f.last_status === "ok" ? "stamp-permit" : f.last_status === "never" ? "stamp-neutral" : "stamp-drop"}">${escapeHtml(f.last_status)}</span></td>
            <td class="num">
              <button type="button" class="btn btn-primary btn-xs" data-feed-sync="${f.id}">Sync Now</button>
              <button type="button" class="btn btn-danger-ghost btn-xs" data-feed-del="${f.id}">Delete</button>
            </td>
          </tr>`
          )
          .join("");
      }
    }
  }

  // =========================================================================
  // 3. PROTECTED VIPS, ANOMALY ENGINE, INCIDENTS & BGP FLOWSPEC / DIVERSION
  // =========================================================================

  _bindAutomationAndBgp() {
    document.getElementById("vip-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        name: document.getElementById("vip-name").value.trim(),
        cidr: document.getElementById("vip-cidr").value.trim(),
        description: document.getElementById("vip-desc").value.trim(),
        pps_threshold: Number(document.getElementById("vip-pps").value || 50000),
        bps_threshold: Number(document.getElementById("vip-bps").value || 100000000),
        drop_ratio_threshold: Number(document.getElementById("vip-drop-ratio").value || 0.25),
        auto_mitigate: document.getElementById("vip-auto").checked,
        syn_cookie_on_attack: document.getElementById("vip-syn").checked,
        dns_tc_on_attack: document.getElementById("vip-dns").checked,
        udp_knock_on_attack: document.getElementById("vip-udp").checked,
        bgp_divert_enabled: document.getElementById("vip-bgp").checked,
      };
      try {
        await api.saveVip(payload);
        this.toast(`VIP profile "${payload.name}" saved`, "success");
        document.getElementById("vip-form").reset();
        await this.refreshAutomation();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("run-anomaly-btn")?.addEventListener("click", async () => {
      try {
        const res = await api.evaluateAnomaly({});
        this.toast(
          `Evaluated ${res.evaluated_vips} VIP(s): ${res.new_incidents.length} new incident(s)`,
          res.new_incidents.length ? "error" : "success"
        );
        await this.refreshAutomation();
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("vips-tbody")?.addEventListener("click", async (e) => {
      const delBtn = e.target.closest("[data-vip-del]");
      if (delBtn) {
        if (!(await this.confirm("Delete VIP Profile", "Stop protecting this VIP and delete its profile?"))) return;
        try {
          await api.deleteVip(Number(delBtn.dataset.vipDel));
          this.toast("VIP profile removed", "success");
          await this.refreshAutomation();
        } catch (err) {
          this.toast(err.message, "error");
        }
        return;
      }
      const simBtn = e.target.closest("[data-vip-sim]");
      if (simBtn) {
        const name = simBtn.dataset.vipSim;
        try {
          const res = await api.evaluateAnomaly({
            simulated_telemetry: { [name]: { pps: 9999999, bps: 99999999999, drop_ratio: 0.85 } },
          });
          this.toast(`Simulated attack drill on ${name}: ${res.new_incidents.length} incident(s) opened`, "info");
          await this.refreshAutomation();
          await this.onMutated();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });

    document.getElementById("incidents-tbody")?.addEventListener("click", async (e) => {
      const resBtn = e.target.closest("[data-inc-resolve]");
      if (!resBtn) return;
      if (!(await this.confirm("Resolve Incident", "Withdraw the rules and BGP announcements installed for this incident?"))) return;
      try {
        const res = await api.resolveIncident(Number(resBtn.dataset.incResolve));
        this.toast(`Incident resolved (${res.removed_rules.length} auto-rule(s) withdrawn)`, "success");
        await this.refreshAutomation();
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("gobgp-refresh-btn")?.addEventListener("click", async () => {
      try {
        await this.refreshAutomation();
        this.toast("GoBGP status refreshed", "info");
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("bgp-peer-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        name: document.getElementById("bgp-name").value.trim(),
        neighbor_address: document.getElementById("bgp-neighbor-ip").value.trim(),
        local_asn: Number(document.getElementById("bgp-local-asn").value || 65001),
        peer_asn: Number(document.getElementById("bgp-peer-asn").value || 65000),
        ebgp_multihop_ttl: Number(document.getElementById("bgp-multihop").value || 0),
        next_hop: document.getElementById("bgp-nexthop").value.trim(),
        community: document.getElementById("bgp-community").value.trim(),
      };
      try {
        const res = await api.saveBgpPeer(payload);
        const msg = res.live_synced
          ? `GoBGP neighbor "${payload.name}" (${payload.neighbor_address}) synced live`
          : `Saved "${payload.name}" (GoBGP sync pending: ${res.live_error || "offline"})`;
        this.toast(msg, res.live_synced ? "success" : "info");
        await this.refreshAutomation();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("bgp-peers-tbody")?.addEventListener("click", async (e) => {
      const delBtn = e.target.closest("[data-bgp-del]");
      if (delBtn) {
        if (!(await this.confirm("Delete GoBGP Neighbor", "Remove this neighbor? Its BGP session will be torn down."))) return;
        try {
          await api.deleteBgpPeer(Number(delBtn.dataset.bgpDel));
          this.toast("GoBGP neighbor removed", "success");
          await this.refreshAutomation();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });

    const bindPeerPicker = (containerId) => {
      const box = document.getElementById(containerId);
      box?.addEventListener("change", (e) => {
        const cb = e.target;
        if (!cb || cb.type !== "checkbox") return;
        const allCb = box.querySelector('input[value="all"]');
        const peerCbs = [...box.querySelectorAll('input:not([value="all"])')];
        if (cb.value === "all") {
          if (cb.checked) peerCbs.forEach((p) => { p.checked = false; });
          else if (!peerCbs.some((p) => p.checked)) cb.checked = true;
        } else {
          if (cb.checked && allCb) allCb.checked = false;
          if (!peerCbs.some((p) => p.checked) && allCb) allCb.checked = true;
        }
      });
    };
    bindPeerPicker("bgp-divert-peer-picker");
    bindPeerPicker("fs-peer-picker");

    const getSelectedPeerIds = (containerId) => {
      const box = document.getElementById(containerId);
      if (!box) return [];
      const allCb = box.querySelector('input[value="all"]');
      if (allCb?.checked) return [];
      return [...box.querySelectorAll('input:not([value="all"]):checked')].map((c) => Number(c.value));
    };

    const handleDivert = async (action, explicitPrefix = null) => {
      const prefix = explicitPrefix || document.getElementById("bgp-divert-prefix").value.trim();
      const next_hop = document.getElementById("bgp-divert-nexthop")?.value.trim() || "192.0.2.1";
      const community = document.getElementById("bgp-divert-community")?.value.trim() || "";
      const target_peer_ids = getSelectedPeerIds("bgp-divert-peer-picker");
      if (!prefix) {
        this.toast("Enter a prefix to announce or withdraw", "error");
        return;
      }
      if (action === "withdraw" && !(await this.confirm("Withdraw Route", `Stop announcing ${prefix} to BGP peers?`))) return;
      try {
        await api.bgpDivert({ prefix, next_hop, community, target_peer_ids, action });
        const scopeTxt = target_peer_ids.length ? `${target_peer_ids.length} selected peer(s)` : "all peers";
        this.toast(
          action === "announce"
            ? `Announced ${prefix} to ${scopeTxt} in live GoBGP RIB`
            : `Withdrew ${prefix} from live GoBGP RIB`,
          "success"
        );
        await this.refreshAutomation();
      } catch (err) {
        this.toast(err.message, "error");
      }
    };
    document.getElementById("bgp-announce-btn")?.addEventListener("click", () => handleDivert("announce"));
    document.getElementById("bgp-withdraw-btn")?.addEventListener("click", () => handleDivert("withdraw"));

    document.getElementById("gobgp-unicast-tbody")?.addEventListener("click", async (e) => {
      const wBtn = e.target.closest("[data-rib-withdraw]");
      if (wBtn) {
        await handleDivert("withdraw", wBtn.dataset.ribWithdraw);
      }
    });

    document.getElementById("gobgp-flowspec-sync-btn")?.addEventListener("click", async () => {
      try {
        const res = await api.bgpFlowspecSync();
        this.toast(
          `Synced ${res.synced} FlowSpec rule(s) from GoBGP RIB into VPP (${res.skipped_duplicates} already present)`,
          "success"
        );
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    // FlowSpec Builder action field toggles
    const syncFsActionFields = () => {
      const act = document.getElementById("fs-action")?.value || "drop";
      document.getElementById("fs-rate-wrap")?.classList.toggle("hidden", act !== "police");
      document.getElementById("fs-mark-wrap")?.classList.toggle("hidden", act !== "mark");
    };
    document.getElementById("fs-action")?.addEventListener("change", syncFsActionFields);
    syncFsActionFields();

    // Quick FlowSpec Attack Presets
    const FS_PRESETS = {
      "dns-amp": { dst: "198.51.100.0/24", src: "", proto: "17", dport: "", sport: "53", pktlen: "512-65535", tcpflags: "", dscp: "", action: "drop" },
      "ntp-amp": { dst: "198.51.100.0/24", src: "", proto: "17", dport: "", sport: "123", pktlen: "200-65535", tcpflags: "", dscp: "", action: "drop" },
      "syn-flood": { dst: "198.51.100.10/32", src: "", proto: "6", dport: "443", sport: "", pktlen: "", tcpflags: "=S", dscp: "", action: "police", rateMbps: 50 },
      "cldap-amp": { dst: "198.51.100.0/24", src: "", proto: "17", dport: "", sport: "389", pktlen: "400-65535", tcpflags: "", dscp: "", action: "drop" },
      memcached: { dst: "198.51.100.0/24", src: "", proto: "17", dport: "", sport: "11211", pktlen: "", tcpflags: "", dscp: "", action: "drop" },
    };
    document.querySelectorAll("[data-fs-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const p = FS_PRESETS[btn.dataset.fsPreset];
        if (!p) return;
        document.getElementById("fs-dst").value = p.dst;
        document.getElementById("fs-src").value = p.src;
        document.getElementById("fs-proto").value = p.proto;
        document.getElementById("fs-dport").value = p.dport;
        document.getElementById("fs-sport").value = p.sport;
        document.getElementById("fs-pktlen").value = p.pktlen;
        document.getElementById("fs-tcpflags").value = p.tcpflags;
        document.getElementById("fs-dscp").value = p.dscp;
        document.getElementById("fs-action").value = p.action;
        if (p.rateMbps) document.getElementById("fs-rate-mbps").value = String(p.rateMbps);
        syncFsActionFields();
      });
    });

    document.getElementById("fs-reset-btn")?.addEventListener("click", () => {
      document.getElementById("fs-builder-form")?.reset();
      syncFsActionFields();
    });

    const parseRangeInput = (raw) => {
      const s = String(raw || "").trim();
      if (!s) return null;
      if (s.includes("-")) {
        const [a, b] = s.split("-", 2).map((x) => Number(x.trim()));
        if (!Number.isFinite(a) || !Number.isFinite(b)) throw new Error(`Invalid range: ${s}`);
        return [a, b];
      }
      const n = Number(s);
      if (!Number.isFinite(n)) throw new Error(`Invalid number: ${s}`);
      return [n, n];
    };

    document.getElementById("fs-builder-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const match = {};
        const dst = document.getElementById("fs-dst").value.trim();
        const src = document.getElementById("fs-src").value.trim();
        const proto = document.getElementById("fs-proto").value.trim();
        const dport = parseRangeInput(document.getElementById("fs-dport").value);
        const sport = parseRangeInput(document.getElementById("fs-sport").value);
        const pktlen = parseRangeInput(document.getElementById("fs-pktlen").value);
        const tcpflags = document.getElementById("fs-tcpflags").value.trim();
        const dscp = document.getElementById("fs-dscp").value.trim();

        if (dst) match.dst = dst;
        if (src) match.src = src;
        if (proto) match.proto = Number(proto);
        if (dport) match.dst_port = dport;
        if (sport) match.src_port = sport;
        if (pktlen) match.pkt_len = pktlen;
        if (tcpflags) {
          // "=S" is exactly SYN among the six classic flags; "S" only requires SYN to be set.
          const value = TCP_BITS.reduce((v, b) => (tcpflags.includes(b.name[0]) ? v | b.bit : v), 0);
          match.tcp_flags = { value, mask: tcpflags.startsWith("=") ? 0x3f : value };
        }
        if (dscp !== "") match.dscp = Number(dscp);

        if (!Object.keys(match).length) {
          this.toast("Specify at least one match field (e.g., destination prefix, protocol, or port)", "error");
          return;
        }

        const actKind = document.getElementById("fs-action").value;
        let action = { type: "drop" };
        if (actKind === "police") {
          const mbps = Math.max(1, Number(document.getElementById("fs-rate-mbps").value || 10));
          action = { type: "police", rate_bps: mbps * 1_000_000 };
        } else if (actKind === "mark") {
          const mdscp = Number(document.getElementById("fs-mark-dscp").value || 0);
          action = { type: "redirect", set_dscp: mdscp };
        }

        const target_peer_ids = getSelectedPeerIds("fs-peer-picker");
        const install_local = document.getElementById("fs-install-local").checked;
        const order = Number(document.getElementById("fs-order").value || 90);
        const ttl_sec = Number(document.getElementById("fs-ttl").value || 0);

        await api.bgpFlowspecAnnounce({
          order,
          ttl_sec,
          match,
          action,
          target_peer_ids,
          install_local,
        });
        const scopeTxt = target_peer_ids.length ? `${target_peer_ids.length} selected peer(s)` : "all GoBGP peers";
        this.toast(
          install_local
            ? `FlowSpec announced to ${scopeTxt} & enforced in VPP`
            : `FlowSpec announced to ${scopeTxt}`,
          "success"
        );
        await this.refreshAutomation();
        if (install_local) await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("gobgp-flowspec-tbody")?.addEventListener("click", async (e) => {
      const wBtn = e.target.closest("[data-fs-withdraw]");
      if (!wBtn) return;
      // Read before the dialog: a poll may replace the table meanwhile.
      const ruleObj = JSON.parse(wBtn.dataset.fsWithdraw);
      if (!(await this.confirm("Withdraw FlowSpec Route", "Withdraw this route from BGP peers and remove any linked VPP rules?"))) return;
      try {
        const res = await api.bgpFlowspecWithdraw(ruleObj);
        const localCnt = res.removed_local_rules?.length || 0;
        this.toast(
          localCnt
            ? `FlowSpec route withdrawn from GoBGP & removed ${localCnt} linked VPP rule(s)`
            : "FlowSpec route withdrawn from live GoBGP RIB",
          "success"
        );
        await this.refreshAutomation();
        if (localCnt) await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });
  }

  async refreshAutomation() {
    const [vipsRes, incRes, bgpStatus] = await Promise.all([
      api.listVips(),
      api.listIncidents(),
      api.getBgpStatus(),
    ]);
    const vips = vipsRes.vips || [];
    const incidents = incRes.incidents || [];
    const peers = bgpStatus.peers || [];
    const unicastRib = bgpStatus.unicast_rib || [];
    const flowspecRib = bgpStatus.flowspec_rib || [];

    // Update GoBGP daemon status bar
    const connBadge = document.getElementById("gobgp-conn-badge");
    const statusSub = document.getElementById("gobgp-status-sub");
    if (connBadge) {
      connBadge.className = `stamp ${bgpStatus.connected ? "stamp-permit" : "stamp-drop"}`;
      connBadge.textContent = bgpStatus.connected
        ? `Connected (${bgpStatus.mode})`
        : "Daemon Offline";
    }
    if (statusSub) {
      statusSub.textContent = bgpStatus.connected
        ? `gRPC API ${bgpStatus.endpoint} · BGP listen port ${bgpStatus.global?.listen_port ?? 179}`
        : `Unable to reach ${bgpStatus.endpoint}: ${bgpStatus.error || "gobgpd not running"}`;
    }
    const setTxt = (id, v) => {
      const el = document.getElementById(id);
      if (el) el.textContent = String(v);
    };
    setTxt("gobgp-asn", bgpStatus.global?.asn ? `AS${bgpStatus.global.asn}` : "—");
    setTxt("gobgp-router-id", bgpStatus.global?.router_id || "—");
    setTxt("gobgp-neighbors-count", (bgpStatus.neighbors || []).length);
    setTxt("gobgp-unicast-count", unicastRib.length);
    setTxt("gobgp-flowspec-count", flowspecRib.length);

    const vtbody = document.getElementById("vips-tbody");
    if (vtbody) {
      if (!vips.length) {
        vtbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No protected VIP profiles configured yet.</td></tr>`;
      } else {
        vtbody.innerHTML = vips
          .map(
            (v) => `
          <tr>
            <td><strong>${escapeHtml(v.name)}</strong><div class="hint">${escapeHtml(v.description)}</div></td>
            <td class="mono">${escapeHtml(v.cidr)}</td>
            <td class="mono">${fmtPps(v.pps_threshold)} / ${fmtBps(v.bps_threshold)} / ${(v.drop_ratio_threshold * 100).toFixed(0)}%</td>
            <td>
              <span class="stamp ${v.auto_mitigate ? "stamp-permit" : "stamp-neutral"}">${v.auto_mitigate ? "Auto ON" : "Alert Only"}</span>
              ${v.syn_cookie_on_attack ? `<span class="stamp stamp-neutral">SYN</span>` : ""}
              ${v.dns_tc_on_attack ? `<span class="stamp stamp-neutral">DNS</span>` : ""}
              ${v.udp_knock_on_attack ? `<span class="stamp stamp-neutral">UDP</span>` : ""}
              ${v.bgp_divert_enabled ? `<span class="stamp stamp-neutral">BGP</span>` : ""}
            </td>
            <td><span class="stamp ${v.status === "under_attack" ? "stamp-drop" : "stamp-permit"}">${escapeHtml(v.status)}</span></td>
            <td class="num">
              <button type="button" class="btn btn-secondary btn-xs" data-vip-sim="${escapeHtml(v.name)}">Drill</button>
              <button type="button" class="btn btn-danger-ghost btn-xs" data-vip-del="${v.id}">Delete</button>
            </td>
          </tr>`
          )
          .join("");
      }
    }

    const itbody = document.getElementById("incidents-tbody");
    if (itbody) {
      if (!incidents.length) {
        itbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No DDoS incidents recorded.</td></tr>`;
      } else {
        itbody.innerHTML = incidents
          .map(
            (i) => `
          <tr>
            <td class="mono">#${i.id}</td>
            <td><strong>${escapeHtml(i.vip_name)}</strong><div class="hint mono">${escapeHtml(i.trigger_metric)}</div></td>
            <td><span class="stamp ${i.status === "active" ? "stamp-drop" : "stamp-permit"}">${escapeHtml(i.status)}</span></td>
            <td class="mono">${fmtPps(i.peak_pps)} &middot; ${fmtBps(i.peak_bps)}</td>
            <td>${escapeHtml(i.mitigation_summary)}</td>
            <td class="num">
              ${
                i.status === "active"
                  ? `<button type="button" class="btn btn-primary btn-xs" data-inc-resolve="${i.id}">Resolve &amp; Withdraw</button>`
                  : `<span class="hint mono">${fmtTime(i.resolved_at)}</span>`
              }
            </td>
          </tr>`
          )
          .join("");
      }
    }

    const btbody = document.getElementById("bgp-peers-tbody");
    const renderPeerPicker = (containerId) => {
      const box = document.getElementById(containerId);
      if (!box) return;
      const prevChecked = new Set(
        [...box.querySelectorAll('input:not([value="all"]):checked')].map((c) => Number(c.value))
      );
      const validChecked = peers.filter((p) => prevChecked.has(p.id)).map((p) => p.id);
      const allChecked = validChecked.length === 0;
      box.innerHTML =
        `<label class="peer-pill"><input type="checkbox" value="all"${allChecked ? " checked" : ""}> All GoBGP Peers</label>` +
        peers
          .map(
            (p) =>
              `<label class="peer-pill"><input type="checkbox" value="${p.id}"${
                validChecked.includes(p.id) ? " checked" : ""
              }> ${escapeHtml(p.name)} <span class="hint mono">AS${p.peer_asn}</span></label>`
          )
          .join("");
    };
    renderPeerPicker("bgp-divert-peer-picker");
    renderPeerPicker("fs-peer-picker");

    const fmtTargetBadges = (names) => {
      if (!names || !names.length) {
        return `<span class="stamp stamp-permit">All Peers</span>`;
      }
      return names.map((n) => `<span class="stamp stamp-amber">${escapeHtml(n)}</span>`).join(" ");
    };
    if (btbody) {
      if (!peers.length) {
        btbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No GoBGP neighbors configured yet.</td></tr>`;
      } else {
        btbody.innerHTML = peers
          .map((p) => {
            const st = String(p.session_state || "IDLE");
            const stCls =
              st === "ESTABLISHED"
                ? "stamp-permit"
                : st === "ACTIVE" || st === "CONNECT" || st === "OPENSENT"
                  ? "stamp-amber"
                  : "stamp-neutral";
            return `
          <tr>
            <td><strong>${escapeHtml(p.name)}</strong><div class="hint mono">${escapeHtml(p.neighbor_address)}</div></td>
            <td class="mono">AS${p.local_asn} &rarr; AS${p.peer_asn}${p.ebgp_multihop_ttl ? ` (TTL ${p.ebgp_multihop_ttl})` : ""}</td>
            <td><span class="stamp ${stCls}">${escapeHtml(st)}</span></td>
            <td class="mono">NH ${escapeHtml(p.next_hop)} &middot; ${escapeHtml(p.community)}</td>
            <td class="num"><button type="button" class="btn btn-danger-ghost btn-xs" data-bgp-del="${p.id}">Delete</button></td>
          </tr>`;
          })
          .join("");
      }
    }

    const utbody = document.getElementById("gobgp-unicast-tbody");
    if (utbody) {
      if (!unicastRib.length) {
        utbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No active unicast routes in GoBGP RIB.</td></tr>`;
      } else {
        utbody.innerHTML = unicastRib
          .map(
            (r) => `
          <tr>
            <td class="mono"><strong>${escapeHtml(r.prefix)}</strong> <span class="stamp stamp-neutral">${escapeHtml(r.afi)}</span></td>
            <td class="mono">${escapeHtml(r.nexthop || "—")}${r.communities?.length ? `<div class="hint mono">${escapeHtml(r.communities.join(", "))}</div>` : ""}</td>
            <td>${fmtTargetBadges(r.target_peer_names)}</td>
            <td class="num"><button type="button" class="btn btn-danger-ghost btn-xs" data-rib-withdraw="${escapeHtml(r.prefix)}">Withdraw</button></td>
          </tr>`
          )
          .join("");
      }
    }

    const ftbody = document.getElementById("gobgp-flowspec-tbody");
    if (ftbody) {
      if (!flowspecRib.length) {
        ftbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No FlowSpec routes in GoBGP RIB.</td></tr>`;
      } else {
        ftbody.innerHTML = flowspecRib
          .map((f) => {
            const ruleJson = f.rule ? escapeHtml(JSON.stringify(f.rule)) : "";
            return `
          <tr>
            <td class="mono"><span class="stamp stamp-v6">${escapeHtml(f.afi)}</span><div class="hint mono">${escapeHtml(f.nlri)}</div></td>
            <td>${fmtTargetBadges(f.target_peer_names)}</td>
            <td class="mono">${f.rule?.cli ? escapeHtml(f.rule.cli) : "—"}</td>
            <td class="num">${
              ruleJson
                ? `<button type="button" class="btn btn-danger-ghost btn-xs" data-fs-withdraw="${ruleJson}">Withdraw</button>`
                : ""
            }</td>
          </tr>`;
          })
          .join("");
      }
    }
  }

  // =========================================================================
  // 4. PACKET PLAYGROUND & AUTO-SIGNATURE FINDER
  // =========================================================================

  _bindLabAndAutoSig() {
    document.getElementById("pg-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const rawHex = document.getElementById("pg-raw-hex").value.trim();
      const payload = rawHex
        ? { raw_hex: rawHex, tunnel_decap: document.getElementById("pg-decap").checked }
        : {
            src_ip: document.getElementById("pg-src-ip").value.trim(),
            dst_ip: document.getElementById("pg-dst-ip").value.trim(),
            proto: Number(document.getElementById("pg-proto").value || 17),
            src_port: Number(document.getElementById("pg-sport").value || 12345),
            dst_port: Number(document.getElementById("pg-dport").value || 53),
            tcp_flags: Number(document.getElementById("pg-tcp-flags").value || 2),
            ttl: Number(document.getElementById("pg-ttl").value || 64),
            ip_id: Number(document.getElementById("pg-ipid").value || 0),
            dscp: Number(document.getElementById("pg-dscp").value || 0),
            vlan: document.getElementById("pg-vlan").value.trim() || null,
            payload_text: document.getElementById("pg-payload-text").value,
            payload_hex: document.getElementById("pg-payload-hex").value.trim(),
          };
      try {
        const res = await api.testPacket(payload);
        this._renderPlaygroundResult(res);
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("autosig-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        attack_samples: document.getElementById("as-attack").value,
        clean_samples: document.getElementById("as-clean").value,
        base: document.getElementById("as-base").value,
        dst: document.getElementById("as-dst").value.trim() || null,
        proto: document.getElementById("as-proto").value.trim() || null,
        dst_port: document.getElementById("as-dport").value.trim() || null,
      };
      try {
        const res = await api.analyzeSignature(payload);
        this._renderAutoSigResult(res);
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("as-install-shadow-btn")?.addEventListener("click", async () => {
      if (!this.lastSuggestedRule) return;
      try {
        const res = await api.addRule(this.lastSuggestedRule);
        this.toast(`Installed synthesized Shadow rule #${res.rule.rule_index}`, "success");
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });
  }

  _renderPlaygroundResult(res) {
    const out = document.getElementById("pg-result");
    out.classList.remove("hidden");

    const verdictMap = {
      drop: ["DROP", "stamp-drop"],
      police: ["POLICE (RATE-LIMITED)", "stamp-amber"],
      redirect: ["REDIRECT / REMARK", "stamp-v6"],
      permit: ["PERMIT", "stamp-permit"],
      shadow_pass: ["SHADOW MATCH (FORWARDED)", "stamp-amber"],
      pass_default: ["PASS (NO RULE MATCHED)", "stamp-permit"],
    };
    const [vLabel, vCls] = verdictMap[res.verdict] || [res.verdict, "stamp-neutral"];
    document.getElementById("pg-verdict-badge").className = `stamp ${vCls}`;
    document.getElementById("pg-verdict-badge").textContent = vLabel;
    document.getElementById("pg-matched-cli").textContent = res.matched_rule
      ? `Matched Rank #${res.matched_rule.rank} (Rule #${res.matched_rule.rule_index}): ${res.matched_rule.cli}`
      : "No installed rule matched this packet; traffic passes to egress.";

    // Render interactive hex map highlighting L3/L4/payload and matched spans
    const hexStr = res.packet.hex || "";
    const bytes = hexStr.match(/.{1,2}/g) || [];
    const spans = res.matched_spans || [];
    const isHit = (idx) => spans.some((s) => s.matched && idx >= s.abs_start && idx < s.abs_end);
    const hexEl = document.getElementById("pg-hex-view");
    hexEl.innerHTML = bytes
      .map((b, idx) => {
        const region =
          idx < res.packet.l3_offset
            ? "hx-l2"
            : idx < res.packet.l4_offset
              ? "hx-l3"
              : idx < res.packet.payload_offset
                ? "hx-l4"
                : "hx-pay";
        const hitCls = isHit(idx) ? " hx-hit" : "";
        return `<span class="hx-byte ${region}${hitCls}" title="byte ${idx} (0x${b})">${b}</span>`;
      })
      .join("");

    const tbody = document.getElementById("pg-trace-tbody");
    tbody.innerHTML = (res.trace || [])
      .map(
        (t) => `
      <tr>
        <td class="mono">#${t.rank}</td>
        <td class="mono">${t.order}</td>
        <td><span class="stamp ${t.matched ? "stamp-drop" : "stamp-neutral"}">${t.matched ? "MATCH" : "skip"}</span></td>
        <td class="mono">${escapeHtml(t.action)}${t.shadow ? " (shadow)" : ""}</td>
        <td class="mono">${escapeHtml(t.reason)}</td>
      </tr>`
      )
      .join("");
  }

  _renderAutoSigResult(res) {
    const out = document.getElementById("as-result");
    out.classList.remove("hidden");
    this.lastSuggestedRule = res.suggested_rule || null;

    document.getElementById("as-summary").textContent =
      `Confidence ${(res.confidence * 100).toFixed(0)}% · Hits ${res.attack_hit_count}/${res.attack_samples} attack samples · ${res.clean_false_positives}/${res.clean_samples} clean false positives`;
    document.getElementById("as-cli-preview").textContent = res.suggested_rule
      ? res.suggested_rule.cli
      : "No distinguishing invariant byte sequence found across these samples.";
    document.getElementById("as-install-shadow-btn").disabled = !res.suggested_rule;

    const mapEl = document.getElementById("as-heatmap");
    mapEl.innerHTML = (res.heatmap || [])
      .map((cell) => {
        const cls =
          cell.status === "distinguishing"
            ? "hx-hit"
            : cell.status === "invariant"
              ? "hx-l4"
              : "hx-var";
        return `<span class="hx-byte ${cls}" title="offset +${cell.offset}: val 0x${cell.value_hex} mask 0x${cell.mask_hex} (${cell.status})">${cell.value_hex}</span>`;
      })
      .join("");
  }

  // =========================================================================
  // 5. SNAPSHOTS, CLUSTER FLEET, NIC OFFLOAD, RBAC & AUDIT (Engine/Admin tab)
  // =========================================================================

  _bindAdminAndCluster() {
    document.getElementById("snap-create-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = document.getElementById("snap-name").value.trim();
      const note = document.getElementById("snap-note").value.trim();
      const btn = e.target.querySelector('[type="submit"]');
      btn.disabled = true;
      try {
        await api.createSnapshot(name || `snap-${Date.now()}`, note);
        document.getElementById("snap-name").value = "";
        document.getElementById("snap-note").value = "";
        this.toast("Snapshot created", "success");
        await this.refreshAdminPanels();
      } catch (err) {
        this.toast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("snapshots-tbody")?.addEventListener("click", async (e) => {
      const resBtn = e.target.closest("[data-snap-restore]");
      if (resBtn) {
        const sid = Number(resBtn.dataset.snapRestore);
        const ok = await this.confirm("Rollback to Snapshot", `Replace live rules, IP sets, and scrub config with snapshot #${sid}?`);
        if (!ok) return;
        try {
          const res = await api.restoreSnapshot(sid);
          const held = res.quarantined ? `; ${res.quarantined} quarantined, see Recovery` : "";
          const orders = (res.skipped_policers || []).map((r) => r.order);
          const skipped = orders.length ? `; automatic policers left out: order ${orders.join(", ")}` : "";
          this.toast(`Rolled back to "${res.snapshot}" (${res.restored_rules} rules${held}${skipped})`,
                     res.quarantined ? "error" : skipped ? "info" : "success");
          await this.onMutated();
          await this.refreshAdminPanels();
        } catch (err) {
          this.toast(err.message, "error");
        }
        return;
      }
      const delBtn = e.target.closest("[data-snap-del]");
      if (delBtn) {
        if (!(await this.confirm("Delete Snapshot", `Delete snapshot #${delBtn.dataset.snapDel}? It cannot be restored afterwards.`))) return;
        try {
          await api.deleteSnapshot(Number(delBtn.dataset.snapDel));
          this.toast("Snapshot deleted", "success");
          await this.refreshAdminPanels();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });

    document.getElementById("copy-metrics-btn")?.addEventListener("click", async () => {
      try {
        const txt = await api.getMetricsText();
        await copyToClipboard(txt);
        this.toast("Copied Prometheus /metrics payload", "success");
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("offload-tbody")?.addEventListener("click", async (e) => {
      const pBtn = e.target.closest("[data-offload-promote]");
      if (pBtn) {
        try {
          const result = await api.promoteOffload(Number(pBtn.dataset.offloadPromote));
          if (result.offloaded) {
            this.toast("Rule offloaded to the NIC", "success");
          } else {
            this.toast(result.reason, "info");
          }
          await this.refreshAdminPanels();
        } catch (err) {
          this.toast(err.message, "error");
        }
        return;
      }
      const dBtn = e.target.closest("[data-offload-demote]");
      if (dBtn) {
        try {
          await api.demoteOffload(Number(dBtn.dataset.offloadDemote));
          this.toast("Offload request cleared", "info");
          await this.refreshAdminPanels();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });

    document.getElementById("cluster-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api.saveClusterNode({
          name: document.getElementById("cn-name").value.trim(),
          url: document.getElementById("cn-url").value.trim(),
          api_token: document.getElementById("cn-token").value.trim(),
          role: document.getElementById("cn-role").value,
        });
        document.getElementById("cluster-form").reset();
        this.toast("Cluster node saved", "success");
        await this.refreshAdminPanels();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("cluster-sync-btn")?.addEventListener("click", async () => {
      if (!(await this.confirm("Sync Fleet", "Overwrite the rules, IP sets and scrub config of every peer node with this node's?"))) return;
      try {
        const res = await api.syncCluster();
        const failed = (res.results || []).filter((r) => !r.ok);
        if (failed.length) {
          const why = failed.map((r) => `${r.node} (${r.status})`).join("; ");
          this.toast(`Cluster sync failed on ${failed.length} of ${res.pushed_nodes} node(s): ${why}`, "error");
        } else {
          this.toast(`Cluster sync completed across ${res.pushed_nodes} node(s)`, "success");
        }
        await this.refreshAdminPanels();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("cluster-tbody")?.addEventListener("click", async (e) => {
      const delBtn = e.target.closest("[data-cn-del]");
      if (delBtn) {
        if (!(await this.confirm("Remove Cluster Node", "Remove this node from fleet sync?"))) return;
        try {
          await api.deleteClusterNode(Number(delBtn.dataset.cnDel));
          this.toast("Cluster node removed", "success");
          await this.refreshAdminPanels();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });

    document.getElementById("user-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api.saveUser({
          username: document.getElementById("u-name").value.trim(),
          password: document.getElementById("u-pass").value,
          ...(document.getElementById("u-role").value ? { role: document.getElementById("u-role").value } : {}),
        });
        document.getElementById("user-form").reset();
        this.toast("User account saved", "success");
        await this.refreshAdminPanels();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("users-tbody")?.addEventListener("click", async (e) => {
      const delBtn = e.target.closest("[data-user-del]");
      if (delBtn) {
        if (!(await this.confirm("Delete User", `Delete user account ${delBtn.dataset.userDel}?`))) return;
        try {
          await api.deleteUser(delBtn.dataset.userDel);
          this.toast("User deleted", "success");
          await this.refreshAdminPanels();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });

    document.getElementById("token-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api.createToken(
          document.getElementById("tok-name").value.trim(),
          document.getElementById("tok-role").value
        );
        document.getElementById("tok-name").value = "";
        const box = document.getElementById("tok-created-box");
        box.classList.remove("hidden");
        box.textContent = `New Bearer Token (copy now, shown once): ${res.token.token}`;
        this.toast("API token created", "success");
        await this.refreshAdminPanels();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("tokens-tbody")?.addEventListener("click", async (e) => {
      const delBtn = e.target.closest("[data-tok-del]");
      if (delBtn) {
        if (!(await this.confirm("Revoke API Token", "Revoke this token? Clients using it will lose access."))) return;
        try {
          await api.deleteToken(Number(delBtn.dataset.tokDel));
          this.toast("API token revoked", "success");
          await this.refreshAdminPanels();
        } catch (err) {
          this.toast(err.message, "error");
        }
      }
    });
  }

  async refreshAdminPanels() {
    const [snapsRes, offRes, cnRes, auditRes] = await Promise.all([
      api.listSnapshots(),
      api.listOffload(),
      api.listClusterNodes(),
      api.listAudit(60),
    ]);

    const stbody = document.getElementById("snapshots-tbody");
    if (stbody) {
      const snaps = snapsRes.snapshots || [];
      stbody.innerHTML = snaps.length
        ? snaps
            .map(
              (s) => `
            <tr>
              <td class="mono">#${s.id}</td>
              <td><strong>${escapeHtml(s.name)}</strong><div class="hint">${escapeHtml(s.note)}</div></td>
              <td class="mono">${s.rules_count} rules</td>
              <td class="mono">${escapeHtml(s.actor)} &middot; ${fmtTime(s.created_at)}</td>
              <td class="num">
                <button type="button" class="btn btn-primary btn-xs" data-snap-restore="${s.id}">Rollback</button>
                <button type="button" class="btn btn-danger-ghost btn-xs" data-snap-del="${s.id}">Delete</button>
              </td>
            </tr>`
            )
            .join("")
        : `<tr><td colspan="5" class="empty-cell">No snapshots saved yet. Create a checkpoint before major policy changes.</td></tr>`;
    }

    const otbody = document.getElementById("offload-tbody");
    if (otbody) {
      const rows = offRes.rules || [];
      otbody.innerHTML = rows.length
        ? rows
            .map((r) => {
              const requested = r.status === "requested";
              const label = r.offloaded ? "Offloaded (NIC)"
                : requested ? "Requested — running in software"
                : r.eligible ? "Eligible — running in software" : "Software only";
              return `
            <tr>
              <td class="mono">#${r.rule_index} (order ${r.order})</td>
              <td><span class="stamp ${r.offloaded ? "stamp-permit" : r.eligible ? "stamp-v4" : "stamp-neutral"}">${label}</span></td>
              <td>${escapeHtml(r.reason)}</td>
              <td class="num">
                ${
                  r.offloaded || requested
                    ? `<button type="button" class="btn btn-secondary btn-xs" data-offload-demote="${r.rule_index}">${r.offloaded ? "Demote" : "Clear request"}</button>`
                    : r.eligible
                      ? `<button type="button" class="btn btn-primary btn-xs" data-offload-promote="${r.rule_index}">Request offload</button>`
                      : ""
                }
              </td>
            </tr>`;
            })
            .join("")
        : `<tr><td colspan="4" class="empty-cell">No rules installed.</td></tr>`;
    }

    const ctbody = document.getElementById("cluster-tbody");
    if (ctbody) {
      const nodes = cnRes.nodes || [];
      ctbody.innerHTML = nodes.length
        ? nodes
            .map(
              (n) => `
            <tr>
              <td><strong>${escapeHtml(n.name)}</strong> <span class="stamp stamp-neutral">${escapeHtml(n.role)}</span></td>
              <td class="mono">${escapeHtml(n.url)}</td>
              <td><span class="stamp ${String(n.last_status).startsWith("ok") ? "stamp-permit" : "stamp-neutral"}">${escapeHtml(n.last_status)}</span></td>
              <td class="num"><button type="button" class="btn btn-danger-ghost btn-xs" data-cn-del="${n.id}">Remove</button></td>
            </tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="empty-cell">Standalone mode — add peer Spillway nodes to enable 1-click fleet sync.</td></tr>`;
    }

    const atbody = document.getElementById("audit-tbody");
    if (atbody) {
      const entries = auditRes.audit || [];
      atbody.innerHTML = entries.length
        ? entries
            .map(
              (a) => `
            <tr>
              <td class="mono">${fmtTime(a.ts)}</td>
              <td class="mono">${escapeHtml(a.actor)} <span class="stamp stamp-neutral">${escapeHtml(a.role)}</span></td>
              <td class="mono"><strong>${escapeHtml(a.action)}</strong></td>
              <td class="mono">${escapeHtml(a.target)}</td>
            </tr>`
            )
            .join("")
        : `<tr><td colspan="4" class="empty-cell">No audit events recorded yet.</td></tr>`;
    }

    // RBAC Users & Tokens (admin only — gracefully hidden for non-admin)
    try {
      const [uRes, tRes] = await Promise.all([api.listUsers(), api.listTokens()]);
      const utbody = document.getElementById("users-tbody");
      if (utbody) {
        utbody.innerHTML = (uRes.users || [])
          .map(
            (u) => `
          <tr>
            <td class="mono"><strong>${escapeHtml(u.username)}</strong></td>
            <td><span class="stamp ${u.role === "admin" ? "stamp-amber" : "stamp-neutral"}">${escapeHtml(u.role)}</span></td>
            <td class="num"><button type="button" class="btn btn-danger-ghost btn-xs" data-user-del="${escapeHtml(u.username)}">Delete</button></td>
          </tr>`
          )
          .join("");
      }
      const ttbody = document.getElementById("tokens-tbody");
      if (ttbody) {
        const toks = tRes.tokens || [];
        ttbody.innerHTML = toks.length
          ? toks
              .map(
                (t) => `
            <tr>
              <td><strong>${escapeHtml(t.name)}</strong> <span class="mono hint">${escapeHtml(t.token_prefix)}…</span></td>
              <td><span class="stamp stamp-neutral">${escapeHtml(t.role)}</span></td>
              <td class="num"><button type="button" class="btn btn-danger-ghost btn-xs" data-tok-del="${t.id}">Revoke</button></td>
            </tr>`
              )
              .join("")
          : `<tr><td colspan="3" class="empty-cell">No API tokens issued.</td></tr>`;
      }
    } catch (err) {
      // Non-admin role: leave RBAC panel empty
      if (err.status !== 403) throw err;
    }
  }
}
