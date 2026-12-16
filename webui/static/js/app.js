// SPDX-License-Identifier: Apache-2.0
// Main Spillway v2.0.0 Web UI controller: auth, polling, navigation, telemetry, and workspace orchestration.

import { api, setUnauthorizedHandler } from "./api.js";
import { renderDatapathDiagram } from "./datapath.js";
import { ICONS, escapeHtml, fmtBps, fmtCount, fmtPps } from "./format.js";
import { ImportExportManager } from "./import_export.js";
import { RecoveryPanel } from "./recovery.js";
import { RuleBuilder } from "./rule_builder.js";
import { RulesTable } from "./rules_table.js";
import { ScrubberViews } from "./scrubber_views.js";

const EXPIRED_KEY = "spillway-session-expired";

let pollTimer = null;
let pollInFlight = false;
let pollIntervalMs = 5000;
let activeTab = "rules";

const ALL_TABS = ["rules", "interfaces", "ipsets", "automation", "lab", "engine"];

function toast(message, kind = "info") {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  const icon = kind === "success" ? ICONS.check : kind === "error" ? ICONS.alert : ICONS.info;
  el.innerHTML = `${icon}<span>${escapeHtml(message)}</span>`;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.18s";
    setTimeout(() => el.remove(), 200);
  }, 3600);
}

function confirmDialog(title, message) {
  return new Promise((resolve) => {
    const modal = document.getElementById("confirm-modal");
    document.getElementById("confirm-title").textContent = title;
    document.getElementById("confirm-message").textContent = message;
    modal.classList.remove("hidden");

    const okBtn = document.getElementById("confirm-ok");
    const cancelBtn = document.getElementById("confirm-cancel");
    const closeBtn = document.getElementById("confirm-close");

    const cleanup = (val) => {
      modal.classList.add("hidden");
      okBtn.onclick = null;
      cancelBtn.onclick = null;
      closeBtn.onclick = null;
      modal.onclick = null;
      resolve(val);
    };

    okBtn.onclick = () => cleanup(true);
    cancelBtn.onclick = () => cleanup(false);
    closeBtn.onclick = () => cleanup(false);
    modal.onclick = (e) => {
      if (e.target === modal) cleanup(false);
    };
  });
}

function initTheme() {
  const saved = localStorage.getItem("fastacl-theme") || "light";
  applyTheme(saved);
  document.getElementById("theme-btn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "light";
    const next = cur === "light" ? "dark" : "light";
    localStorage.setItem("fastacl-theme", next);
    applyTheme(next);
  });
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  document.getElementById("theme-icon-moon").classList.toggle("hidden", theme === "dark");
  document.getElementById("theme-icon-sun").classList.toggle("hidden", theme === "light");
}

function showLogin() {
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
  document.getElementById("login-password").value = "";
  document.getElementById("login-username").focus();
}

function showApp(username, role = "admin") {
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");
  document.getElementById("current-user").textContent = `${username} (${role})`;
}

let rulesTable = null;
let ruleBuilder = null;
let scrubberViews = null;
let recoveryPanel = null;

async function refreshAll() {
  // Apart from the rest, which fails while VPP is down.
  const recovery = recoveryPanel.refresh();
  try {
    const [overview, rulesRes, ipsetsRes, ifacesRes] = await Promise.all([
      api.getOverview(),
      api.listRules(),
      api.listIpsets(),
      api.listInterfaces(),
    ]);
    renderOverview(overview);
    rulesTable.setRules(rulesRes.rules || []);
    ruleBuilder.setContext({
      ipsets: ipsetsRes.ipsets || [],
      interfaces: ifacesRes.interfaces || [],
    });

    if (activeTab === "interfaces") {
      await Promise.all([refreshInterfaces(), scrubberViews.refreshScrub(ipsetsRes.ipsets || [])]);
    } else if (activeTab === "ipsets") {
      await scrubberViews.refreshIpsetsAndFeeds();
    } else if (activeTab === "automation") {
      await scrubberViews.refreshAutomation();
    } else if (activeTab === "engine") {
      await Promise.all([refreshEngine(), scrubberViews.refreshAdminPanels()]);
    }
  } catch (err) {
    if (err.status !== 401) {
      const pill = document.getElementById("backend-pill");
      pill.classList.add("offline");
      document.getElementById("backend-state-text").textContent = "Disconnected";
    }
  }
  await recovery;
}

function renderOverview(ov) {
  const c = ov.counters;
  const e = ov.engine;

  const pill = document.getElementById("backend-pill");
  pill.classList.toggle("offline", !e.connected);
  document.getElementById("backend-state-text").textContent = e.connected
    ? e.backend === "mock"
      ? "Simulator active"
      : "VPP connected"
    : "Disconnected";
  document.getElementById("backend-label").textContent =
    e.backend === "mock" ? "Simulator (mock)" : `VPP ${e.vpp_version}`;

  document.getElementById("kpi-total-pps").textContent = fmtPps(c.total_pps);
  document.getElementById("kpi-total-meta").textContent =
    `${fmtBps(c.total_l1_bps)} L1 · ${fmtCount(c.total_processed)} pkts`;

  const dropPct = (c.drop_ratio || 0) * 100;
  document.getElementById("kpi-drop-pps").textContent = fmtPps(c.dropped_pps);
  document.getElementById("kpi-drop-ratio").textContent = `${dropPct.toFixed(1)}%`;
  document.getElementById("kpi-drop-meta").textContent =
    `${fmtBps(c.dropped_l1_bps)} L1 · ${fmtCount(c.total_dropped)} pkts`;

  document.getElementById("kpi-rules-total").textContent = String(ov.rules_count);
  const shdTxt = ov.shadow_rules_count ? ` · ${ov.shadow_rules_count} shadow` : "";
  document.getElementById("kpi-rules-split").textContent =
    `${ov.drop_rules_count} drop · ${ov.police_rules_count || 0} police · ${ov.permit_rules_count} permit${shdTxt}`;

  document.getElementById("kpi-tm-badge").textContent = e.tuple_merge ? "TupleMerge" : "Plain TSS";
  document.getElementById("kpi-tuples-meta").textContent =
    `${ov.interfaces_enabled}/${ov.interfaces_total} ports · ${e.tuples_count} tuples · ${ov.ipsets_count || 0} sets`;

  document.getElementById("nav-rules-badge").textContent = String(ov.rules_count);
  document.getElementById("nav-if-badge").textContent = String(ov.interfaces_enabled);
  document.getElementById("nav-ipsets-badge").textContent = String(ov.ipsets_count || 0);
  document.getElementById("nav-incidents-badge").textContent = String(ov.active_incidents_count || 0);
  document.getElementById("nav-tuples-badge").textContent = String(e.tuples_count);

  const clampedDrop = Math.max(0, Math.min(100, dropPct));
  document.getElementById("composition-pct").textContent = `${clampedDrop.toFixed(1)}% dropped`;
  document.getElementById("composition-pass").style.width = `${(100 - clampedDrop).toFixed(1)}%`;
  document.getElementById("composition-drop").style.width = `${clampedDrop.toFixed(1)}%`;

  const dirtyNames = ov.dirty_interfaces || [];
  const cleanNames = ov.clean_interfaces || [];
  document.getElementById("banner-dirty-list").textContent = dirtyNames.length
    ? dirtyNames.join(", ")
    : "none (enable on Datapath tab)";
  document.getElementById("banner-clean-list").textContent = cleanNames.length
    ? cleanNames.join(", ")
    : "none";
}

function formatIfaceModeCell(i) {
  if (i.mode === "l2-xconnect") {
    return `<div class="iface-mode-stack"><span class="mono">L2 xconnect</span><span class="iface-addrs mono">&rarr; ${escapeHtml(i.xconnect_peer || "?")}</span></div>`;
  }
  if (i.mode === "l2-bridge") {
    return `<div class="iface-mode-stack"><span class="mono">L2 Bridge</span><span class="iface-addrs mono">BD ${i.bridge_domain ?? "?"}</span></div>`;
  }
  const addrs = (i.addresses || []).length
    ? `<span class="iface-addrs mono">${escapeHtml(i.addresses.join(", "))}</span>`
    : `<span class="iface-addrs">no L3 address</span>`;
  return `<div class="iface-mode-stack"><span class="mono">L3 Routed</span>${addrs}</div>`;
}

function formatIfaceRoleBadge(role) {
  if (role === "dirty") return `<span class="stamp stamp-amber">Dirty &middot; In</span>`;
  if (role === "clean") return `<span class="stamp stamp-permit">Clean &middot; Out</span>`;
  return `<span class="stamp stamp-neutral">Idle</span>`;
}

function formatTrafficCell(pps, bps, packets) {
  if (pps > 0) {
    return `<div class="stats-cell mono"><span class="stats-rate">${fmtPps(pps)}</span><span class="stats-totals">${fmtBps(bps)} &middot; ${fmtCount(packets)} pkts</span></div>`;
  }
  return `<div class="stats-cell mono"><span class="stats-totals">${fmtCount(packets)} pkts</span></div>`;
}

async function refreshInterfaces() {
  const dp = await api.getDatapath();
  const diagramEl = document.getElementById("datapath-diagram");
  renderDatapathDiagram(diagramEl, dp, {
    onSelectInterface: (swIfIndex) => {
      const row = document.querySelector(`#interfaces-tbody tr[data-swif="${swIfIndex}"]`);
      if (!row) return;
      row.scrollIntoView({ behavior: "smooth", block: "center" });
      row.classList.add("iface-row-highlight");
      setTimeout(() => row.classList.remove("iface-row-highlight"), 1400);
    },
  });

  const tbody = document.getElementById("interfaces-tbody");
  const ifaces = dp.interfaces || [];
  if (!ifaces.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No VPP interfaces detected.</td></tr>`;
    return;
  }
  tbody.innerHTML = ifaces
    .map(
      (i) => `
      <tr data-swif="${i.sw_if_index}">
        <td class="mono">${i.sw_if_index}</td>
        <td class="mono"><strong>${escapeHtml(i.name)}</strong></td>
        <td>${formatIfaceRoleBadge(i.role)}</td>
        <td>${formatIfaceModeCell(i)}</td>
        <td>
          <span class="stamp ${i.admin_up && i.link_up ? "stamp-permit" : "stamp-neutral"}">${i.admin_up ? (i.link_up ? "up / link up" : "up / no link") : "admin down"}</span>
        </td>
        <td class="num">${formatTrafficCell(i.rx_pps, i.rx_bps, i.rx_packets)}</td>
        <td class="num">${formatTrafficCell(i.tx_pps, i.tx_bps, i.tx_packets)}</td>
        <td class="num">
          <label class="switch" title="${i.fastacl_enabled ? "Disable" : "Enable"} fastacl scrubbing on ${escapeHtml(i.name)}">
            <input type="checkbox" class="iface-toggle" data-swif="${i.sw_if_index}" data-name="${escapeHtml(i.name)}" ${i.fastacl_enabled ? "checked" : ""}>
            <span class="slider"></span>
          </label>
        </td>
      </tr>`
    )
    .join("");
}

async function refreshEngine() {
  const [engine, tuples] = await Promise.all([api.getEngine(), api.getTuples()]);
  document.getElementById("toggle-rule-stats").checked = !!engine.rule_stats_enabled;
  document.getElementById("toggle-psample").checked = !!engine.psample_enabled;
  document.getElementById("engine-tm-status").textContent = engine.tuple_merge
    ? "TupleMerge ON"
    : "Plain TSS";
  document.getElementById("engine-vpp-version").textContent = engine.vpp_version || "—";
  document.getElementById("tuples-count-pill").textContent = `${tuples.tuples_count} tuples`;

  const tbody = document.getElementById("tuples-tbody");
  const rows = tuples.tuples || [];
  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="10" class="empty-cell">No active hash tuples (install a rule to populate the classifier).</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map(
      (t) => `
      <tr class="mono">
        <td>${t.id}</td>
        <td>${escapeHtml(t.flags)}</td>
        <td>/${t.dplen}</td>
        <td>/${t.splen}</td>
        <td><span class="stamp ${t.v6 ? "stamp-v6" : "stamp-v4"}">${t.v6 ? "IPv6" : "IPv4"}</span></td>
        <td>${escapeHtml(t.key)}</td>
        <td class="num">${t.rules}</td>
        <td class="num">${t.chains}</td>
        <td class="num">${t.chained}</td>
        <td class="num">${t.deepest}</td>
      </tr>`
    )
    .join("");
}

function startPolling() {
  stopPolling();
  if (pollIntervalMs > 0) {
    pollTimer = setInterval(async () => {
      if (pollInFlight) return;
      pollInFlight = true;
      await refreshAll();
      pollInFlight = false;
    }, pollIntervalMs);
  }
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

async function enterConsole(username, role = "admin") {
  showApp(username, role);
  recoveryPanel.setRole(role);
  await Promise.all([
    refreshAll(),
    ruleBuilder.loadTemplates().catch((err) => toast(`Templates unavailable: ${err.message}`, "error")),
  ]);
  startPolling();
}

function initEventBindings() {
  // Reloading drops every table, form, dialog and issued token left over from the ended session.
  setUnauthorizedHandler(() => {
    sessionStorage.setItem(EXPIRED_KEY, "1");
    window.location.reload();
  });

  const pwInput = document.getElementById("login-password");
  document.getElementById("toggle-pw-btn").addEventListener("click", () => {
    pwInput.type = pwInput.type === "password" ? "text" : "password";
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-error");
    errEl.classList.add("hidden");
    const user = document.getElementById("login-username").value.trim();
    const pass = pwInput.value;
    const btn = document.getElementById("login-submit");
    btn.disabled = true;
    try {
      const res = await api.login(user, pass);
      await enterConsole(res.username, res.role || "admin");
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("logout-btn").addEventListener("click", async () => {
    try {
      await api.logout();
      window.location.reload();
    } catch (err) {
      toast(`Sign-out failed, you are still signed in: ${err.message}`, "error");
    }
  });

  const switchTab = async (tabName) => {
    activeTab = tabName;
    document.querySelectorAll(".rail-nav-btn").forEach((b) => {
      const isActive = b.dataset.tab === activeTab;
      b.classList.toggle("active", isActive);
      b.setAttribute("aria-selected", String(isActive));
    });
    ALL_TABS.forEach((t) => {
      document.getElementById(`tab-${t}`)?.classList.toggle("hidden", activeTab !== t);
    });
    try {
      if (activeTab === "rules") {
        await refreshAll();
      } else if (activeTab === "interfaces") {
        await Promise.all([refreshInterfaces(), scrubberViews.refreshScrub()]);
      } else if (activeTab === "ipsets") {
        await scrubberViews.refreshIpsetsAndFeeds();
      } else if (activeTab === "automation") {
        await scrubberViews.refreshAutomation();
      } else if (activeTab === "engine") {
        recoveryPanel.refresh();
        await Promise.all([refreshEngine(), scrubberViews.refreshAdminPanels()]);
      }
    } catch (err) {
      toast(err.message, "error");
    }
  };

  document.querySelectorAll(".rail-nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("jump-datapath-btn").addEventListener("click", () => switchTab("interfaces"));
  document.getElementById("jump-snapshots-btn")?.addEventListener("click", () => switchTab("engine"));

  document.getElementById("poll-select").addEventListener("change", (e) => {
    pollIntervalMs = Number(e.target.value);
    startPolling();
  });
  document.getElementById("refresh-btn").addEventListener("click", () => refreshAll());

  const handleClearCounters = async () => {
    try {
      await api.clearCounters();
      toast("All counters cleared", "success");
      await refreshAll();
    } catch (err) {
      toast(err.message, "error");
    }
  };
  document.getElementById("clear-counters-btn").addEventListener("click", handleClearCounters);
  document.getElementById("engine-clear-counters").addEventListener("click", handleClearCounters);

  document.getElementById("open-add-btn").addEventListener("click", () => ruleBuilder.openAdd("visual"));
  document.getElementById("open-templates-btn").addEventListener("click", () => ruleBuilder.openAdd("templates"));
  document.getElementById("open-cli-btn").addEventListener("click", () => ruleBuilder.openAdd("cli"));

  document.getElementById("interfaces-tbody").addEventListener("change", async (e) => {
    const toggle = e.target.closest(".iface-toggle");
    if (!toggle) return;
    const swIf = Number(toggle.dataset.swif);
    const name = toggle.dataset.name;
    const enable = toggle.checked;
    try {
      await api.setInterface(swIf, enable);
      toast(`fastacl ${enable ? "enabled" : "disabled"} on ${name}`, "success");
      await Promise.all([refreshInterfaces(), refreshAll()]);
    } catch (err) {
      toggle.checked = !enable;
      toast(err.message, "error");
    }
  });

  document.getElementById("toggle-rule-stats").addEventListener("change", async (e) => {
    const enable = e.target.checked;
    try {
      await api.setRuleStats(enable);
      toast(`Per-rule statistics ${enable ? "enabled" : "disabled"}`, "success");
    } catch (err) {
      e.target.checked = !enable;
      toast(err.message, "error");
    }
  });

  document.getElementById("toggle-psample").addEventListener("change", async (e) => {
    const enable = e.target.checked;
    try {
      await api.setPsample(enable);
      toast(`Linux psample sampling ${enable ? "enabled" : "disabled"}`, "success");
    } catch (err) {
      e.target.checked = !enable;
      toast(err.message, "error");
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") ruleBuilder.close();
  });
}

async function boot() {
  initTheme();
  rulesTable = new RulesTable({
    onEdit: (rule) => ruleBuilder.openEdit(rule),
    onClone: (rule) => ruleBuilder.openClone(rule),
    onMutated: () => refreshAll(),
    confirm: confirmDialog,
    toast,
  });
  ruleBuilder = new RuleBuilder({
    onSaved: () => refreshAll(),
    getSuggestedOrder: () => rulesTable.getSuggestedNextOrder(),
    toast,
  });
  scrubberViews = new ScrubberViews({
    onMutated: () => refreshAll(),
    confirm: confirmDialog,
    toast,
  });
  recoveryPanel = new RecoveryPanel({
    onMutated: () => refreshAll(),
    confirm: confirmDialog,
    toast,
  });
  new ImportExportManager({
    onImported: () => refreshAll(),
    closeStudio: () => ruleBuilder.close(),
    toast,
  });

  initEventBindings();

  if (sessionStorage.getItem(EXPIRED_KEY)) {
    sessionStorage.removeItem(EXPIRED_KEY);
    toast("Session expired — please sign in again", "info");
  }

  try {
    const me = await api.authMe();
    if (me.authenticated) {
      await enterConsole(me.username, me.role || "admin");
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
}

boot();
