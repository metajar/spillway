// SPDX-License-Identifier: Apache-2.0
// Panel for saved state which is not in VPP: not applied at start, interface toggles, quarantined rules and an
// unreadable saved state.

import { api } from "./api.js";
import { escapeHtml, fmtTime, renderMatchTokens } from "./format.js";

const RANK = { viewer: 1, operator: 2, admin: 3 };

// Quarantined rules may be malformed: whatever cannot be rendered is shown as it is.
function ruleCell(rule) {
  try {
    // A string has a match method, so check the shape before rendering it.
    if (typeof rule.match !== "object") throw new TypeError("not a rule");
    const action = rule.action?.type ? `<span class="stamp stamp-neutral">${escapeHtml(rule.action.type)}</span> ` : "";
    return action + renderMatchTokens(rule.match, { includePrefixes: true });
  } catch {
    return escapeHtml(JSON.stringify(rule));
  }
}

function setList(sets) {
  return sets.map((s) => `${s.name} (VPP: ${s.live_entries}, saved: ${s.saved_entries})`).join(", ");
}

function unappliedText({ error, unsaved_changes: unsaved, replaced_ipsets: replaced = [], ...counts }) {
  const labels = { rules: "rules", ipsets: "IP sets", scrub: "scrub settings", interfaces: "interface toggles", engine_switches: "engine switches" };
  const missing = Object.entries(labels).filter(([key]) => counts[key]).map(([key, label]) => `${label}: ${counts[key]}`);
  const what = error ? `could not be compared with VPP (${error})` : `is not in VPP (${missing.join(", ")})`;
  const held = error || counts.rules || counts.ipsets || counts.scrub
    ? ` Changes to rules, IP sets and scrub settings are not saved until you choose${unsaved ? "; there are unsaved changes" : ""}.`
    : "";
  const sets = replaced.length ? ` Applying the saved state replaces the entries of these IP sets: ${setList(replaced)}.` : "";
  return `The web UI was started without restoring the saved state, and the saved state ${what}.${held}${sets}`;
}

export class RecoveryPanel {
  constructor({ onMutated, confirm, toast }) {
    this.onMutated = onMutated;
    this.confirm = confirm;
    this.toast = toast;
    this.role = "viewer";
    this.data = null;
    this.shown = "";
    this.notSaved = []; // IP sets named by the last "Keep what VPP has"
    this.requested = 0;
    this.answered = 0;
    this.bindEvents();
  }

  setRole(role) {
    this.role = role;
    this.shown = "";
  }

  bindEvents() {
    document.getElementById("recovery-retry").addEventListener("click", async () => {
      if (!(await this.confirm("Retry Quarantined Rules", "Try to install the quarantined rules again? Those VPP accepts take effect immediately."))) return;
      await this.act(async () => {
        const res = await api.retryQuarantine();
        this.toast(`Retry: ${res.restored} restored, ${res.dropped} dropped, ${res.pending} still quarantined`, res.pending ? "info" : "success");
      });
    });

    document.getElementById("recovery-tbody").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-quarantine-discard]");
      if (!btn) return;
      const { quarantineDiscard: id, order } = btn.dataset;
      if (!(await this.confirm("Discard Quarantined Rule", `Discard the quarantined rule with order ${order}? It cannot be restored afterwards.`))) return;
      await this.act(async () => {
        await api.discardQuarantined(id);
        this.toast("Quarantined rule discarded", "success");
      });
    });

    document.getElementById("recovery-node-state-tbody").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-interface-forget]");
      if (!btn) return;
      const name = btn.dataset.interfaceForget;
      if (!(await this.confirm("Forget Interface", `Forget the saved filter toggle of ${name}? If the interface is created again, it stays unfiltered until you turn it on.`))) return;
      await this.act(async () => {
        await api.forgetInterface(name);
        this.toast("Saved interface toggle forgotten", "success");
      });
    });

    document.getElementById("recovery-apply-saved").addEventListener("click", async () => {
      if (!(await this.confirm("Apply Saved State", "Replace the live rules, IP set entries, scrub settings and toggles with the saved ones? Rules which are live but not saved are removed."))) return;
      await this.act(async () => {
        const res = await api.restorePersistence();
        const held = res.quarantined ? `; ${res.quarantined} quarantined` : "";
        this.toast(`Saved state applied, rules: ${res.restored_rules}${held}`, res.quarantined ? "info" : "success");
      });
    });

    document.getElementById("recovery-keep-live").addEventListener("click", async () => {
      if (!(await this.confirm("Keep What VPP Has", "Save what VPP has now over the saved state? The saved rules and settings missing in VPP cannot be recovered afterwards."))) return;
      await this.act(async () => {
        const { ipsets_not_saved: notSaved = [] } = await api.savePersistence();
        this.notSaved = notSaved;
        this.shown = "";
        this.toast(notSaved.length ? "Saved, except the entries of some IP sets" : "The live state is now the saved state", notSaved.length ? "info" : "success");
      });
    });

    document.getElementById("recovery-unreadable-discard").addEventListener("click", async () => {
      if (!(await this.confirm("Discard Unreadable State", "Discard the saved state which could not be applied? The rules in it cannot be recovered afterwards."))) return;
      await this.act(async () => {
        await api.discardUnreadable();
        this.toast("Unreadable state discarded", "success");
      });
    });
  }

  async act(action) {
    try {
      await action();
    } catch (err) {
      this.toast(err.message, "error");
    }
    await this.onMutated(); // refreshes this panel too
  }

  async refresh() {
    const request = ++this.requested;
    try {
      const data = await api.getRecovery();
      // A response older than one already handled is stale; a slow one is not.
      if (request < this.answered) return;
      this.answered = request;
      // Only redraw on change, so the poll does not replace a button being clicked.
      const shown = JSON.stringify(data);
      if (shown === this.shown) return;
      this.render(data);
      this.shown = shown;
    } catch {
      // Keep what was last shown; the next refresh tries again.
    }
  }

  render({ quarantine, unreadable, unapplied, interfaces, engine_switches: switches }) {
    const rank = RANK[this.role] || 0;
    const toggle = (id, visible) => document.getElementById(id).classList.toggle("hidden", !visible);
    const n = quarantine.length;
    toggle("recovery-panel", n || unreadable || unapplied || interfaces.length || switches.length || this.notSaved.length);
    toggle("recovery-node-state", interfaces.length || switches.length);
    toggle("recovery-unapplied", unapplied);
    toggle("recovery-not-saved", this.notSaved.length);
    document.getElementById("recovery-not-saved").textContent =
      `These IP sets stay as they are in VPP, but their entries could not be saved, because VPP reports only how many there are: ${setList(this.notSaved)}.`;
    toggle("recovery-apply-saved", rank >= RANK.operator);
    toggle("recovery-keep-live", rank >= RANK.operator);
    toggle("recovery-quarantine", n);
    toggle("recovery-unreadable", unreadable);
    toggle("recovery-retry", rank >= RANK.operator && quarantine.some((e) => !e.permanent));
    toggle("recovery-unreadable-discard", rank >= RANK.admin);

    if (unapplied) document.getElementById("recovery-unapplied-text").textContent = unappliedText(unapplied);

    const unfiltered = interfaces.filter((i) => i.enable).length;
    document.getElementById("recovery-node-state-summary").textContent = unfiltered
      ? `The filter is not active on ${unfiltered === 1 ? "1 interface" : `${unfiltered} interfaces`} where it is switched on`
      : "Saved toggles are waiting to be applied to VPP";
    document.getElementById("recovery-node-state-tbody").innerHTML = [...interfaces, ...switches]
      .map((item) => {
        const forget = rank >= RANK.operator && interfaces.includes(item)
          ? `<button type="button" class="btn btn-danger-ghost btn-xs" data-interface-forget="${escapeHtml(item.name)}">Forget</button>`
          : "";
        return `
      <tr>
        <td class="mono">${escapeHtml(item.name)}</td>
        <td>${item.enable ? "On" : "Off"}</td>
        <td>${escapeHtml(item.error)}</td>
        <td class="num">${forget}</td>
      </tr>`;
      })
      .join("");

    document.getElementById("recovery-summary").textContent =
      n === 1 ? "1 rule is quarantined: VPP did not take it" : `${n} rules are quarantined: VPP did not take them`;
    if (unreadable) {
      const count = unreadable.rules ? ` (${unreadable.rules} rules)` : "";
      document.getElementById("recovery-unreadable-text").textContent =
        `The saved state could not be applied${count}, ${fmtTime(unreadable.at)}: ${unreadable.error}`;
    }

    document.getElementById("recovery-tbody").innerHTML = quarantine
      .map((e) => {
        const order = escapeHtml(e.rule?.order ?? "—");
        const sets = Object.entries(e.ipsets || {})
          .map(([field, name]) => `${field.startsWith("src") ? "src" : "dst"} @${escapeHtml(name)}`)
          .join(", ");
        const permanent = e.permanent ? ` <span class="stamp stamp-amber">Permanent</span>` : "";
        const discard = rank >= RANK.admin
          ? `<button type="button" class="btn btn-danger-ghost btn-xs" data-quarantine-discard="${escapeHtml(e.id)}" data-order="${order}">Discard</button>`
          : "";
        return `
      <tr>
        <td class="mono">${order}</td>
        <td>${ruleCell(e.rule)}</td>
        <td class="mono">${sets || "—"}</td>
        <td>${escapeHtml(e.error)}${permanent}</td>
        <td>${escapeHtml(fmtTime(e.at))}</td>
        <td class="num">${discard}</td>
      </tr>`;
      })
      .join("");
  }
}
