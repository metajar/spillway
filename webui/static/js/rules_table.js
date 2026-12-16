// SPDX-License-Identifier: Apache-2.0
// Precedence-sorted FlowSpec v2 dispatch table with drag-and-drop, inline order edits & Shadow->Enforce.

import { api } from "./api.js";
import {
  ICONS,
  copyToClipboard,
  escapeHtml,
  fmtBps,
  fmtBytes,
  fmtCount,
  fmtDuration,
  fmtPps,
  renderMatchTokens,
} from "./format.js";

export class RulesTable {
  constructor({ onEdit, onClone, onMutated, confirm, toast }) {
    this.onEdit = onEdit;
    this.onClone = onClone;
    this.onMutated = onMutated;
    this.confirm = confirm;
    this.toast = toast;

    this.rules = [];
    this.selected = new Set();
    this.filter = "all";
    this.search = "";
    this.dragSourceId = null;
    this.editingOrder = false;

    this.tbody = document.getElementById("rules-tbody");
    this.selectAll = document.getElementById("select-all-rules");
    this.bulkDeleteBtn = document.getElementById("bulk-delete-btn");
    this.selectedCountEl = document.getElementById("selected-count");
    this.searchInput = document.getElementById("rule-search");
    this.filterPills = document.getElementById("filter-pills");

    this._bindEvents();
  }

  _bindEvents() {
    this.searchInput.addEventListener("input", () => {
      this.search = this.searchInput.value.trim().toLowerCase();
      this.render();
    });

    this.filterPills.addEventListener("click", (e) => {
      const btn = e.target.closest(".filter-pill");
      if (!btn) return;
      this.filter = btn.dataset.filter;
      this.filterPills.querySelectorAll(".filter-pill").forEach((p) => {
        p.classList.toggle("active", p.dataset.filter === this.filter);
      });
      this.render();
    });

    this.selectAll.addEventListener("change", () => {
      const visible = this.getVisibleRules();
      if (this.selectAll.checked) {
        visible.forEach((r) => this.selected.add(r.rule_index));
      } else {
        visible.forEach((r) => this.selected.delete(r.rule_index));
      }
      this.render();
    });

    this.bulkDeleteBtn.addEventListener("click", async () => {
      const ids = Array.from(this.selected);
      if (!ids.length) return;
      const fsCount = this.rules.filter((r) => this.selected.has(r.rule_index) && r.source === "flowspec").length;
      const fsNote = fsCount
        ? ` This will also withdraw ${fsCount} linked GoBGP FlowSpec announcement(s).`
        : "";
      const ok = await this.confirm(
        "Delete Selected Rules",
        `Remove ${ids.length} selected rule(s) from VPP immediately?${fsNote}`
      );
      if (!ok) return;
      try {
        const res = await api.bulkDeleteRules(ids);
        this.selected.clear();
        const wTxt = res.flowspec_withdrawn
          ? ` & withdrew ${res.flowspec_withdrawn} GoBGP FlowSpec route(s)`
          : "";
        this.toast(`Deleted ${res.deleted.length} rule(s)${wTxt}`, "success");
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("renumber-btn").addEventListener("click", async () => {
      if (!this.rules.length) return;
      const ids = this.rules.map((r) => r.rule_index);
      try {
        const res = await api.reorderSequence(ids, 10, 10);
        this.toast(`Renumbered rules in steps of 10 (${res.moved} updated hitlessly)`, "success");
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    document.getElementById("flush-all-btn").addEventListener("click", async () => {
      if (!this.rules.length) {
        this.toast("No rules to flush", "info");
        return;
      }
      const fsCount = this.rules.filter((r) => r.source === "flowspec").length;
      const fsNote = fsCount
        ? ` Also withdraws ${fsCount} linked GoBGP FlowSpec announcement(s).`
        : "";
      const ok = await this.confirm(
        "Flush All Rules",
        `Delete ALL ${this.rules.length} installed rule(s)? Traffic will pass unfiltered until new rules are installed.${fsNote}`
      );
      if (!ok) return;
      try {
        const res = await api.deleteAllRules();
        this.selected.clear();
        const wTxt = res.flowspec_withdrawn
          ? ` & withdrew ${res.flowspec_withdrawn} GoBGP FlowSpec route(s)`
          : "";
        this.toast(`All rules removed${wTxt}`, "success");
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    this.tbody.addEventListener("click", (e) => this._handleRowClick(e));
    this.tbody.addEventListener("change", (e) => {
      const cb = e.target.closest(".row-select");
      if (!cb) return;
      const id = Number(cb.dataset.id);
      if (cb.checked) this.selected.add(id);
      else this.selected.delete(id);
      this._updateBulkBar();
    });

    this.tbody.addEventListener("dragstart", (e) => {
      const tr = e.target.closest("tr[data-id]");
      if (!tr) return;
      this.dragSourceId = Number(tr.dataset.id);
      tr.classList.add("dragging");
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", String(this.dragSourceId));
    });

    this.tbody.addEventListener("dragend", () => {
      this.dragSourceId = null;
      this._clearDragMarkers();
    });

    this.tbody.addEventListener("dragover", (e) => {
      if (this.dragSourceId === null) return;
      const tr = e.target.closest("tr[data-id]");
      if (!tr) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "move";
      this._clearDragMarkers(false);
      const rect = tr.getBoundingClientRect();
      const before = e.clientY < rect.top + rect.height / 2;
      tr.classList.add(before ? "drag-over-top" : "drag-over-bottom");
    });

    this.tbody.addEventListener("drop", async (e) => {
      if (this.dragSourceId === null) return;
      e.preventDefault();
      const tr = e.target.closest("tr[data-id]");
      const sourceId = this.dragSourceId;
      this.dragSourceId = null;
      this._clearDragMarkers();
      if (!tr) return;
      const targetId = Number(tr.dataset.id);
      if (targetId === sourceId) return;
      const rect = tr.getBoundingClientRect();
      const insertBefore = e.clientY < rect.top + rect.height / 2;
      await this._moveRuleRelative(sourceId, targetId, insertBefore);
    });
  }

  _clearDragMarkers(clearDragging = true) {
    this.tbody.querySelectorAll("tr").forEach((r) => {
      r.classList.remove("drag-over-top", "drag-over-bottom");
      if (clearDragging) r.classList.remove("dragging");
    });
  }

  setRules(rules) {
    this.rules = rules || [];
    const present = new Set(this.rules.map((r) => r.rule_index));
    for (const id of Array.from(this.selected)) {
      if (!present.has(id)) this.selected.delete(id);
    }
    this.render();
  }

  getSuggestedNextOrder() {
    if (!this.rules.length) return 10;
    const maxOrder = Math.max(...this.rules.map((r) => r.order));
    return maxOrder + 10;
  }

  getVisibleRules() {
    return this.rules.filter((r) => {
      if (this.filter === "drop" && r.action.type !== "drop") return false;
      if (this.filter === "police" && r.action.type !== "police") return false;
      if (this.filter === "redirect" && r.action.type !== "redirect") return false;
      if (this.filter === "permit" && r.action.type !== "permit") return false;
      if (this.filter === "shadow" && !r.action.shadow) return false;
      if (this.filter === "flowspec" && r.source !== "flowspec") return false;
      if (this.filter === "v4" && r.match.ip_version !== 4) return false;
      if (this.filter === "v6" && r.match.ip_version !== 6) return false;
      if (this.filter === "hit" && (r.stats?.packet_count || 0) === 0) return false;

      if (this.search) {
        const hay = `${r.rule_index} ${r.order} ${r.action.type} ${r.source || ""} ${r.cli}`.toLowerCase();
        if (!hay.includes(this.search)) return false;
      }
      return true;
    });
  }

  _updateBulkBar() {
    const count = this.selected.size;
    this.selectedCountEl.textContent = String(count);
    this.bulkDeleteBtn.classList.toggle("hidden", count === 0);

    const visible = this.getVisibleRules();
    const allChecked =
      visible.length > 0 && visible.every((r) => this.selected.has(r.rule_index));
    this.selectAll.checked = allChecked;
    this.selectAll.indeterminate = !allChecked && count > 0;
  }

  _formatActionStamp(r) {
    const a = r.action;
    const cls =
      a.type === "drop"
        ? "stamp-drop"
        : a.type === "police"
          ? "stamp-amber"
          : a.type === "redirect"
            ? "stamp-v6"
            : "stamp-permit";
    const badges = [`<span class="stamp ${cls}">${escapeHtml(a.type)}</span>`];
    if (r.source === "flowspec") {
      const peersTxt = r.flowspec?.target_peer_names?.length
        ? r.flowspec.target_peer_names.join(", ")
        : "All GoBGP Peers";
      badges.push(
        `<span class="stamp stamp-flowspec" title="Installed via GoBGP FlowSpec (${escapeHtml(peersTxt)}). Deleting withdraws from GoBGP.">FlowSpec</span>`
      );
    }
    if (a.shadow) {
      badges.push(`<span class="stamp stamp-amber" title="Dry-run shadow mode: counts hits without enforcing">shadow</span>`);
    }
    if (a.rate_pps > 0) {
      badges.push(`<span class="stamp stamp-neutral mono">${fmtCount(a.rate_pps)} pps</span>`);
    }
    if (a.rate_bps > 0) {
      badges.push(`<span class="stamp stamp-neutral mono">${fmtBps(a.rate_bps)}</span>`);
    }
    if (a.per_src_pps > 0) {
      badges.push(`<span class="stamp stamp-neutral mono">${a.per_src_pps}/src</span>`);
    }
    if (a.set_dscp !== null && a.set_dscp !== undefined) {
      badges.push(`<span class="stamp stamp-neutral mono">dscp:${a.set_dscp}</span>`);
    }
    if (a.redirect_sw_if_index !== null && a.redirect_sw_if_index !== undefined) {
      badges.push(`<span class="stamp stamp-neutral mono">if#${a.redirect_sw_if_index}</span>`);
    }
    if (a.ttl_sec > 0) {
      const rem = r.stats?.remaining_ttl_sec ?? 0;
      const lbl = rem > 0 ? `TTL ${fmtDuration(rem)}` : "expired";
      badges.push(`<span class="stamp ${rem > 0 ? "stamp-neutral" : "stamp-drop"} mono">${lbl}</span>`);
    }
    if (a.sample_ratio > 0) {
      badges.push(
        `<span class="stamp stamp-amber mono" title="Sampled: ${fmtCount(r.stats.sample_count)}, Missed: ${fmtCount(r.stats.sample_missed)}">1:${a.sample_ratio}${a.sample_group ? ` g:${a.sample_group}` : ""}</span>`
      );
    }
    return badges.join("");
  }

  _formatEndpoint(m, isDst) {
    const negSet = new Set(Array.isArray(m.negate) ? m.negate : []);
    const pfx = isDst ? m.dst : m.src;
    const setId = isDst ? m.dst_ipset_id : m.src_ipset_id;
    const setName = isDst ? m.dst_ipset_name : m.src_ipset_name;
    const pfxKey = isDst ? "dst" : "src";
    const setKey = isDst ? "dst_ipset" : "src_ipset";
    const isV6 = m.ip_version === 6;
    const famTag = isDst
      ? `<span class="stamp ${isV6 ? "stamp-v6" : "stamp-v4"}">${isV6 ? "v6" : "v4"}</span>`
      : "";

    const parts = [];
    if (pfx) {
      const neg = negSet.has(pfxKey) ? `<span class="neg-bang">!</span>` : "";
      parts.push(`<span class="mono">${neg}${escapeHtml(pfx)}</span>`);
    }
    if (setId !== null && setId !== undefined) {
      const neg = negSet.has(setKey) ? "!" : "";
      parts.push(`<span class="stamp stamp-v4 mono">${neg}@${escapeHtml(setName || `set:${setId}`)}</span>`);
    }
    if (!parts.length) {
      parts.push(`<span class="prefix-any">any</span>`);
    }
    return `<span class="prefix-cell">${famTag}${parts.join(" ")}</span>`;
  }

  render() {
    const visible = this.getVisibleRules();
    this._updateBulkBar();
    // A poll must not replace the row being dragged or the order being typed.
    if (this.editingOrder || this.dragSourceId !== null) return;

    if (!visible.length) {
      const msg = this.rules.length
        ? "No rules match the current search or filter."
        : "No rules installed. Click Add Rule, load a DDoS template, or paste VPP CLI rules to populate the table.";
      this.tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${escapeHtml(msg)}</td></tr>`;
      return;
    }

    const maxPps = Math.max(...visible.map((r) => r.stats?.pps || 0), 1);

    this.tbody.innerHTML = visible
      .map((r, visIdx) => {
        const isDrop = r.action.type === "drop";
        const checked = this.selected.has(r.rule_index) ? "checked" : "";
        const tieBadge = r.order_tie
          ? `<span class="stamp stamp-amber" title="Shares order ${r.order}; VPP breaks ties by RFC 8955/8956 FlowSpec canonical order">tie</span>`
          : "";
        const sharePct = r.stats?.pps > 0 ? Math.max(4, Math.min(100, (r.stats.pps / maxPps) * 100)) : 0;
        const enforceBtn = r.action.shadow
          ? `<button type="button" class="btn btn-primary btn-xs" data-op="enforce" data-id="${r.rule_index}" title="Promote shadow rule to live enforcement">Enforce</button>`
          : "";

        return `
        <tr data-id="${r.rule_index}" draggable="true">
          <td class="col-drag">
            <div class="drag-cell-inner">
              <span class="drag-handle" title="Drag row to reorder">${ICONS.grip}</span>
              <input type="checkbox" class="row-select" data-id="${r.rule_index}" aria-label="Select rule ${r.rule_index}" ${checked}>
            </div>
          </td>
          <td class="col-order">
            <div class="order-cell">
              <span class="rank-num mono" title="Evaluation rank #${r.rank} (VPP rule_index ${r.rule_index})">#${r.rank}</span>
              <button type="button" class="order-pill" data-op="inline-order" data-id="${r.rule_index}" title="Click to edit order">${r.order}</button>
              ${tieBadge}
            </div>
          </td>
          <td class="col-action">
            <div class="action-stack">
              ${this._formatActionStamp(r)}
            </div>
          </td>
          <td class="col-prefix">${this._formatEndpoint(r.match, true)}</td>
          <td class="col-prefix">${this._formatEndpoint(r.match, false)}</td>
          <td class="col-match">
            <div class="match-list">${renderMatchTokens(r.match)}</div>
          </td>
          <td class="col-stats num">
            <div class="stats-cell mono">
              <span class="stats-rate">${fmtPps(r.stats.pps)} &middot; ${fmtBps(r.stats.l3_bps)}</span>
              <span class="stats-totals">${fmtCount(r.stats.packet_count)} pkts &middot; ${fmtBytes(r.stats.byte_count)}</span>
              <div class="hit-bar-track"><div class="hit-bar-fill ${isDrop ? "is-drop" : ""}" style="width:${sharePct.toFixed(1)}%"></div></div>
            </div>
          </td>
          <td class="col-ops">
            <div class="row-ops">
              ${enforceBtn}
              <button type="button" class="op-btn" data-op="up" data-id="${r.rule_index}" ${visIdx === 0 ? "disabled" : ""} title="Move up" aria-label="Move rule up">${ICONS.up}</button>
              <button type="button" class="op-btn" data-op="down" data-id="${r.rule_index}" ${visIdx === visible.length - 1 ? "disabled" : ""} title="Move down" aria-label="Move rule down">${ICONS.down}</button>
              <button type="button" class="op-btn" data-op="edit" data-id="${r.rule_index}" title="Edit rule" aria-label="Edit rule">${ICONS.edit}</button>
              <button type="button" class="op-btn" data-op="clone" data-id="${r.rule_index}" title="Clone rule" aria-label="Clone rule">${ICONS.clone}</button>
              <button type="button" class="op-btn" data-op="copy" data-id="${r.rule_index}" title="Copy VPP CLI command" aria-label="Copy CLI">${ICONS.terminal}</button>
              <button type="button" class="op-btn danger" data-op="del" data-id="${r.rule_index}" title="Delete rule" aria-label="Delete rule">${ICONS.trash}</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  async _handleRowClick(e) {
    const btn = e.target.closest("[data-op]");
    if (!btn) return;
    const op = btn.dataset.op;
    const id = Number(btn.dataset.id);
    const rule = this.rules.find((r) => r.rule_index === id);
    if (!rule) return;

    if (op === "edit") {
      this.onEdit(rule);
    } else if (op === "clone") {
      this.onClone(rule);
    } else if (op === "enforce") {
      try {
        await api.enforceRule(id);
        this.toast(`Rule #${id} promoted from Shadow to live enforcement`, "success");
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    } else if (op === "copy") {
      try {
        await copyToClipboard(rule.cli);
        this.toast("Copied CLI command", "success");
      } catch {
        this.toast("Clipboard unavailable", "error");
      }
    } else if (op === "del") {
      const isFs = rule.source === "flowspec";
      const ok = await this.confirm(
        `Delete Rule #${rule.rule_index}`,
        isFs
          ? `Remove order ${rule.order} (${rule.action.type.toUpperCase()}) rule from VPP and withdraw its GoBGP FlowSpec announcement?`
          : `Remove order ${rule.order} (${rule.action.type.toUpperCase()}) rule from VPP?`
      );
      if (!ok) return;
      try {
        const res = await api.deleteRule(id);
        this.selected.delete(id);
        this.toast(
          res.flowspec_withdrawn
            ? `Deleted rule #${id} & withdrew GoBGP FlowSpec announcement`
            : `Deleted rule #${id}`,
          "success"
        );
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
      }
    } else if (op === "up") {
      const idx = this.rules.findIndex((r) => r.rule_index === id);
      if (idx > 0) {
        await this._moveRuleRelative(id, this.rules[idx - 1].rule_index, true);
      }
    } else if (op === "down") {
      const idx = this.rules.findIndex((r) => r.rule_index === id);
      if (idx >= 0 && idx < this.rules.length - 1) {
        await this._moveRuleRelative(id, this.rules[idx + 1].rule_index, false);
      }
    } else if (op === "inline-order") {
      this._openInlineOrderEditor(btn, rule);
    }
  }

  _openInlineOrderEditor(pillBtn, rule) {
    const input = document.createElement("input");
    input.type = "number";
    input.min = "0";
    input.max = "4294967295";
    input.value = String(rule.order);
    input.className = "mono order-inline-input";
    this.editingOrder = true;
    pillBtn.replaceWith(input);
    input.focus();
    input.select();

    let committed = false;
    const finish = async (save) => {
      if (committed) return;
      committed = true;
      this.editingOrder = false;
      const newOrder = Number(input.value);
      if (!save || !Number.isInteger(newOrder) || newOrder < 0 || newOrder === rule.order) {
        this.render();
        return;
      }
      try {
        await api.reorderAssignments([{ rule_index: rule.rule_index, order: newOrder }]);
        this.toast(`Moved rule to order ${newOrder} (hitless)`, "success");
        await this.onMutated();
      } catch (err) {
        this.toast(err.message, "error");
        this.render();
      }
    };

    input.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        finish(true);
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        finish(false);
      }
    });
    input.addEventListener("blur", () => finish(true));
  }

  async _moveRuleRelative(sourceId, targetId, insertBefore) {
    const list = this.rules.map((r) => r);
    const fromIdx = list.findIndex((r) => r.rule_index === sourceId);
    if (fromIdx === -1) return;
    const [moved] = list.splice(fromIdx, 1);
    let toIdx = list.findIndex((r) => r.rule_index === targetId);
    if (toIdx === -1) return;
    if (!insertBefore) toIdx += 1;
    list.splice(toIdx, 0, moved);

    const prev = toIdx > 0 ? list[toIdx - 1] : null;
    const next = toIdx + 1 < list.length ? list[toIdx + 1] : null;

    let smartOrder = null;
    if (!prev && next && next.order >= 1) {
      smartOrder = next.order >= 10 ? next.order - 10 : Math.floor(next.order / 2);
      if (smartOrder === next.order) smartOrder = null;
    } else if (prev && !next) {
      smartOrder = prev.order + 10;
    } else if (prev && next && next.order - prev.order >= 2) {
      smartOrder = Math.floor((prev.order + next.order) / 2);
    }

    try {
      if (smartOrder !== null && smartOrder !== moved.order) {
        await api.reorderAssignments([{ rule_index: moved.rule_index, order: smartOrder }]);
        this.toast(`Reordered rule hitlessly to order ${smartOrder}`, "success");
      } else {
        const seq = list.map((r) => r.rule_index);
        const res = await api.reorderSequence(seq, 10, 10);
        this.toast(`Reordered rules (${res.moved} updated hitlessly)`, "success");
      }
      await this.onMutated();
    } catch (err) {
      this.toast(err.message, "error");
    }
  }
}
