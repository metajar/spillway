// SPDX-License-Identifier: Apache-2.0
// Slide-over Visual FlowSpec v2 Rule Builder & DDoS Templates gallery.

import { api } from "./api.js";
import {
  FRAG_BITS,
  ICONS,
  TCP_BITS,
  buildCliPreview,
  copyToClipboard,
  escapeHtml,
  fmtRange,
  renderMatchTokens,
} from "./format.js";

const OFFSET_PRESETS = {
  ntp: { base: "payload", byte_offset: 0, bit_offset: 0, bit_len: 32, value: "0x1700032a", mask: "0x07ffffff" },
  "dns-qr": { base: "payload", byte_offset: 2, bit_offset: 0, bit_len: 1, value: "0x1", mask: "0x1" },
  memcached: { base: "payload", byte_offset: 0, bit_offset: 0, bit_len: 64, value: "0x0000000000010000", mask: "" },
  "v6-fl": { base: "l3", byte_offset: 1, bit_offset: 4, bit_len: 20, value: "0xabcde", mask: "" },
};

function parseHexOrDec(str) {
  const s = String(str ?? "").trim();
  if (!s) return null;
  const n = Number(s);
  return Number.isInteger(n) && n >= 0 ? n : null;
}

export class RuleBuilder {
  constructor({ onSaved, getSuggestedOrder, toast }) {
    this.onSaved = onSaved;
    this.getSuggestedOrder = getSuggestedOrder;
    this.toast = toast;
    this.templates = [];
    this.ipsets = [];
    this.interfaces = [];
    this.activeCategory = "All";
    this.ipVersion = 4;
    this.actionType = "drop";
    this.editIndex = null;

    this._cacheDom();
    this._buildBitmaskMatrices();
    this._bindEvents();
  }

  _cacheDom() {
    this.modal = document.getElementById("studio-modal");
    this.title = document.getElementById("studio-title");
    this.subtitle = document.getElementById("studio-subtitle");
    this.tabs = document.getElementById("studio-tabs");
    this.form = document.getElementById("visual-form");

    this.fOrder = document.getElementById("f-order");
    this.fDst = document.getElementById("f-dst");
    this.fSrc = document.getElementById("f-src");
    this.fDstIpset = document.getElementById("f-dst-ipset");
    this.fSrcIpset = document.getElementById("f-src-ipset");
    this.fProtoPreset = document.getElementById("f-proto-preset");
    this.fProto = document.getElementById("f-proto");
    this.fDstPort = document.getElementById("f-dst-port");
    this.fSrcPort = document.getElementById("f-src-port");
    this.fEitherPort = document.getElementById("f-either-port");
    this.fIcmpType = document.getElementById("f-icmp-type");
    this.fIcmpCode = document.getElementById("f-icmp-code");
    this.fTcpVal = document.getElementById("f-tcp-val");
    this.fTcpMask = document.getElementById("f-tcp-mask");
    this.fPktLen = document.getElementById("f-pkt-len");
    this.fDscp = document.getElementById("f-dscp");
    this.fTtl = document.getElementById("f-ttl");
    this.fIpId = document.getElementById("f-ip-id");
    this.fVlan = document.getElementById("f-vlan");
    this.fSubstr = document.getElementById("f-substr");
    this.fSubstrDepth = document.getElementById("f-substr-depth");
    this.fFragVal = document.getElementById("f-frag-val");
    this.fFragMask = document.getElementById("f-frag-mask");

    // Action v2 controls
    this.fShadow = document.getElementById("f-shadow");
    this.fTtlSec = document.getElementById("f-ttl-sec");
    this.fSetDscp = document.getElementById("f-set-dscp");
    this.fRedirectIf = document.getElementById("f-redirect-if");
    this.fRatePps = document.getElementById("f-rate-pps");
    this.fBurstPkts = document.getElementById("f-burst-pkts");
    this.fRateBps = document.getElementById("f-rate-bps");
    this.fBurstBytes = document.getElementById("f-burst-bytes");
    this.fPerSrcPps = document.getElementById("f-per-src-pps");
    this.fPerSrcBurst = document.getElementById("f-per-src-burst");
    this.policeFields = document.getElementById("f-police-fields");
    this.redirectFields = document.getElementById("f-redirect-fields");

    this.fSampleRatio = document.getElementById("f-sample-ratio");
    this.fSampleGroup = document.getElementById("f-sample-group");

    this.cliPreview = document.getElementById("visual-cli-preview");
    this.visualError = document.getElementById("visual-error");
    this.submitBtn = document.getElementById("visual-submit");
    this.tcpMatrix = document.getElementById("tcp-flags-matrix");
    this.fragMatrix = document.getElementById("frag-flags-matrix");
    this.offsetList = document.getElementById("offset-terms-list");
    this.addOffsetBtn = document.getElementById("add-offset-btn");

    this.templatesCatRow = document.getElementById("template-categories");
    this.templatesGrid = document.getElementById("templates-grid");
  }

  _buildBitmaskMatrices() {
    this.tcpMatrix.innerHTML = TCP_BITS.map(
      (b) => `
      <button type="button" class="bit-btn" data-bit="${b.bit}" data-state="any">
        <span class="bit-name">${b.name}</span>
        <span class="bit-state">Any</span>
      </button>`
    ).join("");

    this.fragMatrix.innerHTML = FRAG_BITS.map(
      (b) => `
      <button type="button" class="bit-btn" data-bit="${b.bit}" data-state="any" title="${b.label}">
        <span class="bit-name">${b.name}</span>
        <span class="bit-state">Any</span>
      </button>`
    ).join("");
  }

  setContext({ ipsets = [], interfaces = [] }) {
    this.ipsets = ipsets;
    this.interfaces = interfaces;
    const prevDst = this.fDstIpset.value;
    const prevSrc = this.fSrcIpset.value;
    const prevRedir = this.fRedirectIf.value;

    const setOpts =
      `<option value="">None</option>` +
      ipsets
        .map(
          (s) =>
            `<option value="${s.set_id}">@${escapeHtml(s.name)} (${s.is_ip6 ? "IPv6" : "IPv4"}, ${s.n_entries})</option>`
        )
        .join("");
    this.fDstIpset.innerHTML = setOpts;
    this.fSrcIpset.innerHTML = setOpts;
    this.fDstIpset.value = prevDst;
    this.fSrcIpset.value = prevSrc;

    const ifOpts =
      `<option value="">Keep normal forwarding (DSCP remark only)</option>` +
      interfaces
        .map((i) => `<option value="${i.sw_if_index}">${escapeHtml(i.name)} (sw_if ${i.sw_if_index})</option>`)
        .join("");
    this.fRedirectIf.innerHTML = ifOpts;
    this.fRedirectIf.value = prevRedir;
  }

  _bindEvents() {
    document.getElementById("studio-close").addEventListener("click", () => this.close());
    this.modal.querySelectorAll(".modal-cancel").forEach((btn) =>
      btn.addEventListener("click", () => this.close())
    );
    this.modal.addEventListener("click", (e) => {
      if (e.target === this.modal) this.close();
    });

    this.tabs.addEventListener("click", (e) => {
      const btn = e.target.closest(".drawer-tab");
      if (!btn) return;
      this.switchMode(btn.dataset.mode);
    });

    document.getElementById("f-ipver-group").addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      this.setIpVersion(Number(btn.dataset.ipver));
      this.updatePreview();
    });

    document.getElementById("f-action-group").addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      this.setActionType(btn.dataset.action);
      this.updatePreview();
    });

    document.getElementById("f-order-auto").addEventListener("click", () => {
      this.fOrder.value = String(this.getSuggestedOrder());
      this.updatePreview();
    });

    const autoDetectFamily = (val) => {
      if (val.includes(":")) this.setIpVersion(6);
      else if (/^\d+\.\d+/.test(val.trim())) this.setIpVersion(4);
    };
    this.fDst.addEventListener("input", () => {
      autoDetectFamily(this.fDst.value);
      this.updatePreview();
    });
    this.fSrc.addEventListener("input", () => {
      autoDetectFamily(this.fSrc.value);
      this.updatePreview();
    });

    this.fProtoPreset.addEventListener("change", () => {
      const v = this.fProtoPreset.value;
      if (v === "custom") this.fProto.focus();
      else this.fProto.value = v;
      this.updatePreview();
    });
    this.fProto.addEventListener("input", () => {
      const v = this.fProto.value.trim();
      const opts = Array.from(this.fProtoPreset.options).map((o) => o.value);
      this.fProtoPreset.value = !v ? "" : opts.includes(v) ? v : "custom";
      this.updatePreview();
    });

    this.tcpMatrix.addEventListener("click", (e) => {
      const btn = e.target.closest(".bit-btn");
      if (!btn) return;
      this._cycleBitBtn(btn);
      this._syncInputsFromMatrix(this.tcpMatrix, this.fTcpVal, this.fTcpMask, 2);
      if (this.fTcpMask.value && !this.fProto.value) {
        this.fProto.value = "6";
        this.fProtoPreset.value = "6";
      }
      this.updatePreview();
    });
    document.getElementById("tcp-presets").addEventListener("click", (e) => {
      const btn = e.target.closest(".chip-btn");
      if (!btn) return;
      if (btn.dataset.val === "") {
        this.fTcpVal.value = "";
        this.fTcpMask.value = "";
      } else {
        const v = Number(btn.dataset.val);
        const m = Number(btn.dataset.mask);
        this.fTcpVal.value = `0x${v.toString(16).padStart(2, "0")}`;
        this.fTcpMask.value = `0x${m.toString(16).padStart(2, "0")}`;
        if (!this.fProto.value) {
          this.fProto.value = "6";
          this.fProtoPreset.value = "6";
        }
      }
      this._syncMatrixFromInputs(this.tcpMatrix, this.fTcpVal, this.fTcpMask);
      this.updatePreview();
    });
    this.fTcpVal.addEventListener("input", () => {
      this._syncMatrixFromInputs(this.tcpMatrix, this.fTcpVal, this.fTcpMask);
      this.updatePreview();
    });
    this.fTcpMask.addEventListener("input", () => {
      this._syncMatrixFromInputs(this.tcpMatrix, this.fTcpVal, this.fTcpMask);
      this.updatePreview();
    });

    this.fragMatrix.addEventListener("click", (e) => {
      const btn = e.target.closest(".bit-btn");
      if (!btn) return;
      this._cycleBitBtn(btn);
      this._syncInputsFromMatrix(this.fragMatrix, this.fFragVal, this.fFragMask, 1);
      this.updatePreview();
    });
    document.getElementById("frag-presets").addEventListener("click", (e) => {
      const btn = e.target.closest(".chip-btn");
      if (!btn) return;
      if (btn.dataset.val === "") {
        this.fFragVal.value = "";
        this.fFragMask.value = "";
      } else {
        this.fFragVal.value = `0x${Number(btn.dataset.val).toString(16)}`;
        this.fFragMask.value = `0x${Number(btn.dataset.mask).toString(16)}`;
      }
      this._syncMatrixFromInputs(this.fragMatrix, this.fFragVal, this.fFragMask);
      this.updatePreview();
    });
    this.fFragVal.addEventListener("input", () => {
      this._syncMatrixFromInputs(this.fragMatrix, this.fFragVal, this.fFragMask);
      this.updatePreview();
    });
    this.fFragMask.addEventListener("input", () => {
      this._syncMatrixFromInputs(this.fragMatrix, this.fFragVal, this.fFragMask);
      this.updatePreview();
    });

    this.addOffsetBtn.addEventListener("click", () => {
      this._addOffsetRow();
      this.updatePreview();
    });

    document.getElementById("offset-presets").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-off-preset]");
      if (!btn) return;
      const preset = OFFSET_PRESETS[btn.dataset.offPreset];
      if (!preset) return;
      if (this.offsetList.children.length >= 4) {
        this.toast("Maximum 4 offset conditions per rule", "error");
        return;
      }
      this._addOffsetRow(preset);
      this.updatePreview();
    });

    this.offsetList.addEventListener("input", () => this.updatePreview());
    this.offsetList.addEventListener("change", () => this.updatePreview());
    this.offsetList.addEventListener("click", (e) => {
      const rmBtn = e.target.closest("[data-remove-offset]");
      if (!rmBtn) return;
      rmBtn.closest(".offset-term-row")?.remove();
      this._renumberOffsetRows();
      this.updatePreview();
    });

    this.form.addEventListener("input", () => this.updatePreview());
    this.form.addEventListener("change", () => this.updatePreview());

    document.getElementById("copy-preview-cli").addEventListener("click", async () => {
      try {
        await copyToClipboard(this.cliPreview.textContent || "");
        this.toast("Copied CLI command to clipboard", "success");
      } catch {
        this.toast("Clipboard unavailable", "error");
      }
    });

    document.getElementById("visual-reset").addEventListener("click", () => {
      this.resetForm();
    });

    this.form.addEventListener("submit", (e) => this._handleSubmit(e));
  }

  _cycleBitBtn(btn) {
    const next = btn.dataset.state === "any" ? "set" : btn.dataset.state === "set" ? "unset" : "any";
    this._setBitState(btn, next);
  }

  _setBitState(btn, state) {
    btn.dataset.state = state;
    const label = btn.querySelector(".bit-state");
    label.textContent = state === "set" ? "Set = 1" : state === "unset" ? "Unset = 0" : "Any";
  }

  _syncInputsFromMatrix(container, valInput, maskInput, hexPad) {
    let val = 0;
    let mask = 0;
    container.querySelectorAll(".bit-btn").forEach((btn) => {
      const bit = Number(btn.dataset.bit);
      if (btn.dataset.state === "set") {
        val |= bit;
        mask |= bit;
      } else if (btn.dataset.state === "unset") {
        mask |= bit;
      }
    });
    if (mask === 0) {
      valInput.value = "";
      maskInput.value = "";
    } else {
      valInput.value = `0x${val.toString(16).padStart(hexPad, "0")}`;
      maskInput.value = `0x${mask.toString(16).padStart(hexPad, "0")}`;
    }
  }

  _syncMatrixFromInputs(container, valInput, maskInput) {
    const v = parseHexOrDec(valInput.value);
    const m = parseHexOrDec(maskInput.value);
    container.querySelectorAll(".bit-btn").forEach((btn) => {
      const bit = Number(btn.dataset.bit);
      if (v === null && m === null) {
        this._setBitState(btn, "any");
        return;
      }
      const effMask = m !== null ? m : v || 0;
      const effVal = v || 0;
      if (effMask & bit) {
        this._setBitState(btn, effVal & bit ? "set" : "unset");
      } else {
        this._setBitState(btn, "any");
      }
    });
  }

  setIpVersion(ver) {
    this.ipVersion = ver === 6 ? 6 : 4;
    document.querySelectorAll("#f-ipver-group .seg-btn").forEach((b) => {
      b.classList.toggle("active", Number(b.dataset.ipver) === this.ipVersion);
    });
  }

  setActionType(action) {
    const allowed = ["drop", "police", "redirect", "permit"];
    this.actionType = allowed.includes(action) ? action : "drop";
    document.querySelectorAll("#f-action-group .seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.action === this.actionType);
    });
    this.policeFields.classList.toggle("hidden", this.actionType !== "police" && this.actionType !== "permit");
    this.redirectFields.classList.toggle("hidden", this.actionType !== "redirect" && this.actionType !== "permit" && this.actionType !== "police");
  }

  switchMode(mode) {
    this.tabs.querySelectorAll(".drawer-tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.mode === mode);
    });
    document.getElementById("visual-form").classList.toggle("hidden", mode !== "visual");
    document.getElementById("pane-templates").classList.toggle("hidden", mode !== "templates");
    document.getElementById("pane-cli").classList.toggle("hidden", mode !== "cli");
    document.getElementById("pane-cidrs").classList.toggle("hidden", mode !== "cidrs");
  }

  openAdd(mode = "visual") {
    this.editIndex = null;
    this.title.textContent = "Add FlowSpec Rule";
    this.subtitle.textContent = "Configure match criteria, policing, shadow mode, IP sets, or batch-import CLI / CIDRs.";
    this.submitBtn.textContent = "Install Rule";
    this.tabs.classList.remove("hidden");
    this.resetForm();
    this.switchMode(mode);
    this.modal.classList.remove("hidden");
  }

  openEdit(rule) {
    this.editIndex = rule.rule_index;
    this.title.textContent = `Edit Rule #${rule.rule_index}`;
    this.subtitle.textContent = "Order or match changes apply hitlessly (add-before-delete).";
    this.submitBtn.textContent = "Save Changes";
    this.tabs.classList.add("hidden");
    this.populateFromRule(rule);
    this.switchMode("visual");
    this.modal.classList.remove("hidden");
  }

  openClone(rule) {
    this.editIndex = null;
    this.title.textContent = `Clone Rule #${rule.rule_index}`;
    this.subtitle.textContent = "Pre-filled from existing rule with the next available order.";
    this.submitBtn.textContent = "Install Cloned Rule";
    this.tabs.classList.remove("hidden");
    this.populateFromRule({ ...rule, order: this.getSuggestedOrder() });
    this.switchMode("visual");
    this.modal.classList.remove("hidden");
  }

  close() {
    this.modal.classList.add("hidden");
  }

  resetForm() {
    this.visualError.classList.add("hidden");
    this.fOrder.value = String(this.getSuggestedOrder());
    this.setIpVersion(4);
    this.setActionType("drop");
    this.fDst.value = "";
    this.fSrc.value = "";
    this.fDstIpset.value = "";
    this.fSrcIpset.value = "";
    this.fProtoPreset.value = "";
    this.fProto.value = "";
    this.fDstPort.value = "";
    this.fSrcPort.value = "";
    this.fEitherPort.value = "";
    this.fIcmpType.value = "";
    this.fIcmpCode.value = "";
    this.fTcpVal.value = "";
    this.fTcpMask.value = "";
    this.fPktLen.value = "";
    this.fDscp.value = "";
    this.fTtl.value = "";
    this.fIpId.value = "";
    this.fVlan.value = "";
    this.fSubstr.value = "";
    this.fSubstrDepth.value = "";
    this.fFragVal.value = "";
    this.fFragMask.value = "";
    this.fShadow.checked = false;
    this.fTtlSec.value = "0";
    this.fSetDscp.value = "";
    this.fRedirectIf.value = "";
    this.fRatePps.value = "0";
    this.fBurstPkts.value = "0";
    this.fRateBps.value = "0";
    this.fBurstBytes.value = "0";
    this.fPerSrcPps.value = "0";
    this.fPerSrcBurst.value = "0";
    this.fSampleRatio.value = "0";
    this.fSampleGroup.value = "0";
    this.form.querySelectorAll(".neg-check").forEach((cb) => {
      cb.checked = false;
    });
    this._syncMatrixFromInputs(this.tcpMatrix, this.fTcpVal, this.fTcpMask);
    this._syncMatrixFromInputs(this.fragMatrix, this.fFragVal, this.fFragMask);
    this.offsetList.innerHTML = "";
    this._renumberOffsetRows();
    this.updatePreview();
  }

  _addOffsetRow(term = null) {
    if (this.offsetList.children.length >= 4) return;
    const t = term || { base: "payload", byte_offset: 0, bit_offset: 0, bit_len: 8, value: "0x00", mask: "" };
    const row = document.createElement("div");
    row.className = "offset-term-row";
    row.innerHTML = `
      <div class="offset-term-head">
        <span class="offset-term-title">Offset Condition</span>
        <button type="button" class="op-btn danger" data-remove-offset title="Remove offset condition" aria-label="Remove offset condition">${ICONS.trash}</button>
      </div>
      <div class="offset-grid-4">
        <div class="field">
          <label>Anchor</label>
          <select class="off-base">
            <option value="payload" ${t.base === "payload" ? "selected" : ""}>Payload</option>
            <option value="l4" ${t.base === "l4" ? "selected" : ""}>L4 Header</option>
            <option value="l3" ${t.base === "l3" ? "selected" : ""}>L3 Header</option>
          </select>
        </div>
        <div class="field">
          <label>Byte Offset</label>
          <input type="number" class="off-byte mono" min="0" max="65535" value="${Number(t.byte_offset ?? 0)}">
        </div>
        <div class="field">
          <label>Bit (0&ndash;7)</label>
          <input type="number" class="off-bit mono" min="0" max="7" value="${Number(t.bit_offset ?? 0)}">
        </div>
        <div class="field">
          <label>Bit Length (1&ndash;64)</label>
          <input type="number" class="off-bitlen mono" min="1" max="64" value="${Number(t.bit_len ?? 8)}">
        </div>
      </div>
      <div class="form-grid-2">
        <div class="field">
          <label>Value (hex/dec)</label>
          <input type="text" class="off-val mono" placeholder="0x1700032a" value="${escapeHtml(t.value ?? "0x00")}">
        </div>
        <div class="field">
          <label>Mask <span class="hint">(blank = exact)</span></label>
          <input type="text" class="off-mask mono" placeholder="0x07ffffff" value="${escapeHtml(t.mask ?? "")}">
        </div>
      </div>`;
    this.offsetList.appendChild(row);
    this._renumberOffsetRows();
  }

  _renumberOffsetRows() {
    const rows = Array.from(this.offsetList.querySelectorAll(".offset-term-row"));
    rows.forEach((r, idx) => {
      const title = r.querySelector(".offset-term-title");
      if (title) title.textContent = `Condition #${idx + 1}`;
    });
    this.addOffsetBtn.disabled = rows.length >= 4;
  }

  _collectOffsets() {
    const rows = Array.from(this.offsetList.querySelectorAll(".offset-term-row"));
    return rows.map((r) => ({
      base: r.querySelector(".off-base").value,
      byte_offset: Number(r.querySelector(".off-byte").value || 0),
      bit_offset: Number(r.querySelector(".off-bit").value || 0),
      bit_len: Number(r.querySelector(".off-bitlen").value || 8),
      value: r.querySelector(".off-val").value.trim() || "0x0",
      mask: r.querySelector(".off-mask").value.trim(),
    }));
  }

  populateFromRule(rule) {
    this.resetForm();
    const m = rule.match || {};
    const a = rule.action || {};
    this.fOrder.value = String(rule.order ?? 100);
    this.setIpVersion(m.ip_version || 4);
    this.setActionType(a.type || "drop");

    this.fDst.value = m.dst || "";
    this.fSrc.value = m.src || "";
    if (m.dst_ipset_id !== null && m.dst_ipset_id !== undefined) this.fDstIpset.value = String(m.dst_ipset_id);
    if (m.src_ipset_id !== null && m.src_ipset_id !== undefined) this.fSrcIpset.value = String(m.src_ipset_id);
    if (m.proto !== null && m.proto !== undefined) {
      this.fProto.value = String(m.proto);
      const opts = Array.from(this.fProtoPreset.options).map((o) => o.value);
      this.fProtoPreset.value = opts.includes(String(m.proto)) ? String(m.proto) : "custom";
    }
    this.fDstPort.value = m.dst_port ? fmtRange(m.dst_port) : "";
    this.fSrcPort.value = m.src_port ? fmtRange(m.src_port) : "";
    this.fEitherPort.value = m.either_port ? fmtRange(m.either_port) : "";
    this.fIcmpType.value = m.icmp_type ?? "";
    this.fIcmpCode.value = m.icmp_code ?? "";
    if (m.tcp_flags) {
      this.fTcpVal.value = `0x${Number(m.tcp_flags.value).toString(16).padStart(2, "0")}`;
      this.fTcpMask.value = `0x${Number(m.tcp_flags.mask).toString(16).padStart(2, "0")}`;
    }
    this.fPktLen.value = m.pkt_len ? fmtRange(m.pkt_len) : "";
    this.fDscp.value = m.dscp ?? "";
    this.fTtl.value = m.ttl ? fmtRange(m.ttl) : "";
    this.fIpId.value = m.ip_id ? fmtRange(m.ip_id) : "";
    this.fVlan.value = m.vlan ?? "";
    this.fSubstr.value = m.substr || "";
    this.fSubstrDepth.value = m.substr_max_depth ? String(m.substr_max_depth) : "";
    if (m.fragment) {
      this.fFragVal.value = `0x${Number(m.fragment.flags).toString(16)}`;
      this.fFragMask.value = `0x${Number(m.fragment.mask).toString(16)}`;
    }
    this.fShadow.checked = !!a.shadow;
    this.fTtlSec.value = String(a.ttl_sec ?? 0);
    this.fSetDscp.value = a.set_dscp !== null && a.set_dscp !== undefined ? String(a.set_dscp) : "";
    this.fRedirectIf.value =
      a.redirect_sw_if_index !== null && a.redirect_sw_if_index !== undefined
        ? String(a.redirect_sw_if_index)
        : "";
    this.fRatePps.value = String(a.rate_pps ?? 0);
    this.fBurstPkts.value = String(a.burst_packets ?? 0);
    this.fRateBps.value = String(a.rate_bps ?? 0);
    this.fBurstBytes.value = String(a.burst_bytes ?? 0);
    this.fPerSrcPps.value = String(a.per_src_pps ?? 0);
    this.fPerSrcBurst.value = String(a.per_src_burst ?? 0);
    this.fSampleRatio.value = String(a.sample_ratio ?? 0);
    this.fSampleGroup.value = String(a.sample_group ?? 0);

    const negSet = new Set(Array.isArray(m.negate) ? m.negate : []);
    this.form.querySelectorAll(".neg-check").forEach((cb) => {
      cb.checked = negSet.has(cb.dataset.neg);
    });

    this._syncMatrixFromInputs(this.tcpMatrix, this.fTcpVal, this.fTcpMask);
    this._syncMatrixFromInputs(this.fragMatrix, this.fFragVal, this.fFragMask);
    if (Array.isArray(m.offsets)) {
      m.offsets.forEach((t) => this._addOffsetRow(t));
    }
    this.updatePreview();
  }

  collectSpec() {
    const match = { ip_version: this.ipVersion };
    if (this.fDst.value.trim()) match.dst = this.fDst.value.trim();
    if (this.fSrc.value.trim()) match.src = this.fSrc.value.trim();
    if (this.fDstIpset.value !== "") match.dst_ipset_id = Number(this.fDstIpset.value);
    if (this.fSrcIpset.value !== "") match.src_ipset_id = Number(this.fSrcIpset.value);
    if (this.fProto.value.trim() !== "") match.proto = Number(this.fProto.value.trim());
    if (this.fDstPort.value.trim()) match.dst_port = this.fDstPort.value.trim();
    if (this.fSrcPort.value.trim()) match.src_port = this.fSrcPort.value.trim();
    if (this.fEitherPort.value.trim()) match.either_port = this.fEitherPort.value.trim();
    if (this.fIcmpType.value.trim() !== "") match.icmp_type = Number(this.fIcmpType.value.trim());
    if (this.fIcmpCode.value.trim() !== "") match.icmp_code = Number(this.fIcmpCode.value.trim());

    const tv = this.fTcpVal.value.trim();
    const tm = this.fTcpMask.value.trim();
    if (tv !== "" || tm !== "") match.tcp_flags = { value: tv || "0", mask: tm || "0" };

    if (this.fPktLen.value.trim()) match.pkt_len = this.fPktLen.value.trim();
    if (this.fDscp.value.trim() !== "") match.dscp = Number(this.fDscp.value.trim());
    if (this.fTtl.value.trim()) match.ttl = this.fTtl.value.trim();
    if (this.fIpId.value.trim()) match.ip_id = this.fIpId.value.trim();
    if (this.fVlan.value.trim() !== "") match.vlan = Number(this.fVlan.value.trim());
    if (this.fSubstr.value !== "") {
      match.substr = this.fSubstr.value;
      if (this.fSubstrDepth.value.trim() !== "") {
        match.substr_max_depth = Number(this.fSubstrDepth.value.trim());
      }
    }

    const fv = this.fFragVal.value.trim();
    const fm = this.fFragMask.value.trim();
    if (fv !== "" || fm !== "") match.fragment = { flags: fv || "0", mask: fm || fv || "0" };

    const offsets = this._collectOffsets();
    if (offsets.length > 0) match.offsets = offsets;

    const negate = [];
    this.form.querySelectorAll(".neg-check:checked").forEach((cb) => {
      negate.push(cb.dataset.neg);
    });
    if (negate.length > 0) match.negate = negate;

    const action = {
      type: this.actionType,
      shadow: this.fShadow.checked,
      ttl_sec: Number(this.fTtlSec.value || 0),
      rate_pps: Number(this.fRatePps.value || 0),
      burst_packets: Number(this.fBurstPkts.value || 0),
      rate_bps: Number(this.fRateBps.value || 0),
      burst_bytes: Number(this.fBurstBytes.value || 0),
      per_src_pps: Number(this.fPerSrcPps.value || 0),
      per_src_burst: Number(this.fPerSrcBurst.value || 0),
      sample_ratio: Number(this.fSampleRatio.value || 0),
      sample_group: Number(this.fSampleGroup.value || 0),
    };
    if (this.fSetDscp.value.trim() !== "") action.set_dscp = Number(this.fSetDscp.value.trim());
    if (this.fRedirectIf.value !== "") action.redirect_sw_if_index = Number(this.fRedirectIf.value);

    return {
      order: Number(this.fOrder.value || 0),
      match,
      action,
    };
  }

  updatePreview() {
    const spec = this.collectSpec();
    const names = Object.fromEntries(this.ipsets.map((s) => [s.set_id, s.name]));
    this.cliPreview.textContent = buildCliPreview(spec, names);
  }

  async _handleSubmit(e) {
    e.preventDefault();
    this.visualError.classList.add("hidden");
    const spec = this.collectSpec();
    this.submitBtn.disabled = true;
    try {
      if (this.editIndex !== null) {
        await api.updateRule(this.editIndex, spec);
        this.toast(`Rule #${this.editIndex} updated`, "success");
      } else {
        const res = await api.addRule(spec);
        this.toast(`Rule #${res.rule.rule_index} installed (order ${res.rule.order})`, "success");
      }
      this.close();
      await this.onSaved();
    } catch (err) {
      this.visualError.textContent = err.message;
      this.visualError.classList.remove("hidden");
    } finally {
      this.submitBtn.disabled = false;
    }
  }

  async loadTemplates() {
    const res = await api.getTemplates();
    this.templates = res.templates || [];
    this._renderTemplates();
  }

  _renderTemplates() {
    const cats = ["All", ...new Set(this.templates.map((t) => t.category))];
    this.templatesCatRow.innerHTML = cats
      .map(
        (c) =>
          `<button type="button" class="filter-pill ${c === this.activeCategory ? "active" : ""}" data-cat="${escapeHtml(c)}">${escapeHtml(c)}</button>`
      )
      .join("");

    this.templatesCatRow.onclick = (e) => {
      const btn = e.target.closest(".filter-pill");
      if (!btn) return;
      this.activeCategory = btn.dataset.cat;
      this._renderTemplates();
    };

    const filtered =
      this.activeCategory === "All"
        ? this.templates
        : this.templates.filter((t) => t.category === this.activeCategory);

    this.templatesGrid.innerHTML = filtered
      .map(
        (t) => `
        <div class="template-item">
          <div class="template-item-head">
            <span class="template-name">${escapeHtml(t.name)}</span>
            <span class="stamp stamp-neutral">${escapeHtml(t.category)}</span>
          </div>
          <div class="template-desc">${escapeHtml(t.description)}</div>
          <div class="match-list">${
            t.rules ? `${t.rules.length} rules` : renderMatchTokens(t.rule.match, { includePrefixes: true })
          }</div>
          <div class="template-actions">
            ${t.rules ? "" : `<button type="button" class="btn btn-primary btn-xs" data-tpl-customize="${escapeHtml(t.id)}">Customize in Builder</button>`}
            <button type="button" class="btn btn-secondary btn-xs" data-tpl-add="${escapeHtml(t.id)}">Install Directly</button>
          </div>
        </div>`
      )
      .join("");

    this.templatesGrid.onclick = async (e) => {
      const custBtn = e.target.closest("[data-tpl-customize]");
      if (custBtn) {
        const tpl = this.templates.find((t) => t.id === custBtn.dataset.tplCustomize);
        if (!tpl) return;
        this.populateFromRule(tpl.rule);
        this.switchMode("visual");
        this.toast(`Loaded "${tpl.name}" — review prefix & install`, "info");
        return;
      }
      const addBtn = e.target.closest("[data-tpl-add]");
      if (addBtn) {
        const tpl = this.templates.find((t) => t.id === addBtn.dataset.tplAdd);
        if (!tpl) return;
        addBtn.disabled = true;
        try {
          if (tpl.rules) {
            const res = await api.addRulesBatch(tpl.rules);
            this.toast(`Installed "${tpl.name}": ${res.added} rules added, ${res.skipped_duplicates} already present`, "success");
          } else {
            const res = await api.addRule(tpl.rule);
            this.toast(`Installed "${tpl.name}" as rule #${res.rule.rule_index}`, "success");
          }
          this.close();
          await this.onSaved();
        } catch (err) {
          this.toast(err.message, "error");
        } finally {
          addBtn.disabled = false;
        }
      }
    };
  }
}
