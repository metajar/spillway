// SPDX-License-Identifier: Apache-2.0
// Multi-mode bulk rule import (CLI script, JSON file, CIDR list) and ruleset export.

import { api } from "./api.js";
import { copyToClipboard, escapeHtml } from "./format.js";

function renderPreviewHtml(res) {
  const lines = [];
  if (res.errors && res.errors.length) {
    lines.push(
      ...res.errors.map(
        (e) =>
          `<div class="preview-row preview-err">Line ${e.line}: ${escapeHtml(e.error)} (${escapeHtml(e.text)})</div>`
      )
    );
  }
  if (res.rules && res.rules.length) {
    lines.push(
      `<div class="preview-row muted"><strong>${res.rules.length} valid rule(s) ready to install:</strong></div>`
    );
    lines.push(
      ...res.rules.map(
        (r) => `<div class="preview-row">${escapeHtml(r.cli)}</div>`
      )
    );
  }
  if (!lines.length) {
    return `<div class="preview-row muted">No rules detected.</div>`;
  }
  return lines.join("");
}

export class ImportExportManager {
  constructor({ onImported, closeStudio, toast }) {
    this.onImported = onImported;
    this.closeStudio = closeStudio;
    this.toast = toast;
    this._bindEvents();
  }

  _bindEvents() {
    // Export dropdown
    const exportBtn = document.getElementById("export-menu-btn");
    const exportMenu = document.getElementById("export-menu");
    exportBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      exportMenu.classList.toggle("hidden");
    });
    document.addEventListener("click", () => exportMenu.classList.add("hidden"));

    exportMenu.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-export]");
      if (!btn) return;
      exportMenu.classList.add("hidden");
      const mode = btn.dataset.export;
      try {
        if (mode === "cli" || mode === "json") {
          // Fetched rather than navigated to, so a failed export cannot replace the console.
          const url = URL.createObjectURL(await api.exportFile(mode));
          const link = document.createElement("a");
          link.href = url;
          link.download = `spillway-rules.${mode}`;
          link.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          this.toast(`Downloading ${mode.toUpperCase()} ruleset`, "success");
        } else if (mode === "copy-cli") {
          const text = await api.exportText("cli");
          await copyToClipboard(text);
          this.toast("Copied full VPP CLI ruleset to clipboard", "success");
        }
      } catch (err) {
        this.toast(err.message, "error");
      }
    });

    // CLI Script Import
    const cliInput = document.getElementById("cli-script-input");
    const cliPreview = document.getElementById("cli-preview-output");
    const cliErr = document.getElementById("cli-error");

    document.getElementById("cli-preview-btn").addEventListener("click", async () => {
      cliErr.classList.add("hidden");
      try {
        const res = await api.parseCli(cliInput.value);
        cliPreview.innerHTML = renderPreviewHtml(res);
        cliPreview.classList.remove("hidden");
      } catch (err) {
        cliErr.textContent = err.message;
        cliErr.classList.remove("hidden");
      }
    });

    document.getElementById("import-file-input").addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      e.target.value = "";
      if (!file) return;
      cliErr.classList.add("hidden");
      try {
        const text = await file.text();
        if (file.name.endsWith(".json") || text.trim().startsWith("{") || text.trim().startsWith("[")) {
          const parsed = JSON.parse(text);
          const rules = Array.isArray(parsed) ? parsed : parsed.rules;
          if (!Array.isArray(rules)) throw new Error("JSON must be an array or { rules: [...] }");
          const res = await api.addRulesBatch(rules);
          this.toast(
            `Imported JSON batch: ${res.added} added, ${res.skipped_duplicates} duplicate(s) skipped`,
            "success"
          );
          this.closeStudio();
          await this.onImported();
          return;
        }
        cliInput.value = text;
        const res = await api.parseCli(text);
        cliPreview.innerHTML = renderPreviewHtml(res);
        cliPreview.classList.remove("hidden");
      } catch (err) {
        cliErr.textContent = err.message;
        cliErr.classList.remove("hidden");
      }
    });

    document.getElementById("cli-apply-btn").addEventListener("click", async () => {
      cliErr.classList.add("hidden");
      try {
        const res = await api.importCli(cliInput.value);
        this.toast(
          `Installed ${res.added} rule(s)` +
            (res.skipped_duplicates ? ` (${res.skipped_duplicates} duplicate skipped)` : ""),
          "success"
        );
        cliInput.value = "";
        cliPreview.classList.add("hidden");
        this.closeStudio();
        await this.onImported();
      } catch (err) {
        cliErr.textContent = err.message;
        cliErr.classList.remove("hidden");
      }
    });

    // Bulk CIDR Builder
    const cidrPreview = document.getElementById("cidr-preview-output");
    const cidrErr = document.getElementById("cidr-error");

    const collectCidrPayload = () => {
      const extraMatch = {};
      const proto = document.getElementById("cidr-proto").value.trim();
      const dport = document.getElementById("cidr-dport").value.trim();
      if (proto !== "") extraMatch.proto = Number(proto);
      if (dport !== "") extraMatch.dst_port = dport;
      return {
        cidrs: document.getElementById("cidr-list-input").value,
        direction: document.getElementById("cidr-dir").value,
        order_start: Number(document.getElementById("cidr-order-start").value || 100),
        order_step: Number(document.getElementById("cidr-order-step").value || 0),
        action: {
          type: document.getElementById("cidr-action").value,
          sample_ratio: Number(document.getElementById("cidr-sample").value || 0),
          sample_group: 0,
        },
        match: extraMatch,
      };
    };

    document.getElementById("cidr-preview-btn").addEventListener("click", async () => {
      cidrErr.classList.add("hidden");
      try {
        const res = await api.previewCidrs(collectCidrPayload());
        cidrPreview.innerHTML = renderPreviewHtml(res);
        cidrPreview.classList.remove("hidden");
      } catch (err) {
        cidrErr.textContent = err.message;
        cidrErr.classList.remove("hidden");
      }
    });

    document.getElementById("cidr-apply-btn").addEventListener("click", async () => {
      cidrErr.classList.add("hidden");
      try {
        const res = await api.importCidrs(collectCidrPayload());
        this.toast(
          `Installed ${res.added} CIDR rule(s)` +
            (res.skipped_duplicates ? ` (${res.skipped_duplicates} duplicate skipped)` : ""),
          "success"
        );
        document.getElementById("cidr-list-input").value = "";
        cidrPreview.classList.add("hidden");
        this.closeStudio();
        await this.onImported();
      } catch (err) {
        cidrErr.textContent = err.message;
        cidrErr.classList.remove("hidden");
      }
    });
  }
}
