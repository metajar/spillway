// SPDX-License-Identifier: Apache-2.0
// Fetch wrapper for the Spillway v2.0.0 Web UI REST API.

let onUnauthorized = null;

export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export class ApiError extends Error {
  constructor(message, status, details = null) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

let lastMutation = null;

// A double-click or double-submit repeats the request still in flight: share its response.
function request(path, options = {}) {
  if (!options.method) return send(path, options);
  const key = `${options.method} ${path} ${JSON.stringify(options.body)}`;
  if (lastMutation?.key === key) return lastMutation.promise;
  const entry = { key };
  lastMutation = entry;
  entry.promise = send(path, options).finally(() => {
    if (lastMutation === entry) lastMutation = null;
  });
  return entry.promise;
}

async function send(path, options) {
  const init = {
    credentials: "same-origin",
    headers: { Accept: "application/json", ...(options.headers || {}) },
    ...options,
  };
  if (init.body !== undefined && typeof init.body !== "string") {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(init.body);
  }

  const resp = await fetch(path, init);
  if (options.blob && resp.ok) return resp.blob();
  const contentType = resp.headers.get("Content-Type") || "";
  let data = null;
  if (contentType.includes("application/json")) {
    data = await resp.json().catch(() => null);
  } else {
    data = await resp.text();
  }

  if (!resp.ok) {
    if (resp.status === 401 && path !== "/api/auth/login" && onUnauthorized) {
      onUnauthorized();
    }
    let msg =
      (data && typeof data === "object" && data.error) ||
      `Request failed (${resp.status})`;
    const details = data && typeof data === "object" ? data.details : null;
    if (Array.isArray(details)) {
      const first = details.slice(0, 3).map((d) => {
        const where = d.line !== undefined ? `Line ${d.line}` : `Rule ${d.index + 1}`;
        return `${where}: ${d.error}`;
      });
      msg = `${msg} — ${first.join("; ")}`;
    }
    throw new ApiError(msg, resp.status, details);
  }
  return data;
}

export const api = {
  authMe: () => request("/api/auth/me"),
  login: (username, password) =>
    request("/api/auth/login", { method: "POST", body: { username, password } }),
  logout: () => request("/api/auth/logout", { method: "POST" }),

  getOverview: () => request("/api/overview"),
  getTemplates: () => request("/api/templates"),

  listRules: () => request("/api/rules"),
  addRule: (spec) => request("/api/rules", { method: "POST", body: spec }),
  updateRule: (ruleIndex, spec) =>
    request(`/api/rules/${ruleIndex}`, { method: "PUT", body: spec }),
  enforceRule: (ruleIndex) =>
    request(`/api/rules/${ruleIndex}/enforce`, { method: "POST" }),
  deleteRule: (ruleIndex) =>
    request(`/api/rules/${ruleIndex}`, { method: "DELETE" }),
  bulkDeleteRules: (ruleIndices) =>
    request("/api/rules/bulk-delete", {
      method: "POST",
      body: { rule_indices: ruleIndices },
    }),
  deleteAllRules: () => request("/api/rules", { method: "DELETE" }),
  addRulesBatch: (rules) =>
    request("/api/rules/batch", { method: "POST", body: { rules } }),

  reorderSequence: (orderedIndices, start = 10, step = 10) =>
    request("/api/rules/reorder", {
      method: "POST",
      body: { ordered_indices: orderedIndices, start, step },
    }),
  reorderAssignments: (assignments) =>
    request("/api/rules/reorder", {
      method: "POST",
      body: { assignments },
    }),

  parseCli: (script) =>
    request("/api/rules/parse-cli", { method: "POST", body: { script } }),
  importCli: (script) =>
    request("/api/rules/import-cli", { method: "POST", body: { script } }),

  previewCidrs: (payload) =>
    request("/api/rules/preview-cidrs", { method: "POST", body: payload }),
  importCidrs: (payload) =>
    request("/api/rules/import-cidrs", { method: "POST", body: payload }),

  exportText: (format) =>
    request(`/api/rules/export?format=${encodeURIComponent(format)}`, {
      headers: { Accept: "*/*" },
    }),

  exportFile: (format) =>
    request(`/api/rules/export?format=${encodeURIComponent(format)}`, {
      headers: { Accept: "*/*" },
      blob: true,
    }),

  clearCounters: () => request("/api/counters/clear", { method: "POST" }),

  listInterfaces: () => request("/api/interfaces"),
  getDatapath: () => request("/api/datapath"),
  setInterface: (swIfIndex, enable) =>
    request(`/api/interfaces/${swIfIndex}`, {
      method: "POST",
      body: { enable },
    }),

  getEngine: () => request("/api/engine"),
  setRuleStats: (enable) =>
    request("/api/engine/rule-stats", { method: "POST", body: { enable } }),
  setPsample: (enable) =>
    request("/api/engine/psample", { method: "POST", body: { enable } }),
  getTuples: () => request("/api/tuples"),

  // Active Scrubbing
  getScrub: () => request("/api/scrub"),
  setScrub: (cfg) => request("/api/scrub", { method: "PUT", body: cfg }),

  // Named IP Sets
  listIpsets: () => request("/api/ipsets"),
  createIpset: (payload) => request("/api/ipsets", { method: "POST", body: payload }),
  deleteIpset: (setId) => request(`/api/ipsets/${setId}`, { method: "DELETE" }),
  clearIpset: (setId) => request(`/api/ipsets/${setId}/clear`, { method: "POST" }),
  updateIpsetEntries: (setId, payload) =>
    request(`/api/ipsets/${setId}/entries`, { method: "POST", body: payload }),

  // Threat Feeds
  listFeeds: () => request("/api/feeds"),
  saveFeed: (payload) => request("/api/feeds", { method: "POST", body: payload }),
  deleteFeed: (feedId) => request(`/api/feeds/${feedId}`, { method: "DELETE" }),
  syncFeed: (feedId) => request(`/api/feeds/${feedId}/sync`, { method: "POST" }),

  // Packet Playground & Auto-Signature Finder
  testPacket: (payload) => request("/api/playground/test", { method: "POST", body: payload }),
  analyzeSignature: (payload) =>
    request("/api/signatures/analyze", { method: "POST", body: payload }),

  // Snapshots, Persistence & Audit
  listSnapshots: () => request("/api/snapshots"),
  createSnapshot: (name, note = "") =>
    request("/api/snapshots", { method: "POST", body: { name, note } }),
  restoreSnapshot: (snapId) =>
    request(`/api/snapshots/${snapId}/restore`, { method: "POST" }),
  deleteSnapshot: (snapId) =>
    request(`/api/snapshots/${snapId}`, { method: "DELETE" }),
  savePersistence: () => request("/api/persistence/save", { method: "POST" }),
  restorePersistence: () => request("/api/persistence/restore", { method: "POST" }),
  listAudit: (limit = 100) => request(`/api/audit?limit=${limit}`),

  // VIPs, Anomaly & Incidents
  listVips: () => request("/api/vips"),
  saveVip: (payload) => request("/api/vips", { method: "POST", body: payload }),
  deleteVip: (vipId) => request(`/api/vips/${vipId}`, { method: "DELETE" }),
  evaluateAnomaly: (payload = {}) =>
    request("/api/anomaly/evaluate", { method: "POST", body: payload }),
  listIncidents: () => request("/api/incidents"),
  resolveIncident: (incId) =>
    request(`/api/incidents/${incId}/resolve`, { method: "POST" }),

  // GoBGP Live Daemon, Neighbors, Unicast Diversion & FlowSpec (RFC 8955/8956)
  getBgpStatus: () => request("/api/bgp/status"),
  listBgpPeers: () => request("/api/bgp/peers"),
  saveBgpPeer: (payload) => request("/api/bgp/peers", { method: "POST", body: payload }),
  deleteBgpPeer: (peerId) => request(`/api/bgp/peers/${peerId}`, { method: "DELETE" }),
  bgpDivert: (payload) => request("/api/bgp/divert", { method: "POST", body: payload }),
  bgpFlowspecAnnounce: (payload) =>
    request("/api/bgp/flowspec/announce", { method: "POST", body: payload }),
  bgpFlowspecWithdraw: (payload) =>
    request("/api/bgp/flowspec/withdraw", { method: "POST", body: payload }),
  bgpFlowspecSync: () =>
    request("/api/bgp/flowspec/sync", { method: "POST" }),
  bgpFlowspecIngest: (payload) =>
    request("/api/bgp/flowspec/ingest", { method: "POST", body: payload }),

  // Cluster Fleet
  listClusterNodes: () => request("/api/cluster/nodes"),
  saveClusterNode: (payload) => request("/api/cluster/nodes", { method: "POST", body: payload }),
  deleteClusterNode: (nodeId) => request(`/api/cluster/nodes/${nodeId}`, { method: "DELETE" }),
  syncCluster: () => request("/api/cluster/sync", { method: "POST" }),

  getRecovery: () => request("/api/recovery"),
  retryQuarantine: () => request("/api/recovery/quarantine/retry", { method: "POST" }),
  discardQuarantined: (id) =>
    request(`/api/recovery/quarantine/${encodeURIComponent(id)}`, { method: "DELETE" }),
  forgetInterface: (name) =>
    request(`/api/recovery/interfaces/${encodeURIComponent(name)}`, { method: "DELETE" }),
  discardUnreadable: () => request("/api/recovery/unreadable", { method: "DELETE" }),

  // NIC Hardware Offload
  listOffload: () => request("/api/offload"),
  promoteOffload: (ruleIndex, payload = {}) =>
    request(`/api/offload/${ruleIndex}/promote`, { method: "POST", body: payload }),
  demoteOffload: (ruleIndex) =>
    request(`/api/offload/${ruleIndex}/demote`, { method: "POST" }),

  // RBAC Users & API Tokens
  listUsers: () => request("/api/users"),
  saveUser: (payload) => request("/api/users", { method: "POST", body: payload }),
  deleteUser: (username) =>
    request(`/api/users/${encodeURIComponent(username)}`, { method: "DELETE" }),
  listTokens: () => request("/api/tokens"),
  createToken: (name, role) =>
    request("/api/tokens", { method: "POST", body: { name, role } }),
  deleteToken: (tokenId) => request(`/api/tokens/${tokenId}`, { method: "DELETE" }),

  getMetricsText: () => request("/metrics", { headers: { Accept: "text/plain" } }),
};
