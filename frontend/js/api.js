/**
 * PkgCage REST API Client with session token auth, timeout handling, and strict JSON validation.
 */

const DEFAULT_BASE = window.location.port === "8000"
  ? ""
  : `${window.location.protocol}//${window.location.hostname || "127.0.0.1"}:8000`;

export const API_BASE = DEFAULT_BASE;
const REQUEST_TIMEOUT_MS = 30000;
// Sandbox runs take up to 120 s for each package, so a scan may run far longer than other requests.
const SCAN_TIMEOUT_MS = 30 * 60 * 1000;
const TOKEN_KEY = "pkgcage_session_token";

export function getToken() {
  try { return localStorage.getItem(TOKEN_KEY) || ""; } catch { return ""; }
}
export function setToken(token) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* storage blocked */ }
}

/** Reads are retried twice when the connection is refused. Writes never are, so nothing runs twice. */
async function request(path, options = {}) {
  if (options.method) return send(path, options);
  for (const wait of [300, 900]) {
    try { return await send(path, options); } catch (err) {
      if (!err.offline) throw err;
      await new Promise(r => setTimeout(r, wait));
    }
  }
  return send(path, options);
}

async function send(path, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || REQUEST_TIMEOUT_MS);
  const tok = getToken();
  try {
    const res = await fetch(`${API_BASE}${path}`, {
      ...options,
      signal: options.signal || controller.signal,
      headers: {
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
        ...(options.headers || {}),
      },
    });
    const text = await res.text();
    const ctype = (res.headers.get("content-type") || "").toLowerCase();
    let data = null;
    if (text) {
      if (ctype.includes("application/json") || text.trim().startsWith("{") || text.trim().startsWith("[")) {
        try { data = JSON.parse(text); } catch {
          if (res.ok) throw new Error("Backend returned malformed JSON.");
          data = { message: text };
        }
      } else if (res.ok) {
        throw new Error(`Expected JSON response from API, received ${ctype || "unknown content type"}.`);
      } else {
        data = { message: text };
      }
    }
    if (!res.ok) {
      const err = new Error((data && data.message) || `Request failed with status ${res.status}`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    return data;
  } catch (err) {
    if (err && err.name === "AbortError") { const e = new Error("PkgCage took too long to answer. Check that the backend is still running, then try again."); e.timeout = true; throw e; }
    if (err instanceof TypeError) { const e = new Error(`Can't reach the backend at ${API_BASE || window.location.origin}. Start it, then try again.`); e.offline = true; throw e; }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

export async function downloadExport(id, fmt) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const tok = getToken();
  try {
    const res = await fetch(api.exportUrl(id, fmt), {
      signal: controller.signal,
      headers: tok ? { Authorization: `Bearer ${tok}` } : {},
    });
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    const blob = await res.blob();
    const ext = fmt === "html" ? "report.html" : fmt === "sbom" ? "sbom.cdx.json" : "report.json";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${id}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  health: () => request("/api/v1/health"),
  ecosystems: () => request("/api/v1/ecosystems"),
  benchmarks: () => request("/api/v1/benchmarks"),
  fixtures: () => request("/api/v1/fixtures"),
  // Auth
  me: () => request("/api/v1/auth/me"),
  login: payload => request("/api/v1/auth/login", { method: "POST", body: JSON.stringify(payload) }),
  register: payload => request("/api/v1/auth/register", { method: "POST", body: JSON.stringify(payload) }),
  logout: () => request("/api/v1/auth/logout", { method: "POST", body: JSON.stringify({}) }),
  updateProfile: payload => request("/api/v1/auth/profile", { method: "PUT", body: JSON.stringify(payload) }),
  changePassword: payload => request("/api/v1/auth/password", { method: "POST", body: JSON.stringify(payload) }),
  createApiKey: label => request("/api/v1/auth/api-keys", { method: "POST", body: JSON.stringify({ label }) }),
  revokeApiKey: id => request(`/api/v1/auth/api-keys/${encodeURIComponent(id)}`, { method: "DELETE" }),
  team: () => request("/api/v1/team"),
  audit: () => request("/api/v1/audit"),
  // Scanning
  listScans: () => request("/api/v1/scans"),
  getScan: id => request(`/api/v1/scans/${encodeURIComponent(id)}`),
  createScan: payload => request("/api/v1/scans", { method: "POST", body: JSON.stringify(payload), timeoutMs: SCAN_TIMEOUT_MS }),
  deleteScan: id => request(`/api/v1/scans/${encodeURIComponent(id)}`, { method: "DELETE" }),
  diffScans: (base, head) => request(`/api/v1/scans/diff?base=${encodeURIComponent(base)}&head=${encodeURIComponent(head)}`),
  exportUrl: (id, fmt) => `${API_BASE}/api/v1/scans/${encodeURIComponent(id)}/export/${encodeURIComponent(fmt)}`,
  getPolicy: () => request("/api/v1/policy"),
  savePolicy: policy => request("/api/v1/policy", { method: "PUT", body: JSON.stringify(policy) }),
  addAllowlist: entry => request("/api/v1/policy/allowlist", { method: "POST", body: JSON.stringify(entry) }),
  removeAllowlist: index => request(`/api/v1/policy/allowlist/${encodeURIComponent(index)}`, { method: "DELETE" }),
  analyzeSnippet: payload => request("/api/v1/analyze/snippet", { method: "POST", body: JSON.stringify(payload) }),
  checkTyposquat: (eco, name) => request(`/api/v1/analyze/typosquat?ecosystem=${encodeURIComponent(eco)}&name=${encodeURIComponent(name)}`),
};
