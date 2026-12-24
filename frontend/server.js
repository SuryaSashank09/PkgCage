/**
 * Dedicated zero-dependency static HTTP server for the PkgCage frontend.
 * Hardened against malformed URL crashes (URIError), null bytes, dotfiles,
 * server.js disclosure, and directory traversal (Windows & POSIX).
 */

import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HOST = process.env.FRONTEND_HOST || "127.0.0.1";
const PORT = Number(process.env.FRONTEND_PORT || 5173);
const API_ORIGIN = process.env.PKGCAGE_API_ORIGIN || "http://127.0.0.1:8000 http://localhost:8000";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

const BASE_HEADERS = {
  "Content-Security-Policy": [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src 'self' ${API_ORIGIN}`,
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join("; "),
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

function sendPlain(res, status, text) {
  const buf = Buffer.from(text, "utf8");
  res.writeHead(status, { ...BASE_HEADERS, "Content-Type": "text/plain; charset=utf-8", "Content-Length": buf.length });
  res.end(buf);
}

const server = http.createServer(async (req, res) => {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return sendPlain(res, 405, "Method Not Allowed");
  }

  let relPath;
  try {
    const reqUrl = new URL(req.url || "/", `http://${HOST}:${PORT}`);
    relPath = decodeURIComponent(reqUrl.pathname);
  } catch {
    return sendPlain(res, 400, "Bad Request");
  }

  if (!relPath || relPath.includes("\0") || relPath.includes("\\") || relPath.includes(":")) {
    return sendPlain(res, 400, "Bad Request");
  }

  if (relPath === "/") relPath = "/index.html";
  const segments = relPath.split("/").filter(Boolean);
  // Deny dotfiles and backend/server scripts
  if (segments.some(s => s.startsWith(".") || s === "..") || relPath.toLowerCase() === "/server.js") {
    return sendPlain(res, 403, "Forbidden");
  }

  const safePath = path.resolve(__dirname, "." + relPath);
  const rel = path.relative(__dirname, safePath);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    return sendPlain(res, 403, "Forbidden");
  }

  let target = safePath;
  try {
    const st = await fs.stat(target);
    if (st.isDirectory()) {
      if (!path.extname(relPath)) target = path.join(__dirname, "index.html");
      else return sendPlain(res, 404, "Not Found");
    }
  } catch {
    if (!path.extname(relPath)) target = path.join(__dirname, "index.html");
    else return sendPlain(res, 404, "Not Found");
  }

  try {
    const body = await fs.readFile(target);
    const ext = path.extname(target).toLowerCase();
    res.writeHead(200, {
      ...BASE_HEADERS,
      "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
      "Content-Length": body.length,
    });
    res.end(req.method === "HEAD" ? undefined : body);
  } catch {
    return sendPlain(res, 500, "Internal Server Error");
  }
});

server.listen(PORT, HOST, () => {
  console.log(JSON.stringify({ level: "info", event: "frontend_started", url: `http://${HOST}:${PORT}` }));
});
