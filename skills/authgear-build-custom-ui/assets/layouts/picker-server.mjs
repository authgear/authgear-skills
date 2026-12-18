#!/usr/bin/env node
// Serves a filled-in layout picker and saves the user's choice, so they don't copy and paste JSON.
// Node built-ins only. Idea from the superpowers brainstorming skill's visual companion.
//
//   node picker-server.mjs <dir> [--open] [--host 127.0.0.1] [--url-host localhost] [--idle-minutes 120]
//
// <dir> holds index.html and its images. Prints one JSON line:
//   {"url": "http://localhost:PORT/?key=…", "resultFile": "<dir>/result.json"}
// The same JSON is written to <dir>/server-info.json. When the user presses "Use this" or "Done", the page POSTs the
// choice and the server writes it to resultFile. Give the user the full URL, key included.
import { createServer } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import path from "node:path";

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] && !args[i + 1].startsWith("--") ? args[i + 1] : fallback;
};
const valueFlags = ["--host", "--url-host", "--idle-minutes"];
const dir = args.find((a, i) => !a.startsWith("--") && !valueFlags.includes(args[i - 1]));
if (!dir) {
  console.error("usage: node picker-server.mjs <dir> [--open] [--host 127.0.0.1] [--url-host localhost] [--idle-minutes 120]");
  process.exit(2);
}
const root = path.resolve(dir);
const host = flag("--host", "127.0.0.1");
const urlHost = flag("--url-host", host === "127.0.0.1" ? "localhost" : host);
const idleMs = Number(flag("--idle-minutes", "120")) * 60_000;
const key = randomBytes(16).toString("hex");
const resultFile = path.join(root, "result.json");
const infoFile = path.join(root, "server-info.json");
const hidden = new Set([resultFile, infoFile]);
const types = { ".html": "text/html; charset=utf-8", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
  ".webp": "image/webp", ".svg": "image/svg+xml", ".gif": "image/gif", ".css": "text/css", ".js": "text/javascript" };
const allowed = { layout: ["center", "left", "right"], roundness: ["small", "medium", "large"],
  density: ["loose", "standard", "compact"], colorScheme: ["auto", "light", "dark"] };

const same = (a, b) => typeof a === "string" && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const cookieKey = (req) => (req.headers.cookie || "").split(/;\s*/).find((c) => c.startsWith("picker-key="))?.slice(11);
const send = (res, status, body, type = "text/plain; charset=utf-8", extra = {}) => {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra });
  res.end(body);
};

let idleTimer;
const touch = () => { clearTimeout(idleTimer); idleTimer = setTimeout(() => process.exit(0), idleMs); };

const server = createServer(async (req, res) => {
  touch();
  const url = new URL(req.url, "http://x");
  const authed = same(url.searchParams.get("key"), key) || same(cookieKey(req), key);
  if (!authed) return send(res, 403, "Open the full URL the agent gave you, including ?key=…");
  const cookie = { "Set-Cookie": `picker-key=${key}; HttpOnly; SameSite=Strict; Path=/` };

  if (req.method === "POST" && url.pathname === "/result") {
    const origin = req.headers.origin;
    if (origin && new URL(origin).host !== req.headers.host) return send(res, 403, "Wrong origin");
    if (!(req.headers["content-type"] || "").startsWith("application/json")) return send(res, 415, "Send JSON");
    let body = "";
    for await (const chunk of req) {
      body += chunk;
      if (body.length > 4096) return send(res, 413, "Too large");
    }
    let choice;
    try { choice = JSON.parse(body); } catch { return send(res, 400, "Not JSON"); }
    for (const [k, values] of Object.entries(allowed)) {
      if (!values.includes(choice[k])) return send(res, 400, `Bad ${k}`);
    }
    for (const k of ["headingFont", "bodyFont"]) {
      if (typeof choice[k] !== "string" || !choice[k] || choice[k].length > 80) return send(res, 400, `Bad ${k}`);
    }
    const clean = { layout: choice.layout, roundness: choice.roundness, density: choice.density,
      headingFont: choice.headingFont, bodyFont: choice.bodyFont, colorScheme: choice.colorScheme };
    await writeFile(resultFile, JSON.stringify(clean, null, 2) + "\n");
    return send(res, 200, JSON.stringify({ ok: true }), "application/json");
  }

  if (req.method !== "GET") return send(res, 405, "Method not allowed");
  const file = path.resolve(root, "." + decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname));
  if (!file.startsWith(root + path.sep) || hidden.has(file)) return send(res, 404, "Not found");
  try {
    send(res, 200, await readFile(file), types[path.extname(file).toLowerCase()] || "application/octet-stream", cookie);
  } catch {
    send(res, 404, "Not found");
  }
});

server.listen(0, host, async () => {
  const { port } = server.address();
  const info = { url: `http://${urlHost}:${port}/?key=${key}`, resultFile };
  await writeFile(infoFile, JSON.stringify(info) + "\n", { mode: 0o600 });
  console.log(JSON.stringify(info));
  touch();
  if (args.includes("--open")) {
    const [bin, ...rest] = process.platform === "darwin" ? ["open"] : process.platform === "win32" ? ["cmd", "/c", "start", ""] : ["xdg-open"];
    try { spawn(bin, [...rest, info.url], { stdio: "ignore", detached: true }).on("error", () => {}).unref(); } catch {}
  }
});
