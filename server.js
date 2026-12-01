"use strict";

// Parcel: a small, dependency-free file sharing server.
// Files are streamed to disk. Configure PARCEL_DATA_DIR for persistent storage.
const http = require("node:http");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");

const ROOT = __dirname;
const DATA = path.resolve(process.env.PARCEL_DATA_DIR || path.join(ROOT, "data"));
const TRANSFERS = path.join(DATA, "transfers");
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
const MAX_BYTES = 50 * 1024 ** 3;
const MAX_FILES = 100;
const CHUNK_SIZE = 4 * 1024 * 1024;
const DAY = 24 * 60 * 60 * 1000;

function send(res, status, data, headers = {}) {
  const body = Buffer.from(JSON.stringify(data));
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": body.length, "Cache-Control": "no-store", ...headers });
  res.end(body);
}
function safeName(name) {
  const clean = path.basename(String(name || "file").replace(/[\x00-\x1f\x7f]/g, "")).replace(/[\\/]/g, "_").trim();
  return (clean || "file").slice(0, 240);
}
function publicTransfer(t) {
  return { id: t.id, createdAt: t.createdAt, expiresAt: t.expiresAt, downloadLimit: t.downloadLimit, files: t.files.map(f => ({ encryptedMetadata: f.encryptedMetadata, metadataNonce: f.metadataNonce, noncePrefix: f.noncePrefix, chunkSize: f.chunkSize, chunkCount: f.chunkCount, cipherSize: f.cipherSize, downloads: f.downloads || 0 })) };
}
async function readTransfer(id) {
  if (!/^[a-f0-9]{32}$/.test(id)) return null;
  try { return JSON.parse(await fsp.readFile(path.join(TRANSFERS, `${id}.json`), "utf8")); }
  catch (e) { if (e.code === "ENOENT") return null; throw e; }
}
async function writeTransfer(t) {
  const dest = path.join(TRANSFERS, `${t.id}.json`);
  const temp = `${dest}.${crypto.randomBytes(5).toString("hex")}.tmp`;
  await fsp.writeFile(temp, JSON.stringify(t), { mode: 0o600 });
  await fsp.rename(temp, dest);
}
async function expired(t) {
  return Date.now() >= t.expiresAt;
}
function apiPath(url) { return new URL(url, "http://localhost").pathname.split("/").filter(Boolean); }
function streamFile(req, res, dest, size, name) {
  const ascii = name.replace(/[^\x20-\x7e]|["\\]/g, "_");
  res.writeHead(200, {
    "Content-Type": "application/octet-stream",
    "Content-Length": size,
    "Content-Disposition": `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(name)}`,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "private, no-store",
  });
  const stream = fs.createReadStream(dest);
  stream.on("error", () => { if (!res.headersSent) send(res, 404, { error: "File not found." }); else res.destroy(); });
  req.on("close", () => { if (!res.writableEnded) stream.destroy(); });
  stream.pipe(res);
}

async function handle(req, res) {
  const parts = apiPath(req.url);
  if (parts[0] === "api" && parts[1] === "transfers" && req.method === "POST" && parts.length === 2) {
    let raw = "";
    for await (const chunk of req) {
      raw += chunk;
      if (raw.length > 256 * 1024) return send(res, 413, { error: "Transfer settings are too large." });
    }
    let body;
    try { body = JSON.parse(raw || "{}"); } catch { return send(res, 400, { error: "Invalid JSON." }); }
    const expiryDays = Number(body.expiryDays);
    const downloadLimit = body.downloadLimit == null ? null : Number(body.downloadLimit);
    const files = body.files;
    const secret = body.secret;
    if (![1, 3, 7, 30].includes(expiryDays)) return send(res, 400, { error: "Choose an expiry of 1, 3, 7, or 30 days." });
    if (downloadLimit !== null && ![1, 5, 10].includes(downloadLimit)) return send(res, 400, { error: "Invalid download limit." });
    if (secret !== "client-side-aes-256-gcm" || !Array.isArray(files) || files.length < 1 || files.length > MAX_FILES) return send(res, 400, { error: `Choose between 1 and ${MAX_FILES} files.` });
    let total = 0;
    const prepared = [];
    for (const f of files) {
      const cipherSize = Number(f.cipherSize), chunkSize = Number(f.chunkSize), chunkCount = Number(f.chunkCount);
      if (!Number.isSafeInteger(cipherSize) || cipherSize < 16 || chunkSize !== CHUNK_SIZE || !Number.isSafeInteger(chunkCount) || chunkCount < 1 || chunkCount > Math.ceil(MAX_BYTES / CHUNK_SIZE) + 1) return send(res, 400, { error: "Invalid encrypted file metadata." });
      if (!/^[A-Za-z0-9_-]{20,}$/.test(f.encryptedMetadata || "") || !/^[A-Za-z0-9_-]{16}$/.test(f.metadataNonce || "") || !/^[A-Za-z0-9_-]{11}$/.test(f.noncePrefix || "")) return send(res, 400, { error: "Invalid encryption metadata." });
      const minCipher = chunkCount * 16, maxCipher = chunkCount * (CHUNK_SIZE + 16);
      if (cipherSize < minCipher || cipherSize > maxCipher) return send(res, 400, { error: "Invalid encrypted file size." });
      total += cipherSize;
      if (total > MAX_BYTES + 1024 * 1024) return send(res, 413, { error: "The transfer is over the 50 GB limit." });
      prepared.push({ encryptedMetadata: f.encryptedMetadata, metadataNonce: f.metadataNonce, noncePrefix: f.noncePrefix, chunkSize: CHUNK_SIZE, chunkCount, cipherSize, receivedChunks: 0, downloads: 0, leases: {}, stored: false, storageName: crypto.randomBytes(16).toString("hex") });
    }
    const id = crypto.randomBytes(16).toString("hex");
    const t = { id, createdAt: Date.now(), expiresAt: Date.now() + expiryDays * DAY, downloadLimit, files: prepared };
    await writeTransfer(t);
    return send(res, 201, { transfer: publicTransfer(t) });
  }

  if (parts[0] === "api" && parts[1] === "transfers" && parts.length === 4 && parts[3] === "chunks" && req.method === "PUT") {
    const t = await readTransfer(parts[2]);
    if (!t) return send(res, 404, { error: "Transfer not found." });
    if (await expired(t)) return send(res, 410, { error: "This transfer has expired." });
    const params = new URL(req.url, "http://localhost").searchParams;
    const index = Number(params.get("file")), chunkIndex = Number(params.get("chunk"));
    if (!Number.isInteger(index) || index < 0 || index >= t.files.length) return send(res, 400, { error: "Invalid file index." });
    const file = t.files[index];
    if (file.stored || chunkIndex !== file.receivedChunks || chunkIndex >= file.chunkCount) return send(res, 409, { error: "Unexpected upload chunk." });
    const announced = Number(req.headers["content-length"]);
    const maxChunkBytes = file.chunkSize + 16;
    if (!Number.isSafeInteger(announced) || announced < 16 || announced > maxChunkBytes) return send(res, 400, { error: "Invalid encrypted chunk size." });
    const tempPath = path.join(DATA, "tmp", `${t.id}-${file.storageName}.part`);
    const finalPath = path.join(DATA, "files", file.storageName);
    await fsp.mkdir(path.dirname(tempPath), { recursive: true });
    await fsp.mkdir(path.dirname(finalPath), { recursive: true });
    const buffers = [];
    let received = 0;
    try {
      for await (const chunk of req) {
        received += chunk.length;
        if (received > announced) throw new Error("Chunk exceeds its announced size.");
        buffers.push(chunk);
      }
      if (received !== announced) throw new Error("Upload ended before all bytes arrived.");
      const data = Buffer.concat(buffers, received);
      const offset = chunkIndex * (file.chunkSize + 16);
      const handle = await fsp.open(tempPath, chunkIndex === 0 ? "w" : "r+");
      try { await handle.write(data, 0, data.length, offset); await handle.sync(); } finally { await handle.close(); }
      file.receivedChunks++;
      if (file.receivedChunks === file.chunkCount) {
        const stat = await fsp.stat(tempPath);
        if (stat.size !== file.cipherSize) throw new Error("Encrypted file size did not match.");
        await fsp.rename(tempPath, finalPath);
        file.stored = true;
      }
      await writeTransfer(t);
      return send(res, 200, { ok: true });
    } catch (e) {
      return send(res, 400, { error: e.message || "Upload failed." });
    }
  }

  if (parts[0] === "api" && parts[1] === "transfers" && parts.length === 3 && req.method === "GET") {
    const t = await readTransfer(parts[2]);
    if (!t) return send(res, 404, { error: "This share link does not exist." });
    if (await expired(t)) return send(res, 410, { error: "This share link has expired." });
    if (t.files.some(f => !f.stored)) return send(res, 409, { error: "The upload is still in progress." });
    return send(res, 200, { transfer: publicTransfer(t) });
  }

  if (parts[0] === "api" && parts[1] === "transfers" && parts.length === 3 && req.method === "POST" && new URL(req.url, "http://localhost").searchParams.has("index")) {
    const t = await readTransfer(parts[2]);
    if (!t) return send(res, 404, { error: "This share link does not exist." });
    if (await expired(t)) return send(res, 410, { error: "This share link has expired." });
    const index = Number(new URL(req.url, "http://localhost").searchParams.get("index"));
    if (!Number.isInteger(index) || index < 0 || index >= t.files.length) return send(res, 404, { error: "File not found." });
    const file = t.files[index];
    if (!file.stored) return send(res, 409, { error: "This file is not ready yet." });
    if (t.downloadLimit !== null && file.downloads >= t.downloadLimit) return send(res, 410, { error: "This file has reached its download limit." });
    const lease = crypto.randomBytes(16).toString("hex");
    file.downloads++;
    file.leases[lease] = Date.now() + 24 * 60 * 60 * 1000;
    await writeTransfer(t);
    return send(res, 200, { lease });
  }

  if (parts[0] === "api" && parts[1] === "transfers" && parts.length === 4 && parts[3] === "chunks" && req.method === "GET") {
    const t = await readTransfer(parts[2]);
    if (!t) return send(res, 404, { error: "This share link does not exist." });
    if (await expired(t)) return send(res, 410, { error: "This share link has expired." });
    const params = new URL(req.url, "http://localhost").searchParams;
    const index = Number(params.get("file")), chunkIndex = Number(params.get("chunk")), lease = params.get("lease");
    if (!Number.isInteger(index) || index < 0 || index >= t.files.length) return send(res, 404, { error: "File not found." });
    const file = t.files[index];
    if (!file.stored || !Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= file.chunkCount || !lease || !file.leases[lease] || file.leases[lease] < Date.now()) return send(res, 403, { error: "Download not available." });
    const pathOnDisk = path.join(DATA, "files", file.storageName);
    const offset = chunkIndex * (file.chunkSize + 16);
    const remaining = file.cipherSize - offset;
    const length = Math.min(file.chunkSize + 16, remaining);
    if (length < 16) return send(res, 500, { error: "Encrypted chunk is missing." });
    res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": length, "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" });
    const stream = fs.createReadStream(pathOnDisk, { start: offset, end: offset + length - 1 });
    stream.on("error", () => { if (!res.headersSent) send(res, 404, { error: "File not found." }); else res.destroy(); });
    stream.pipe(res);
    return;
  }

  if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "Method not allowed." }, { Allow: "GET, HEAD" });
  const pathname = new URL(req.url, "http://localhost").pathname;
  if (pathname === "/" || /^\/s\/[a-f0-9]{32}$/.test(pathname)) {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=()", "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" });
    if (req.method === "HEAD") return res.end();
    return fs.createReadStream(path.join(ROOT, "index.html")).pipe(res);
  }
  if (pathname === "/favicon.ico") { res.writeHead(204); return res.end(); }
  send(res, 404, { error: "Not found." });
}

async function main() {
  await fsp.mkdir(path.join(DATA, "files"), { recursive: true });
  await fsp.mkdir(path.join(DATA, "tmp"), { recursive: true });
  await fsp.mkdir(TRANSFERS, { recursive: true });
  const server = http.createServer((req, res) => {
    handle(req, res).catch(err => {
      console.error(err);
      if (!res.headersSent) send(res, 500, { error: "Server error. Please try again." });
      else res.destroy();
    });
  });
  server.requestTimeout = 0;
  server.headersTimeout = 60_000;
  server.keepAliveTimeout = 5_000;
  server.listen(PORT, HOST, () => console.log(`Parcel is running at http://${HOST}:${PORT}\nStorage: ${DATA}`));
  const cleanup = async () => {
    for (const name of await fsp.readdir(TRANSFERS)) {
      if (!name.endsWith(".json")) continue;
      const file = path.join(TRANSFERS, name);
      try {
        const t = JSON.parse(await fsp.readFile(file, "utf8"));
        if (Date.now() < t.expiresAt) continue;
        await fsp.rm(file, { force: true });
        for (const item of t.files || []) if (item.storageName) await fsp.rm(path.join(DATA, "files", item.storageName), { force: true });
      } catch (e) { console.error(`Cleanup skipped ${name}:`, e.message); }
    }
  };
  setInterval(() => cleanup().catch(err => console.error("Cleanup failed:", err)), 60 * 60 * 1000).unref();
}

main().catch(err => { console.error(err); process.exitCode = 1; });
