"use strict";
// Uploaded banner-ad images, stored as files under DATA_DIR/ad-images/
// (next to the per-user media cache) and served at /ad-images/<name>.
// Why files, not base64 in the DB: /api/ads is polled by every client,
// so image_url must stay a short cacheable URL; and in D1 mode a big
// base64 value would ride the write-through queue as one huge statement.
// The admin UI crops/scales to BANNER_W x BANNER_H and encodes WebP in
// the browser; the server only validates magic bytes + dimensions + size
// (no image library), then writes the bytes verbatim. Deleting an ad (or
// replacing its image) unlinks the file; external URLs are never touched.
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const BANNER_W = 1200;
const BANNER_H = 210; // one dialog row (70px) at ~17:3, retina-ish width
const MAX_BYTES = 768 * 1024;
const NAME_RE = /^[a-f0-9]{32}\.(webp|png|jpg)$/;
const MIME = { webp: "image/webp", png: "image/png", jpg: "image/jpeg" };

const adImagesDir = (dataDir) => path.join(dataDir, "ad-images");

// --- dimension sniffing (header only, no decode) ---
function webpSize(buf) {
  if (buf.length < 30 || buf.toString("ascii", 0, 4) !== "RIFF" ||
      buf.toString("ascii", 8, 12) !== "WEBP") return null;
  const kind = buf.toString("ascii", 12, 16);
  if (kind === "VP8X") {
    const w = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
    const h = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    return { width: w, height: h };
  }
  if (kind === "VP8L") {
    if (buf.length < 25 || buf[20] !== 0x2f) return null;
    const bits = buf.readUInt32LE(21);
    return { width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 };
  }
  if (kind === "VP8 ") {
    if (buf.length < 30 || buf[23] !== 0x9d || buf[24] !== 0x01 || buf[25] !== 0x2a)
      return null;
    return { width: buf.readUInt16LE(26) & 0x3fff, height: buf.readUInt16LE(28) & 0x3fff };
  }
  return null;
}
function pngSize(buf) {
  if (buf.length < 24 || buf.toString("hex", 0, 8) !== "89504e470d0a1a0a") return null;
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}
function jpegSize(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return null;
  let i = 2;
  while (i + 9 < buf.length) {
    if (buf[i] !== 0xff) return null;
    const marker = buf[i + 1];
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc)
      return { height: buf.readUInt16BE(i + 5), width: buf.readUInt16BE(i + 7) };
    i += 2 + buf.readUInt16BE(i + 2);
  }
  return null;
}

// Validate an uploaded data URL from the admin UI. Returns
// {buf, ext, mime, width, height} or throws {status:400, message}.
function parseAdImageUpload(dataUrl) {
  const bad = (message) => { const e = new Error(message); e.status = 400; return e; };
  const m = /^data:image\/(webp|png|jpeg);base64,([A-Za-z0-9+/=\s]+)$/
    .exec(String(dataUrl || "").trim());
  if (!m) throw bad("图片上传格式不正确（需为 WebP/PNG/JPEG）");
  const buf = Buffer.from(m[2], "base64");
  if (!buf.length) throw bad("图片内容为空");
  if (buf.length > MAX_BYTES)
    throw bad(`图片过大（${Math.round(buf.length / 1024)}KB，上限 ${MAX_BYTES / 1024}KB）`);
  const ext = m[1] === "jpeg" ? "jpg" : m[1];
  const size = ext === "webp" ? webpSize(buf) : ext === "png" ? pngSize(buf) : jpegSize(buf);
  if (!size) throw bad("图片文件损坏或格式与内容不符");
  if (size.width !== BANNER_W || size.height !== BANNER_H)
    throw bad(`横幅图片需为标准尺寸 ${BANNER_W}×${BANNER_H}（当前 ${size.width}×${size.height}），请用后台上传自动裁剪`);
  return { buf, ext, mime: MIME[ext], width: size.width, height: size.height };
}

function saveAdImage(dataDir, parsed) {
  const dir = adImagesDir(dataDir);
  fs.mkdirSync(dir, { recursive: true });
  const name = crypto.randomBytes(16).toString("hex") + "." + parsed.ext;
  fs.writeFileSync(path.join(dir, name), parsed.buf);
  return { name, url: "/ad-images/" + name };
}

// True only for our own uploaded-image URLs (never external links).
function uploadedName(imageUrl) {
  const m = /^\/ad-images\/([a-f0-9]{32}\.(?:webp|png|jpg))$/.exec(String(imageUrl || ""));
  return m ? m[1] : null;
}
function deleteAdImage(dataDir, imageUrl) {
  const name = uploadedName(imageUrl);
  if (!name) return false;
  try { fs.unlinkSync(path.join(adImagesDir(dataDir), name)); return true; }
  catch { return false; } // already gone is fine
}
// Resolve a request file name to a safe path + mime, or null.
function adImageFile(dataDir, name) {
  if (!NAME_RE.test(String(name || ""))) return null;
  const ext = name.split(".")[1];
  return { file: path.join(adImagesDir(dataDir), name), mime: MIME[ext] };
}

module.exports = { BANNER_W, BANNER_H, MAX_BYTES, parseAdImageUpload,
  saveAdImage, deleteAdImage, uploadedName, adImageFile };
