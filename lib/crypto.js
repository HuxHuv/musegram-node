"use strict";
// Session/secret encryption: AES-256-GCM, per-user key derived from the
// server master key via HKDF(MASTER_KEY, salt=user_id).
// Optional vault-password layer (reserved): when a user sets a vault
// password, deriveVaultKey() produces a second key that wraps the per-user
// key; only the interface + gram_profiles.vault_salt field exist for now.
const crypto = require("crypto");

function masterKey() {
  const raw = process.env.MASTER_KEY || "";
  if (!raw) {
    if (process.env.NODE_ENV === "production") throw new Error("MASTER_KEY is required in production");
    return crypto.createHash("sha256").update("gram-multi-dev-master-key").digest();
  }
  // Accept hex (64 chars), base64, or any passphrase (hashed).
  if (/^[0-9a-fA-F]{64}$/.test(raw)) return Buffer.from(raw, "hex");
  const b64 = Buffer.from(raw, "base64");
  if (b64.length === 32) return b64;
  return crypto.createHash("sha256").update(raw).digest();
}

function userKey(userId) {
  return Buffer.from(
    crypto.hkdfSync("sha256", masterKey(), Buffer.from(`user:${userId}`), Buffer.from("gram-multi/session"), 32)
  );
}

// Reserved interface for the optional vault-password layer.
function deriveVaultKey(password, saltHex) {
  return crypto.scryptSync(password, Buffer.from(saltHex, "hex"), 32);
}

function encryptForUser(userId, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", userKey(userId), iv);
  const ct = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return ["v1", iv.toString("base64"), tag.toString("base64"), ct.toString("base64")].join(":");
}

function decryptForUser(userId, stored) {
  const [ver, ivB64, tagB64, ctB64] = String(stored || "").split(":");
  if (ver !== "v1") throw new Error("unknown cipher version");
  const decipher = crypto.createDecipheriv("aes-256-gcm", userKey(userId), Buffer.from(ivB64, "base64"));
  decipher.setAuthTag(Buffer.from(tagB64, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(ctB64, "base64")), decipher.final()]).toString("utf8");
}

// Global (admin-managed) secrets: auth provider secrets, global API pool
// hashes, AI keys. Key derived from master key with a fixed "global" salt.
function globalKey() {
  return Buffer.from(crypto.hkdfSync("sha256", masterKey(),
    Buffer.from("global"), Buffer.from("gram-multi/global-secret"), 32));
}
function encryptGlobal(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", globalKey(), iv);
  const ct = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  return ["v1", iv.toString("base64"), cipher.getAuthTag().toString("base64"), ct.toString("base64")].join(":");
}
function decryptGlobal(stored) {
  const [ver, ivB64, tagB64, ctB64] = String(stored || "").split(":");
  if (ver !== "v1") throw new Error("unknown cipher version");
  const decipher = crypto.createDecipheriv("aes-256-gcm", globalKey(), Buffer.from(ivB64, "base64"));
  decipher.setAuthTag(Buffer.from(tagB64, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(ctB64, "base64")), decipher.final()]).toString("utf8");
}

// Password hashing: PBKDF2-HMAC-SHA256 (600k iterations, OWASP) so the
// Cloudflare front Worker can verify with WebCrypto (no scrypt there).
// Format: pbkdf2:<iterations>:<saltHex>:<hashHex>.
// Legacy scrypt:<saltHex>:<hashHex> hashes still verify here on nodes;
// the front Worker forwards those logins to a node instead.
const PBKDF2_ITERATIONS = 600000;
// CF WebCrypto caps PBKDF2 at 100000 iterations per call, so the front
// Worker chains rounds (previous output hex feeds the next round).
// Nodes use the identical construction so hashes verify on both sides.
function pbkdf2Chained(password, salt, iterations) {
  let input = String(password);
  let remaining = iterations;
  let out = null;
  while (remaining > 0) {
    const round = Math.min(100000, remaining);
    out = crypto.pbkdf2Sync(input, salt, round, 32, "sha256");
    input = out.toString("hex");
    remaining -= round;
  }
  return out;
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = pbkdf2Chained(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2:${PBKDF2_ITERATIONS}:${salt.toString("hex")}:${hash.toString("hex")}`;
}
function verifyPassword(password, stored) {
  const parts = String(stored || "").split(":");
  if (parts[0] === "pbkdf2") {
    const iterations = Number(parts[1]);
    const saltHex = parts[2], hashHex = parts[3];
    if (!Number.isInteger(iterations) || iterations < 1 || !saltHex || !hashHex) return false;
    const expect = Buffer.from(hashHex, "hex");
    const got = pbkdf2Chained(password, Buffer.from(saltHex, "hex"), iterations);
    return got.length === expect.length && crypto.timingSafeEqual(got, expect);
  }
  const [kind, saltHex, hashHex] = parts;
  if (kind !== "scrypt" || !saltHex || !hashHex) return false;
  const expect = Buffer.from(hashHex, "hex");
  const got = crypto.scryptSync(String(password), Buffer.from(saltHex, "hex"), expect.length);
  return crypto.timingSafeEqual(got, expect);
}
function safeEqualStr(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// Signed stateless login cookie (HMAC-SHA256 over base64url JSON).
function signCookie(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", masterKey()).update(body).digest("base64url");
  return `${body}.${sig}`;
}
function verifyCookie(value) {
  const [body, sig] = String(value || "").split(".");
  if (!body || !sig) return null;
  const expect = crypto.createHmac("sha256", masterKey()).update(body).digest("base64url");
  const sigBuf = Buffer.from(sig), expBuf = Buffer.from(expect);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (payload.exp && payload.exp < Date.now()) return null;
    return payload;
  } catch { return null; }
}

module.exports = { encryptForUser, decryptForUser, encryptGlobal, decryptGlobal, hashPassword, verifyPassword, safeEqualStr, deriveVaultKey, signCookie, verifyCookie };
