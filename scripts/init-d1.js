"use strict";
// Idempotently create gram-multi tables in the independent D1 (gram-db).
// Usage:
//   CF_ACCOUNT_ID=... D1_DATABASE_ID=... CF_API_TOKEN=... node scripts/init-d1.js
// The server also does this on boot (lib/db.js D1Db.init), so this script
// is for pre-provisioning / verification. Safe to re-run.
const { D1Db } = require("../lib/db");

(async () => {
  const db = new D1Db();
  await db.ready;
  const tables = db.query(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
    .map((r) => r.name);
  console.log(`D1 ready (${db.databaseId}). Tables in replica: ${tables.join(", ")}`);
  await db.flush();
  db.close();
})().catch((e) => { console.error("init-d1 failed:", e.message); process.exit(1); });
