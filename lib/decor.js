"use strict";
// Decorations （装扮商城）: three slots (frame/name/bg), many styles each.
// Legacy items keep keys frame/bg (neon ring / gradient strip); the
// legacy gold-flow name (key "name", style "goldflow") merged into
// 鎏金 (name-gilded) — old purchases/selections migrate on read.
// Catalog: 1+35 frames (35 webp served by CF front), 31 name colors,
// 1+7 dynamic bg strips. Purchased windows per item
// live in gram_profiles.decor_owned (JSON {itemKey: untilMs}); legacy
// decor_*_until columns mirror the latest window per slot for compat.
// Selected style per slot: decor_<cat>_style. Buying equips the item;
// owned items can be re-equipped for free. Membership gifts ONLY the
// admin-designated item per slot (site_settings.decor_member_gift,
// default neon/鎏金/gradient; "" = no gift for that slot) while active;
// expiry revokes gift on read (purchased windows underneath survive).
// Tiered sets (2026-12-21): site_settings.decor_member_gift_by_group
// {groupId:{frame,name,bg}} overrides the global set per user group
// (member tier); a slot value "__follow__" keeps the global item,
// "" = no gift for that slot at that tier. Member products order is
// tier order (later = higher): a higher tier also unlocks every lower
// tier's set, and a manually-placed group plus a purchased group union
// too — so a user can hold several sets and equip any gifted item.
// Per-item 30-day price overrides: site_settings.decor_prices JSON
// {itemKey:{cost}}; fallback legacy category costKey. Purchase is
// 30 days at that price, or permanent at exactly 10x (auto, no
// separate setting) — permanent stored as PERMANENT_UNTIL sentinel. Friends see the equipped style via
// tg_accounts/bot_bindings tg_user_id -> user_id mapping; same TG logged
// in by several users: first equipped style per slot wins.

const DECOR_ITEMS = [
  { key: "frame", cat: "frame", style: "neon", name: "霓虹头像框", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像外一圈霓虹跑马灯转圈。" },
  { key: "frame-bronze", cat: "frame", style: "bronze", name: "青铜头像框", file: "bronze-b48e6515.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-bunny", cat: "frame", style: "bunny", name: "兔兔头像框", file: "bunny-b867f192.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-catpaw", cat: "frame", style: "catpaw", name: "猫爪头像框", file: "catpaw-3ad2dc59.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-cyber", cat: "frame", style: "cyber", name: "赛博头像框", file: "cyber-9b971deb.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-diamond", cat: "frame", style: "diamond", name: "钻石头像框", file: "diamond-7f1e9de0.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-dragon", cat: "frame", style: "dragon", name: "龙头像框", file: "dragon-29da24e6.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-duck", cat: "frame", style: "duck", name: "鸭子头像框", file: "duck-153d5ade.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-emerald", cat: "frame", style: "emerald", name: "翡翠头像框", file: "emerald-ec67c668.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-foxfire", cat: "frame", style: "foxfire", name: "狐火头像框", file: "foxfire-7dcda1b0.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-frost", cat: "frame", style: "frost", name: "冰霜头像框", file: "frost-14e5e031.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-galaxy", cat: "frame", style: "galaxy", name: "星河头像框", file: "galaxy-920ee28e.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-gingerbread", cat: "frame", style: "gingerbread", name: "姜饼头像框", file: "gingerbread-7c1bfb75.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-gold", cat: "frame", style: "gold", name: "黄金头像框", file: "gold-b37e2b7a.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-grandmaster", cat: "frame", style: "grandmaster", name: "宗师头像框", file: "grandmaster-5a0311ce.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-iron", cat: "frame", style: "iron", name: "黑铁头像框", file: "iron-ae2489c7.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-koi", cat: "frame", style: "koi", name: "锦鲤头像框", file: "koi-21ff9837.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-lion", cat: "frame", style: "lion", name: "狮子头像框", file: "lion-3c893813.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-magicgirl", cat: "frame", style: "magicgirl", name: "魔法少女头像框", file: "magicgirl-6a3bd205.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-manga", cat: "frame", style: "manga", name: "漫画头像框", file: "manga-c54f6a04.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-master", cat: "frame", style: "master", name: "大师头像框", file: "master-bff505eb.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-mecha", cat: "frame", style: "mecha", name: "机甲头像框", file: "mecha-fdd3a041.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-panda", cat: "frame", style: "panda", name: "熊猫头像框", file: "panda-537a9e0d.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-phoenix", cat: "frame", style: "phoenix", name: "凤凰头像框", file: "phoenix-cb732cc3.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-platinum", cat: "frame", style: "platinum", name: "铂金头像框", file: "platinum-c9b33e87.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-porcelain", cat: "frame", style: "porcelain", name: "青花瓷头像框", file: "porcelain-c27d2e45.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-reindeer", cat: "frame", style: "reindeer", name: "驯鹿头像框", file: "reindeer-518458a5.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-sakura", cat: "frame", style: "sakura", name: "樱花头像框", file: "sakura-5fcff5ca.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-santa", cat: "frame", style: "santa", name: "圣诞老人头像框", file: "santa-6c83c0bf.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-shaobear", cat: "frame", style: "shaobear", name: "烧饼熊头像框", file: "shaobear-54b156bc.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-silver", cat: "frame", style: "silver", name: "白银头像框", file: "silver-452a478a.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-snowman", cat: "frame", style: "snowman", name: "雪人头像框", file: "snowman-24190782.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-strawberry", cat: "frame", style: "strawberry", name: "草莓头像框", file: "strawberry-ad811f5c.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-thunder", cat: "frame", style: "thunder", name: "雷电头像框", file: "thunder-cddd825b.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-xmastree", cat: "frame", style: "xmastree", name: "圣诞树头像框", file: "xmastree-a18d8c66.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "frame-xmaswreath", cat: "frame", style: "xmaswreath", name: "圣诞花环头像框", file: "xmaswreath-611272b1.webp", costKey: "decor_frame_points_cost", defaultCost: 50, desc: "头像框，好友在聊天列表和资料卡都能看到。" },
  { key: "name-rainbow", cat: "name", style: "rainbow", name: "彩虹名字", defaultCost: 40, desc: "流光名字效果，会动。" },
  { key: "name-aurora", cat: "name", style: "aurora", name: "极光名字", defaultCost: 40, desc: "流光名字效果，会动。" },
  { key: "name-lava", cat: "name", style: "lava", name: "熔岩名字", defaultCost: 40, desc: "流光名字效果，会动。" },
  { key: "name-gilded", cat: "name", style: "gilded", name: "鎏金名字", costKey: "decor_name_points_cost", defaultCost: 40, desc: "流光名字效果，会动。" },
  { key: "name-galaxy", cat: "name", style: "galaxy", name: "银河名字", defaultCost: 40, desc: "流光名字效果，会动。" },
  { key: "name-cyber", cat: "name", style: "cyber", name: "赛博名字", defaultCost: 40, desc: "流光名字效果，会动。" },
  { key: "name-mermaid", cat: "name", style: "mermaid", name: "人鱼名字", defaultCost: 40, desc: "流光名字效果，会动。" },
  { key: "name-neon", cat: "name", style: "neon", name: "霓虹名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-cartoon", cat: "name", style: "cartoon", name: "卡通名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-pop", cat: "name", style: "pop", name: "波普名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-ember", cat: "name", style: "ember", name: "余烬名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-ghostfire", cat: "name", style: "ghostfire", name: "鬼火名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-moonlight", cat: "name", style: "moonlight", name: "月光名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-manga", cat: "name", style: "manga", name: "热血漫画名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-jelly", cat: "name", style: "jelly", name: "果冻名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-ink", cat: "name", style: "ink", name: "水墨名字", defaultCost: 30, desc: "光效描边名字效果。" },
  { key: "name-peach", cat: "name", style: "peach", name: "蜜桃汽水名字", defaultCost: 20, desc: "渐变名字效果。" },
  { key: "name-sakura", cat: "name", style: "sakura", name: "樱花雪名字", defaultCost: 20, desc: "渐变名字效果。" },
  { key: "name-mint", cat: "name", style: "mint", name: "海盐薄荷名字", defaultCost: 20, desc: "渐变名字效果。" },
  { key: "name-sunset", cat: "name", style: "sunset", name: "落日橘海名字", defaultCost: 20, desc: "渐变名字效果。" },
  { key: "name-lavender", cat: "name", style: "lavender", name: "薰衣草名字", defaultCost: 20, desc: "渐变名字效果。" },
  { key: "name-candy", cat: "name", style: "candy", name: "糖果名字", defaultCost: 20, desc: "渐变名字效果。" },
  { key: "name-ice", cat: "name", style: "ice", name: "冰晶名字", defaultCost: 20, desc: "渐变名字效果。" },
  { key: "name-matcha", cat: "name", style: "matcha", name: "抹茶名字", defaultCost: 20, desc: "渐变名字效果。" },
  { key: "name-red", cat: "name", style: "red", name: "红色名字", defaultCost: 10, desc: "纯色名字效果。" },
  { key: "name-orange", cat: "name", style: "orange", name: "橙色名字", defaultCost: 10, desc: "纯色名字效果。" },
  { key: "name-gold", cat: "name", style: "gold", name: "金色名字", defaultCost: 10, desc: "纯色名字效果。" },
  { key: "name-green", cat: "name", style: "green", name: "绿色名字", defaultCost: 10, desc: "纯色名字效果。" },
  { key: "name-cyan", cat: "name", style: "cyan", name: "青色名字", defaultCost: 10, desc: "纯色名字效果。" },
  { key: "name-blue", cat: "name", style: "blue", name: "蓝色名字", defaultCost: 10, desc: "纯色名字效果。" },
  { key: "name-purple", cat: "name", style: "purple", name: "紫色名字", defaultCost: 10, desc: "纯色名字效果。" },
  { key: "bg", cat: "bg", style: "gradient", name: "渐变背景条", costKey: "decor_bg_points_cost", defaultCost: 50, desc: "聊天列表里你那一行带渐变背景。" },
  { key: "bg-aurora", cat: "bg", style: "aurora", name: "极光背景条", costKey: "decor_bg_points_cost", defaultCost: 50, desc: "动态背景条，好友打开聊天列表就能看到。" },
  { key: "bg-beam", cat: "bg", style: "beam", name: "光束背景条", costKey: "decor_bg_points_cost", defaultCost: 50, desc: "动态背景条，好友打开聊天列表就能看到。" },
  { key: "bg-marquee", cat: "bg", style: "marquee", name: "跑马灯背景条", costKey: "decor_bg_points_cost", defaultCost: 50, desc: "动态背景条，好友打开聊天列表就能看到。" },
  { key: "bg-grid", cat: "bg", style: "grid", name: "网格光点背景条", costKey: "decor_bg_points_cost", defaultCost: 50, desc: "动态背景条，好友打开聊天列表就能看到。" },
  { key: "bg-bubbles", cat: "bg", style: "bubbles", name: "气泡背景条", costKey: "decor_bg_points_cost", defaultCost: 50, desc: "动态背景条，好友打开聊天列表就能看到。" },
  { key: "bg-stripes", cat: "bg", style: "stripes", name: "斜纹流动背景条", costKey: "decor_bg_points_cost", defaultCost: 50, desc: "动态背景条，好友打开聊天列表就能看到。" },
  { key: "bg-pulse", cat: "bg", style: "pulse", name: "脉冲光晕背景条", costKey: "decor_bg_points_cost", defaultCost: 50, desc: "动态背景条，好友打开聊天列表就能看到。" },
];
const DECOR_DAYS_DEFAULT = 30;
const PERMANENT_UNTIL = 253402300799999; // 9999-12-31, permanent sentinel
const CATS = ["frame", "name", "bg"];
// Legacy decor_<cat>_until windows: name's legacy window was the
// gold-flow name, now merged into 鎏金.
const LEGACY_KEY = { frame: "frame", name: "name-gilded", bg: "bg" };

function createDecor({ db }) {
  const getSetting = (key) => {
    const r = db.query("SELECT value FROM site_settings WHERE key = ?", [key])[0];
    return r ? r.value : "";
  };
  const intSetting = (key, dflt) => {
    const raw = getSetting(key);
    const n = Number(raw);
    return raw !== "" && Number.isInteger(n) && n >= 0 ? n : dflt;
  };
  const days = () => DECOR_DAYS_DEFAULT; // fixed 30-day tier
  const jsonSetting = (key) => {
    try { const v = JSON.parse(getSetting(key) || "null");
      return v && typeof v === "object" && !Array.isArray(v) ? v : null;
    } catch { return null; }
  };
  const priceOverrides = () => jsonSetting("decor_prices") || {};
  const validInt = (v, lo, hi) => Number.isInteger(Number(v)) &&
    Number(v) >= lo && Number(v) <= hi ? Number(v) : null;
  const costOf = (item) => {
    const o = priceOverrides()[item.key];
    const c = o && validInt(o.cost, 0, 1000000);
    if (c !== null && c !== undefined) return c;
    return item.costKey
      ? intSetting(item.costKey, item.defaultCost) : item.defaultCost;
  };
  const daysOf = () => DECOR_DAYS_DEFAULT;
  const permanentCostOf = (item) => costOf(item) * 10;
  const isPermanent = (until) => !!until && until >= PERMANENT_UNTIL;
  // Admin-designated member gift per slot. Never saved -> legacy trio;
  // saved "" (or invalid/wrong-slot key) -> no gift for that slot.
  function memberGiftItems() {
    const saved = jsonSetting("decor_member_gift");
    const out = {};
    for (const cat of CATS) {
      if (!saved) { out[cat] = LEGACY_KEY[cat]; continue; }
      const item = DECOR_ITEMS.find((i) => i.key === saved[cat] &&
        i.cat === cat);
      out[cat] = item ? item.key : "";
    }
    return out;
  }
  const FOLLOW = "__follow__";
  // Raw per-group tier sets as saved (only groups with any non-follow
  // slot are stored); values FOLLOW / "" / item key.
  function memberGiftByGroupRaw() {
    const saved = jsonSetting("decor_member_gift_by_group") || {};
    const out = {};
    for (const [gid, set] of Object.entries(saved)) {
      if (!/^\d+$/.test(gid) || !set || typeof set !== "object") continue;
      const clean = {};
      for (const cat of CATS) {
        const v = String(set[cat] ?? FOLLOW);
        if (v === FOLLOW || v === "") { clean[cat] = v; continue; }
        const item = DECOR_ITEMS.find((i) => i.key === v && i.cat === cat);
        clean[cat] = item ? item.key : "";
      }
      if (CATS.some((cat) => clean[cat] !== FOLLOW)) out[gid] = clean;
    }
    return out;
  }
  // Resolved set for one group: tier override per slot, else global.
  function giftSetForGroup(gid) {
    const global = memberGiftItems();
    const tier = memberGiftByGroupRaw()[String(gid)];
    if (!tier) return { ...global };
    const out = {};
    for (const cat of CATS)
      out[cat] = tier[cat] === FOLLOW ? global[cat] : tier[cat];
    return out;
  }
  // Member tiers in product order (later = higher), deduped by group.
  function memberTierGroupIds() {
    const ids = [];
    try {
      const arr = JSON.parse(getSetting("member_products") || "[]");
      if (Array.isArray(arr))
        for (const t of arr) {
          const gid = Number(t && t.group_id);
          if (Number.isInteger(gid) && gid > 0 && !ids.includes(gid))
            ids.push(gid);
        }
    } catch { /* corrupt setting: no tier order */ }
    if (!ids.length) {
      const legacy = Number(getSetting("member_group_id"));
      if (Number.isInteger(legacy) && legacy > 0) ids.push(legacy);
    }
    return ids;
  }
  // Sets a profile currently qualifies for, lowest tier first.
  // Purchased membership (until member_until) unlocks its tier and
  // every lower tier; manual placement in a member group likewise
  // (no expiry). Expired purchase sitting in its group unlocks none.
  function giftSetsForProfile(p, now = Date.now()) {
    if (!p) return [];
    const tiers = memberTierGroupIds();
    const memberIds = memberGroupIds();
    const eligible = new Map(); // gid -> until (null = no expiry)
    const unlock = (gid, until) => {
      gid = Number(gid);
      if (!gid || !memberIds.has(gid)) return;
      const idx = tiers.indexOf(gid);
      const gids = idx >= 0 ? tiers.slice(0, idx + 1) : [gid];
      for (const g of gids) {
        if (!eligible.has(g)) eligible.set(g, until);
        else if (eligible.get(g) !== null &&
                 (until === null || until > eligible.get(g)))
          eligible.set(g, until);
      }
    };
    if (p.member_until && p.member_until > now && p.member_group_id)
      unlock(p.member_group_id, p.member_until);
    const expiredPurchase = p.member_until && p.member_until <= now &&
      Number(p.member_group_id) === Number(p.group_id);
    if (p.group_id && !expiredPurchase &&
        !(p.member_until && p.member_until > now &&
          Number(p.member_group_id) === Number(p.group_id)))
      unlock(p.group_id, null);
    const order = (gid) => {
      const i = tiers.indexOf(gid);
      return i >= 0 ? i : tiers.length;
    };
    return [...eligible.entries()]
      .sort((a, b) => order(a[0]) - order(b[0]))
      .map(([gid, until]) => {
        const g = db.query("SELECT name FROM user_groups WHERE id = ?",
          [gid])[0];
        return { group_id: gid, group_name: g ? g.name : "会员",
          until, items: giftSetForGroup(gid) };
      });
  }
  // Old clients may still buy/equip the merged-away gold-flow key.
  const itemByKey = (key) => DECOR_ITEMS.find((i) =>
    i.key === (key === "name" ? "name-gilded" : key)) || null;

  function memberGroupIds() {
    const ids = new Set();
    const legacy = Number(getSetting("member_group_id"));
    if (Number.isInteger(legacy) && legacy > 0) ids.add(legacy);
    try {
      const arr = JSON.parse(getSetting("member_products") || "[]");
      if (Array.isArray(arr))
        for (const t of arr) {
          const gid = Number(t && t.group_id);
          if (Number.isInteger(gid) && gid > 0) ids.add(gid);
        }
    } catch { /* corrupt setting: legacy key only */ }
    return ids;
  }
  function memberGift(p, now = Date.now()) {
    if (!p) return false;
    if (p.member_until && p.member_until > now) return true;
    if (!p.group_id || !memberGroupIds().has(Number(p.group_id))) return false;
    const expiredPurchase = p.member_until && p.member_until <= now &&
      Number(p.member_group_id) === Number(p.group_id);
    return !expiredPurchase;
  }
  // Site member badge (name suffix + profile-card corner): color is
  // set per user group in admin (preset gold/red/green or custom hex;
  // '' = auto gold for member groups, 'none' = off). Not user-editable.
  const BADGE_PRESETS = { gold: "#f5a623", red: "#f43f5e", green: "#22c55e" };
  const cleanBadgeColor = (v) => {
    if (v === "" || v == null) return "";
    if (v === "none") return "none";
    const s = String(v).trim().toLowerCase();
    return /^#[0-9a-f]{6}$/.test(s) ? s : null;
  };
  function badgeForProfile(p, now = Date.now()) {
    if (!p || !p.group_id) return null;
    const g = db.query("SELECT name, badge_color FROM user_groups WHERE id = ?",
      [p.group_id])[0];
    const color = cleanBadgeColor(g && g.badge_color);
    if (color === "none") return null;
    const name = (g && g.name) || "会员";
    if (memberGift(p, now)) return { color: color || BADGE_PRESETS.gold, name };
    // Explicit color on a non-member group also shows (tier badges),
    // except an expired membership still sitting in its member group.
    const expiredPurchase = p.member_until && p.member_until <= now &&
      Number(p.member_group_id) === Number(p.group_id);
    return color && !expiredPurchase ? { color, name } : null;
  }
  function ownedMap(p) {
    let owned = {};
    try { owned = JSON.parse((p && p.decor_owned) || "{}") || {}; }
    catch { owned = {}; }
    if (typeof owned !== "object" || Array.isArray(owned)) owned = {};
    // Gold-flow purchases (owned key "name") migrate to 鎏金.
    if (owned.name) {
      if (!owned["name-gilded"] || owned["name-gilded"] < owned.name)
        owned["name-gilded"] = owned.name;
      delete owned.name;
    }
    // Legacy single-item windows count as owning the legacy item.
    for (const cat of CATS) {
      const until = p && p[`decor_${cat}_until`];
      if (until && (!owned[LEGACY_KEY[cat]] || owned[LEGACY_KEY[cat]] < until))
        owned[LEGACY_KEY[cat]] = until;
    }
    return owned;
  }
  function decorForUser(userId, now = Date.now()) {
    const p = db.query("SELECT * FROM gram_profiles WHERE user_id = ?",
      [userId])[0] || null;
    const giftSets = giftSetsForProfile(p, now);
    const gift = giftSets.length > 0;
    // Per gifted item: longest window (null until = manual, no expiry)
    // and which tier set(s) grant it.
    const giftInfo = new Map();
    for (const set of giftSets)
      for (const cat of CATS) {
        const key = set.items[cat];
        if (!key) continue;
        const cur = giftInfo.get(key);
        if (!cur) giftInfo.set(key,
          { until: set.until, groups: [set.group_name] });
        else {
          if (cur.until !== null &&
              (set.until === null || set.until > cur.until))
            cur.until = set.until;
          if (!cur.groups.includes(set.group_name))
            cur.groups.push(set.group_name);
        }
      }
    const giftKeys = new Set(giftInfo.keys());
    const primaryGiftItems = giftSets.length
      ? giftSets[giftSets.length - 1].items : memberGiftItems();
    const owned = ownedMap(p);
    const items = {};
    for (const item of DECOR_ITEMS) {
      const purchasedUntil = owned[item.key] && owned[item.key] > now
        ? owned[item.key] : null;
      const gifted = giftKeys.has(item.key);
      const gUntil = gifted ? giftInfo.get(item.key).until : 0;
      const active = gifted || !!purchasedUntil;
      items[item.key] = {
        active, equipped: false, purchased_until: purchasedUntil,
        member_gift: gifted,
        member_gift_groups: gifted ? giftInfo.get(item.key).groups : [],
        permanent: isPermanent(purchasedUntil),
        until: active
          ? (isPermanent(purchasedUntil) ? PERMANENT_UNTIL
             : gifted && !gUntil ? null
             : Math.max(purchasedUntil || 0, gUntil || 0) || null)
          : null,
        source: gifted && purchasedUntil ? "both"
          : gifted ? "member" : purchasedUntil ? "points" : null,
      };
    }
    // Equipped per slot: stored selection if still active, else legacy
    // item if active (member default / old buyers), else any active.
    const equipped = {};
    for (const cat of CATS) {
      let selStyle = p && p[`decor_${cat}_style`];
      if (cat === "name" && selStyle === "goldflow") selStyle = "gilded";
      let pick = DECOR_ITEMS.find((i) => i.cat === cat &&
        i.style === selStyle && items[i.key].active) || null;
      if (!pick)
        pick = DECOR_ITEMS.find((i) => i.cat === cat && items[i.key].active
          && items[i.key].purchased_until) || null;
      if (!pick) {
        const gk = gift ? primaryGiftItems[cat] : "";
        if (gk && items[gk].active) pick = itemByKey(gk);
      }
      if (!pick)
        pick = DECOR_ITEMS.find((i) => i.cat === cat &&
          items[i.key].active && items[i.key].member_gift) || null;
      equipped[cat] = pick ? pick.style : null;
      if (pick) items[pick.key].equipped = true;
    }
    return { member_gift: gift, member_gift_items: primaryGiftItems,
      member_gift_keys: [...giftKeys], member_gift_sets: giftSets,
      items, equipped, badge: badgeForProfile(p, now), cert: certForUser(userId) };
  }
  const flagsOf = (state) => {
    const flags = {};
    for (const cat of CATS)
      if (state.equipped[cat]) flags[cat] = state.equipped[cat];
    if (state.badge) flags.badge = state.badge;
    if (state.cert) flags.cert = state.cert;
    return Object.keys(flags).length ? flags : null;
  };
  // ---- certification V （认证标）: admin-only, never user-settable.
  // site_settings.certifications JSON [{id, type}]; id = TG numeric id
  // or @username. official=黑V 官方机器人/官方客服， merchant=蓝V
  // 赞助商家， personal=黄V 认证个人. The admin-configured bot
  // (bot_username setting) is official by default, no entry needed.
  // Telegram's own verified accounts (entity.verified, e.g.
  // @BotFather) get a blue V by default (type "tg"), also with no
  // admin entry; an explicit admin/bot cert still wins.
  function certList() {
    try {
      const v = JSON.parse(getSetting("certifications") || "[]");
      return Array.isArray(v) ? v.filter((c) => c && CERT_TYPES[c.type] &&
        typeof c.id === "string" && c.id) : [];
    } catch { return []; }
  }
  function certFor(tgId, username, tgVerified) {
    const un = String(username || "").replace(/^@/, "").toLowerCase();
    const botUn = String(getSetting("bot_username") || "")
      .replace(/^@/, "").toLowerCase();
    if (un && botUn && un === botUn) return "official";
    for (const c of certList()) {
      const id = String(c.id).trim();
      if (/^\d+$/.test(id)) { if (tgId && String(tgId) === id) return c.type; }
      else if (un && id.replace(/^@/, "").toLowerCase() === un) return c.type;
    }
    return tgVerified ? "tg" : null;
  }
  function certForUser(userId) {
    const rows = db.query(
      "SELECT tg_user_id FROM tg_accounts WHERE user_id = ?", [userId]);
    for (const r of rows) {
      const t = certFor(r.tg_user_id, null);
      if (t) return t;
    }
    const b = db.query(
      "SELECT tg_user_id, tg_username FROM bot_bindings WHERE user_id = ?",
      [userId])[0];
    return b ? certFor(b.tg_user_id, b.tg_username) : null;
  }
  const decorFlagsForUser = (userId) => flagsOf(decorForUser(userId));
  function decorFlagsForTgIds(tgIds, usernamesById, verifiedById) {
    const ids = [...new Set((tgIds || []).map(String)
      .filter((id) => /^\d+$/.test(id) && id !== "0"))];
    const out = new Map();
    if (!ids.length) return out;
    const unOf = (id) => usernamesById
      ? (usernamesById instanceof Map ? usernamesById.get(id)
         : usernamesById[id]) : null;
    for (const id of ids) {
      const cert = certFor(id, unOf(id));
      if (cert) out.set(id, { cert });
    }
    const marks = ids.map(() => "?").join(",");
    const rows = db.query(
      `SELECT tg_user_id, user_id FROM tg_accounts
        WHERE tg_user_id IN (${marks})
       UNION
       SELECT tg_user_id, user_id FROM bot_bindings
        WHERE tg_user_id IN (${marks})`, [...ids, ...ids]);
    const byUser = new Map();
    for (const r of rows) {
      if (!byUser.has(r.user_id))
        byUser.set(r.user_id, decorFlagsForUser(r.user_id));
      const flags = byUser.get(r.user_id);
      if (!flags) continue;
      const merged = { ...(out.get(String(r.tg_user_id)) || {}) };
      for (const cat of CATS)
        if (!merged[cat] && flags[cat]) merged[cat] = flags[cat];
      if (!merged.badge && flags.badge) merged.badge = flags.badge;
      if (!merged.cert && flags.cert) merged.cert = flags.cert;
      out.set(String(r.tg_user_id), merged);
    }
    // TG-verified blue V is only a fallback: any explicit cert above
    // (admin list, site bot, user's own cert) takes precedence.
    if (verifiedById) for (const id of ids) {
      const v = verifiedById instanceof Map ? verifiedById.get(id)
        : verifiedById instanceof Set ? verifiedById.has(id)
        : verifiedById[id];
      if (!v) continue;
      const cur = out.get(id);
      if (cur && cur.cert) continue;
      out.set(id, { ...(cur || {}), cert: "tg" });
    }
    return out;
  }
  function shopView(userId) {
    const state = decorForUser(userId);
    return {
      member_gift: state.member_gift, days: days(),
      member_gift_items: state.member_gift_items,
      member_gift_keys: state.member_gift_keys,
      member_gift_sets: state.member_gift_sets,
      equipped: state.equipped,
      items: DECOR_ITEMS.map((item) => ({
        key: item.key, cat: item.cat, style: item.style,
        name: item.name, desc: item.desc, file: item.file || null,
        cost: costOf(item), permanent_cost: permanentCostOf(item),
        days: daysOf(item), permanent: state.items[item.key].permanent,
        active: state.items[item.key].active,
        equipped: state.items[item.key].equipped,
        member_gift: state.items[item.key].member_gift,
        member_gift_groups: state.items[item.key].member_gift_groups,
        until: state.items[item.key].until,
        purchased_until: state.items[item.key].purchased_until,
        source: state.items[item.key].source,
      })),
    };
  }
  // Admin shop management: every product with effective price/days +
  // designated member gift per slot.
  function adminView() {
    const gift = memberGiftItems();
    const byGroup = memberGiftByGroupRaw();
    const tierGroups = new Map();
    for (const [gid, set] of Object.entries(byGroup)) {
      const g = db.query("SELECT name FROM user_groups WHERE id = ?",
        [Number(gid)])[0];
      for (const cat of CATS) {
        const key = set[cat];
        if (!key || key === FOLLOW) continue;
        if (!tierGroups.has(key)) tierGroups.set(key, []);
        tierGroups.get(key).push(g ? g.name : `组${gid}`);
      }
    }
    return {
      member_gift: gift,
      member_gift_by_group: byGroup,
      items: DECOR_ITEMS.map((item) => ({
        key: item.key, cat: item.cat, style: item.style,
        name: item.name, file: item.file || null,
        cost: costOf(item), permanent_cost: permanentCostOf(item),
        days: daysOf(item),
        member_gift: gift[item.cat] === item.key || tierGroups.has(item.key),
        member_gift_groups: tierGroups.get(item.key) || [],
      })),
    };
  }
  return { DECOR_ITEMS, PERMANENT_UNTIL, days, daysOf, costOf,
    permanentCostOf, isPermanent, itemByKey, memberGift,
    memberGiftItems, memberGiftByGroupRaw, giftSetForGroup,
    giftSetsForProfile, FOLLOW,
    ownedMap, decorForUser, decorFlagsForUser,
    BADGE_PRESETS, cleanBadgeColor, badgeForProfile,
    decorFlagsForTgIds, shopView, adminView, certList, certFor, certForUser };
}
const CERT_TYPES = { official: "官方认证", merchant: "赞助商家",
  personal: "认证个人" };
// Validate an admin-submitted certification list; returns cleaned
// array or null when any entry is invalid.
function cleanCertifications(v) {
  if (!Array.isArray(v) || v.length > 500) return null;
  const out = [], seen = new Set();
  for (const c of v) {
    if (!c || !CERT_TYPES[c.type]) return null;
    let id = String(c.id || "").trim();
    if (/^\d+$/.test(id)) { /* TG numeric id */ }
    else if (/^@?[A-Za-z][A-Za-z0-9_]{2,63}$/.test(id))
      id = "@" + id.replace(/^@/, "");
    else return null;
    const key = id.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ id, type: c.type });
  }
  return out;
}
function cleanBadgeColor(v) {
  if (v === "" || v == null) return "";
  if (v === "none") return "none";
  const s = String(v).trim().toLowerCase();
  return /^#[0-9a-f]{6}$/.test(s) ? s : null;
}
module.exports = { createDecor, DECOR_ITEMS, DECOR_DAYS_DEFAULT, PERMANENT_UNTIL,
  cleanBadgeColor, CERT_TYPES, cleanCertifications };
