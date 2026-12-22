"use strict";
// Telegram bot (long polling) for account self-service: bind a Musegram
// account, check status/invites, daily check-in, buy invite codes with
// points or USDT. Token comes from admin settings (lib/account.js);
// restart() is called when the admin changes it. Leader-lease holder
// only — two nodes must never poll the same bot (index.js gates this).
function createBot({ account}) {
let token = "";
let offset = 0;
let running = false;
let generation = 0; // bumped on restart so stale poll loops exit

const api = async (method, body) => {
const r = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
method: "POST", headers: { "Content-Type": "application/json"},
body: JSON.stringify(body || {}),
signal: AbortSignal.timeout(method === "getUpdates"? 40000: 15000),
});
const j = await r.json().catch(() => ({}));
if (!j.ok) throw new Error(j.description || `Telegram HTTP ${r.status}`);
return j.result;
};
const send = (chatId, text, keyboard) =>
api("sendMessage", { chat_id: chatId, text,
...(keyboard? { reply_markup: { inline_keyboard: keyboard}}: {})})
.catch(() => {});

const MENU = [
[{ text: "账号状态", callback_data: "status"}, { text: "我的邀请码", callback_data: "invites"}],
[{ text: "每日签到", callback_data: "checkin"}, { text: "积分购买", callback_data: "buy_points"}],
[{ text: "USDT 购买", callback_data: "buy_usdt"}],
];
const UNBOUND_TEXT = "还没绑定 Musegram 账号。\n" +
"在网页「个人设置 → 绑定机器人」生成绑定码，然后把绑定码发给我（或点绑定链接）。";

function statusText(userId) {
const o = account.overview(userId);
return ["账号状态",
`邮箱：${o.email || "未绑定"}${o.email &&!o.email_verified? "（未验证）": ""}`,
`用户组：${o.group_name || "-"}`,
`已绑 TG 账号：${o.tg_accounts} 个`,
`积分：${o.points}（今日${o.checked_in_today? "已": "未"}签到）`,
`我的邀请码：${o.my_invites.filter((i) => i.status === "unused").length} 个可用`,
].join("\n");
}
function invitesText(userId) {
const list = account.myInvites(userId);
if (!list.length) return `你还没有邀请码。每日签到攒积分，${account.pointsSettings().invite_points_cost} 积分可购买一个。`;
return "我的邀请码：\n" + list.map((i) =>
`${i.code} · ${i.status === "unused"? "可用": i.status === "used"? "已使用": "已停用"}`).join("\n");
}

async function handleAction(chatId, tgUser, action) {
const userId = account.userByTgId(tgUser.id);
if (!userId) return send(chatId, UNBOUND_TEXT);
try {
if (action === "status") return send(chatId, statusText(userId), MENU);
if (action === "invites") return send(chatId, invitesText(userId), MENU);
if (action === "checkin") {
const r = account.checkin(userId);
return send(chatId, r.already
? `今天已经签到过了，当前积分 ${r.balance}。`
: `签到成功 +${r.gained} 积分，当前积分 ${r.balance}。`, MENU);
}
if (action === "buy_points") {
const r = account.buyInviteWithPoints(userId);
return send(chatId,
`购买成功！邀请码：${r.invite.code}\n剩余积分 ${r.balance}。`, MENU);
}
if (action === "buy_usdt") {
const o = account.createUsdtOrder(userId);
return send(chatId,
`USDT 购买邀请码\n请在 30 分钟内向下面地址转入${o.amount} USDT（TRC20）：\n` +
`${o.address}\n金额必须一分不差（尾数用来区分订单），到账后自动发码。`, MENU);
}
} catch (e) { return send(chatId, e.message || "操作失败", MENU);}
return send(chatId, "请选择：", MENU);
}

async function handleMessage(msg) {
const chatId = msg.chat.id;
const tgUser = msg.from || {};
const text = String(msg.text || "").trim();
const startMatch = text.match(/^\/start(?:@\S+)?(?:\s+(\S+))?/);
if (startMatch) {
const code = startMatch[1];
if (code) {
try {
account.bindBot(code, tgUser);
return send(chatId, "绑定成功！", MENU);
} catch (e) { return send(chatId, e.message || "绑定失败");}
}
const userId = account.userByTgId(tgUser.id);
return send(chatId, userId? "欢迎回来，请选择：": UNBOUND_TEXT,
userId? MENU: undefined);
}
const cmd = text.split(/\s+/)[0].replace(/@\S+$/, "");
const actions = { "/status": "status", "/invites": "invites",
"/checkin": "checkin", "/buy_points": "buy_points", "/buy_usdt": "buy_usdt"};
if (actions[cmd]) return handleAction(chatId, tgUser, actions[cmd]);
if (cmd === "/help" || cmd === "/menu") {
const userId = account.userByTgId(tgUser.id);
return send(chatId, userId? "请选择：": UNBOUND_TEXT, userId? MENU: undefined);
}
// Bare bind code (8 chars, as shown in personal settings).
if (/^[A-Za-z0-9-]{8,14}$/.test(text) &&!account.userByTgId(tgUser.id)) {
try {
account.bindBot(text, tgUser);
return send(chatId, "绑定成功！", MENU);
} catch (e) { return send(chatId, e.message || "绑定失败");}
}
const userId = account.userByTgId(tgUser.id);
return send(chatId, userId? "请选择：": UNBOUND_TEXT, userId? MENU: undefined);
}

async function poll(gen) {
while (running && gen === generation) {
try {
const updates = await api("getUpdates",
{ offset, timeout: 30, allowed_updates: ["message", "callback_query"]});
for (const u of updates) {
offset = u.update_id + 1;
try {
if (u.message) await handleMessage(u.message);
else if (u.callback_query) {
await api("answerCallbackQuery", { callback_query_id: u.callback_query.id})
.catch(() => {});
await handleAction(u.callback_query.message.chat.id,
u.callback_query.from, u.callback_query.data);
}
} catch (e) { console.error("bot update failed:", e.message);}
}
} catch (e) {
if (gen!== generation) return;
console.error("bot poll failed:", e.message);
await new Promise((r) => setTimeout(r, 5000));
}
}
}

// (Re)start polling with the token from settings; no token = idle.
// Also records the bot username so the web UI can show a bind link.
async function restart() {
generation++;
running = false;
token = account.settings().bot_token || "";
offset = 0;
if (!token) return { running: false};
try {
const me = await api("getMe");
if (me.username) account.setSetting("bot_username", me.username);
} catch (e) {
console.error("bot getMe failed (token invalid?):", e.message);
return { running: false, error: e.message};
}
running = true;
poll(generation);
return { running: true};
}
const stop = () => { running = false; generation++;};

// USDT order paid -> notify the buyer in Telegram with their code.
account.setOrderPaidNotifier(async (order) => {
const binding = account.botBindingOf(order.user_id);
if (!binding ||!token) return;
await send(binding.tg_user_id, order.type === "points"
? `USDT 到账（${order.amount} U），+${order.points} 积分已到账，当前积分 ${account.pointsBalance(order.user_id)}。`
: `USDT 到账（${order.amount} U），邀请码：${order.invite_code}`, MENU);
});

return { restart, stop, isRunning: () => running, currentToken: () => token};
}

module.exports = { createBot};
