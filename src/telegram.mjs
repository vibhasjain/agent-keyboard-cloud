// Telegram for hosted sites (agent-keyboard Notes specs 41-42): the master bot only makes members bots of their own
// (Telegram's managed bots). A member taps "Connect Telegram" in a site's bar: the Sprite asks /cloud/telegram/link with
// the user's own session, we mint a single-use t.me start code, and /start offers "Create my bot" (or, on a reconnect,
// reuses the bot they had for that site). Once Telegram tells us it exists (the managed_bot update) we hand it over: its
// token goes into a Sprites connector only that Sprite may use (never onto the Sprite, nor kept here), its webhook points
// straight at the Sprite, and the Sprite gets the connector's gateway URL (POST /sites/:id/telegram/bot). From then on
// we're out of that member's messages. Sprites never see the master bot's token.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";

/** The host members know a site by: its custom domain, else the domain it was set up with (maybe the Sprite address). */
const dom = (inst) => inst.customDomain?.host ?? inst.domain;
export function telegram({ db, env, BASE, supabase, send, bySpriteKey, find, toSite, spritesOf, anymcpBot }) {
  const TOKEN = env.TELEGRAM_BOT_TOKEN ?? "";
  // code:<c> → { email, inst } (10 min) · pending:<telegram user> → { email, inst } (10 min, between /start and managed_bot)
  // tgbot:<inst>:<email> → { bot, username, owner, conn } (kept through a Disconnect, without conn)
  const tg = db.table("cloud_telegram");
  const secret = TOKEN ? createHash("sha256").update(`ak-telegram:${TOKEN}`).digest("hex").slice(0, 48) : "";
  const CONNECT = "Open the Agent Keyboard bar on your site, then tap Connect Telegram in its settings menu.";

  async function bot(method, body) {
    const r = await fetch(`https://api.telegram.org/bot${TOKEN}/${method}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(15e3) });
    const j = await r.json().catch(() => null);
    if (!j?.ok) throw new Error(`telegram ${method}: ${j?.description ?? r.status}`); // never the URL: it holds the token
    return j.result;
  }
  let name = null;
  const botName = () => (name ??= (async () => {
    const me = await bot("getMe", {});
    await bot("setWebhook", { url: `${BASE}/cloud/telegram/webhook`, secret_token: secret, allowed_updates: ["message", "managed_bot"] });
    return me.username;
  })().catch((e) => { name = null; throw e; }));
  if (TOKEN) botName().catch((e) => console.error("telegram webhook", e.message)); // (re)point the webhook at boot
  async function json(req, max = 64e3) {
    let s = "";
    for await (const c of req) if ((s += c).length > max) throw Object.assign(new Error("too large"), { code: 413 });
    try { return s ? JSON.parse(s) : {}; } catch { throw Object.assign(new Error("JSON body required"), { code: 400 }); }
  }
  /** The signed-in user the Sprite forwarded (their own bar session), lowercased; null if none. */
  async function userEmail(req) {
    const u = await fetch(`${supabase.url}/auth/v1/user`, { headers: { apikey: supabase.anonKey, Authorization: String(req.headers.authorization ?? "") } }).catch(() => null);
    const e = u?.ok ? (await u.json().catch(() => null))?.email : null;
    return typeof e === "string" ? e.toLowerCase() : null;
  }
  // ─── spec 42: members' own bots ───
  const TG = "https://api.telegram.org/bot";
  /** A call as a member's bot, with its token (only while handing it over). */
  const as = (token, method, body = {}) => fetch(TG + token + "/" + method, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(15e3) }).then((r) => r.json()).catch(() => ({}));
  const AVATAR = readFile(new URL("../public/telegram-avatar.jpg", import.meta.url)).catch(() => null);
  /** Our logo as a member's bot's photo, unless it has one already (best effort: a bot without it still works). */
  async function avatar(token, id) {
    const jpg = await AVATAR;
    if (!jpg || (await bot("getUserProfilePhotos", { user_id: id, limit: 1 }).catch(() => null))?.total_count !== 0) return;
    const form = new FormData();
    form.append("photo", JSON.stringify({ type: "static", photo: "attach://p" }));
    form.append("p", new Blob([jpg], { type: "image/jpeg" }), "p.jpg");
    await fetch(TG + token + "/setMyProfilePhoto", { method: "POST", body: form, signal: AbortSignal.timeout(15e3) }).catch(() => {});
  }
  /** Hand `token` (bot `b`: { id, username }) to `inst` for `email`: connector, webhook, the Sprite. The bot's @username, or throws. */
  async function handover(inst, email, owner, b, token) {
    if (!inst.url) throw new Error("no Sprite URL");
    const api = await spritesOf(inst), key = `tgbot:${inst.id}:${email}`;
    // Two connectors, both only for this Sprite: the Bot API, and its file downloads (they live under /file/bot<token>/).
    const make = (base) => api.createConnection({ name: `ak-tg-${inst.id}-${randomBytes(3).toString("hex")}`, base_api_url: base, access_token: "unused", auth_method: "header", auth_header_prefix: "Bearer" }).then((c) => c.id);
    const conn = await make(TG + token);
    let files;
    try {
      files = await make("https://api.telegram.org/file/bot" + token);
      await api.setPolicy(conn, inst.id); // only this Sprite
      await api.setPolicy(files, inst.id);
      const secret = randomBytes(24).toString("hex");
      if (!(await as(token, "setWebhook", { url: `${inst.url}/telegram/managed`, secret_token: secret, allowed_updates: ["message", "callback_query"] })).ok) throw new Error("setWebhook failed");
      const code = await toSite(inst, "telegram/bot", { email, api: await api.gateway(conn), files: await api.gateway(files), bot: b.username, owner, secret }).catch(() => 502);
      if (code !== 200) throw Object.assign(new Error(`the site answered ${code}`), { code });
    } catch (e) {
      await api.removeConnection(conn).catch(() => {});
      if (files) await api.removeConnection(files).catch(() => {});
      throw e;
    }
    const old = await tg.get(key);
    for (const c of [old?.conn, old?.files]) if (c && c !== conn && c !== files) await api.removeConnection(c).catch(() => {});
    await tg.put(key, { bot: b.id, username: b.username, owner, conn, files });
    await avatar(token, b.id);
    return b.username;
  }
  const failed = (e, inst) => (console.error("telegram handover", inst?.id, e.message), e.code === 404 ? `${dom(inst)} needs an update first. Update it from the dashboard, then tap Connect Telegram again.` : "Couldn't set up your bot. Tap Connect Telegram in the bar to try again.");
  // ─── anymcp's chat agent (its `telegram: true`): the same managed bots, handed to anymcp instead of a Sprite ───
  /** anymcp puts `token` behind the user's own chat agent; we keep only the bot's id. The @username, or throws. */
  async function handAnymcp(c, owner, b, token) {
    const r = await anymcpBot(c.login, token, owner);
    if (!r?.connected) throw new Error(r?.error ?? `anymcp answered ${r?.status ?? "?"}`);
    await tg.put(`tgbot:anymcp:${c.email}`, { bot: b.id, username: r.bot ?? b.username, owner });
    await avatar(token, b.id);
    return r.bot ?? b.username;
  }
  const anymcpFailed = (e) => (console.error("telegram anymcp", e.message), "Couldn't connect your bot. Turn on the chat agent in the Agent Keyboard bar, then tap Connect Telegram in its menu again.");
  async function startAnymcp(c, chat, say) {
    const prior = await tg.get(`tgbot:anymcp:${c.email}`);
    if (prior?.owner === chat) {
      const token = await bot("replaceManagedBotToken", { user_id: prior.bot }).catch(() => null); // null: they deleted it
      if (token) return handAnymcp(c, chat, { id: prior.bot, username: prior.username }, token).then((n) => say(`Reconnected: @${n}`), (e) => say(anymcpFailed(e)));
    }
    await tg.put(`pending:${chat}`, { ...c, exp: Date.now() + 10 * 60e3 });
    const link = `https://t.me/newbot/${await botName()}/agentkeyboard_${Math.random().toString(36).slice(2, 6)}_bot?name=${encodeURIComponent("Agent Keyboard agent")}`;
    return bot("sendMessage", { chat_id: chat, text: "Tap the button below to create your own bot. Your Agent Keyboard chat agent will answer you there.",
      reply_markup: { inline_keyboard: [[{ text: "Create my bot", url: link }]] } }).catch((e) => console.error("telegram offer", e.message));
  }
  /** GET /cloud/anymcp/telegram (anymcp's `telegramConnect`): a /start code for the signed-in user, as a t.me link. */
  async function anymcpLink(email, login) {
    const code = randomBytes(12).toString("base64url");
    await tg.put(`code:${code}`, { email, login, anymcp: true, exp: Date.now() + 10 * 60e3 });
    return `https://t.me/${await botName()}?start=${code}`;
  }

  /** /start with a managed code: reuse their bot for that site, else offer to create one. */
  async function startManaged(c, chat, say) {
    if (c.anymcp) return startAnymcp(c, chat, say);
    const inst = await find(c.inst);
    if (!inst) return say("That site isn't on Agent Keyboard anymore.");
    const prior = await tg.get(`tgbot:${inst.id}:${c.email}`);
    if (prior?.owner === chat) {
      const token = await bot("replaceManagedBotToken", { user_id: prior.bot }).catch(() => null); // null: they deleted it
      if (token) return handover(inst, c.email, chat, { id: prior.bot, username: prior.username }, token).then((n) => say(`Reconnected: @${n}. It's ${dom(inst)} again; you can message it right away.`), (e) => say(failed(e, inst)));
    }
    await tg.put(`pending:${chat}`, { email: c.email, inst: inst.id, exp: Date.now() + 10 * 60e3 });
    const site = (dom(inst) ?? "site").replace(/^www\./, "").replace(/^ak-(.+)-[a-z0-9]+\.sprites\.app$/, "$1").split(".")[0].replace(/[^a-z0-9]+/gi, "_").replace(/^_+|_+$/g, "").slice(0, 16) || "site"; // lingxiao.io -> lingxiao
    const link = `https://t.me/newbot/${await botName()}/${site}_${Math.random().toString(36).slice(2, 5)}_bot?name=${encodeURIComponent(`${site} agent`)}`; // a random suffix: every member of a site gets their own bot, so the name alone would be taken
    return bot("sendMessage", { chat_id: chat, text: `Tap the button below to create your own bot. Your ${dom(inst)} agent will answer you there.`,
      reply_markup: { inline_keyboard: [[{ text: "Create my bot", url: link }]] } }).catch((e) => console.error("telegram offer", e.message));
  }
  /** Telegram made a bot for one of our pending /starts: hand it over. Other managed_bot updates (a token or owner change) are ignored. */
  async function managedBot(mb) {
    const owner = mb.user?.id, p = Number.isSafeInteger(owner) && mb.bot?.id ? await tg.take(`pending:${owner}`) : undefined;
    if (!p) return;
    const say = (text) => bot("sendMessage", { chat_id: owner, text, reply_markup: { remove_keyboard: true } }).catch(() => {});
    if (p.anymcp) {
      const token = await bot("getManagedBotToken", { user_id: mb.bot.id }).catch(() => null);
      if (!token) return say(anymcpFailed(new Error("no token")));
      return handAnymcp(p, owner, mb.bot, token).then((n) => say(`Open @${n} and tap Start. That's your Agent Keyboard chat agent: message it there like in the bar.`), (e) => say(anymcpFailed(e)));
    }
    const inst = await find(p.inst);
    if (!inst) return say("That site isn't on Agent Keyboard anymore.");
    const token = await bot("getManagedBotToken", { user_id: mb.bot.id }).catch(() => null);
    if (!token) return say("Couldn't set up your bot. Tap Connect Telegram in the bar to try again.");
    return handover(inst, p.email, owner, mb.bot, token).then((n) => say(`Open @${n} and tap Start. That's your bot for ${dom(inst)}: your requests there report to it, and you can message it to ask for more.`), (e) => say(failed(e, inst)));
  }

  async function update(u) {
    if (u.managed_bot) return managedBot(u.managed_bot);
    if (u.message?.managed_bot_created) return; // the managed_bot update does the work
    const m = u.message;
    if (!m || m.chat?.type !== "private") return;
    const chat = m.chat.id, text = (m.text ?? "").trim();
    const say = (t) => bot("sendMessage", { chat_id: chat, text: t, reply_parameters: { message_id: m.message_id } }).catch(() => {});
    const start = /^\/start(?:\s+(\S+))?$/.exec(text);
    const c = start?.[1] && /^[\w-]{8,64}$/.test(start[1]) ? await tg.take(`code:${start[1]}`) : undefined;
    if (c) return startManaged(c, chat, say);
    return say(start ? `That link has expired. ${CONNECT}` : `This bot only sets up your own bot for a site. ${CONNECT}`);
  }

  /** Handles POST /cloud/telegram/*; false for anything else. */
  return Object.assign(async function route(req, res, u) {
    const p = u.pathname;
    if (req.method !== "POST" || !p.startsWith("/cloud/telegram/")) return false;
    if (p === "/cloud/telegram/webhook") {
      const got = Buffer.from(String(req.headers["x-telegram-bot-api-secret-token"] ?? "")), want = Buffer.from(secret);
      if (!want.length || got.length !== want.length || !timingSafeEqual(got, want)) return send(res, 401, { error: "unauthorized" }), true;
      const u = await json(req);
      send(res, 200, { ok: true }); // answer at once: Telegram retries slow webhooks
      update(u).catch((e) => console.error("telegram update", e.message));
      return true;
    }
    if (!TOKEN) return send(res, 503, { error: "Telegram isn't set up on Agent Keyboard yet" }), true;
    const inst = await bySpriteKey(req);
    if (!inst) return send(res, 401, { error: "unknown instance" }), true;
    await json(req, 4e4); // (no body fields are used now)
    const email = await userEmail(req);
    if (!email) return send(res, 401, { error: "not signed in" }), true;
    if (p === "/cloud/telegram/link") {
      const code = randomBytes(12).toString("base64url");
      await tg.put(`code:${code}`, { email, inst: inst.id, exp: Date.now() + 10 * 60e3 });
      return send(res, 200, { url: `https://t.me/${await botName()}?start=${code}` }), true;
    }
    if (p === "/cloud/telegram/unbot") { // spec 42: the Sprite already dropped the webhook; the connectors go, the bot's id stays
      const key = `tgbot:${inst.id}:${email}`, rec = await tg.get(key);
      for (const c of [rec?.conn, rec?.files]) if (c) await (await spritesOf(inst)).removeConnection(c).catch((e) => (e.status === 404 ? null : console.error("telegram unbot", e.message)));
      if (rec) await tg.put(key, { ...rec, conn: null, files: null });
      return send(res, 200, { ok: true }), true;
    }
    return send(res, 404, { error: "not found" }), true;
  }, { anymcpLink: TOKEN ? anymcpLink : null });
}
