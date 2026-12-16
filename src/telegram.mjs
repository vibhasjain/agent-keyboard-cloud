// Telegram notifications (agent-keyboard Notes spec 41): the master bot for hosted sites. Sprites never see its token.
// A member taps "Connect Telegram" in a site's bar: the Sprite asks /cloud/telegram/link with the user's own session, we
// mint a single-use t.me start code, and /start links that chat to their email and turns that site on. Sprites then
// send through /cloud/notify (their own key; we check the link, the site switch and membership). A reply to one of our
// messages (or a plain message: the last one's site) goes to that Sprite's POST /sites/:id/telegram/inbound, which checks
// membership again and sends it like the bar.
// Spec 42: the same bot is the manager for members' own bots (Telegram's managed bots). A Sprite that supports it asks
// for a managed link; /start then offers "Create my bot" (or, on a reconnect, reuses the bot they had for that site), and
// once Telegram tells us it exists (the managed_bot update) we hand it over: its token goes into a Sprites connector only
// that Sprite may use (never onto the Sprite, nor kept here), its webhook points straight at the Sprite, and the Sprite
// gets the connector's gateway URL (POST /sites/:id/telegram/bot). From then on we're out of that member's messages.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/** The host members know a site by: its custom domain, else the domain it was set up with (maybe the Sprite address). */
const dom = (inst) => inst.customDomain?.host ?? inst.domain;
export function telegram({ db, env, BASE, supabase, send, bySpriteKey, find, toSite, spritesOf }) {
  const TOKEN = env.TELEGRAM_BOT_TOKEN ?? "";
  // link:<email> → { email, chat, sites: [instance ids] } · chat:<id> → { email } · code:<c> → { email, inst } (10 min)
  // msg:<chat>:<message id> → { inst, site, page } (30 days) · last:<chat> → the same, for plain messages
  // spec 42: pending:<telegram user> → { email, inst } (10 min, between /start and managed_bot) · moved:<inst>:<email> (the
  // switch offer, sent once) · tgbot:<inst>:<email> → { bot, username, owner, conn } (kept through a Disconnect, without conn)
  const tg = db.table("cloud_telegram");
  const secret = TOKEN ? createHash("sha256").update(`ak-telegram:${TOKEN}`).digest("hex").slice(0, 48) : "";
  const sent = new Map(); // "<instance>:<notify id>" → that send (10 min), so a retried /cloud/notify sends once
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
    await bot("setWebhook", { url: `${BASE}/cloud/telegram/webhook`, secret_token: secret, allowed_updates: ["message", "callback_query", "managed_bot"] });
    return me.username;
  })().catch((e) => { name = null; throw e; }));
  if (TOKEN) botName().catch((e) => console.error("telegram webhook", e.message)); // (re)point the webhook at boot
  /** A reply's ```options block → tap buttons (each sends its line back, like the bar's), the block dropped from the text and html. */
  function buttons(text, html) {
    const opts = [];
    text = text.replace(/\n*```options[^\n]*\n([\s\S]*?)\n?```/g, (_, b) => (opts.push(...b.split("\n").map((l) => l.trim()).filter(Boolean)), ""));
    if (!opts.length) return { text, html };
    const pre = `<pre>${opts.join("\n").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;")}</pre>`;
    return { text, html: html.replace(/\n*<pre>[\s\S]*?<\/pre>/g, (m) => (m.trim() === pre ? "" : m)), reply_markup: { inline_keyboard: opts.slice(0, 20).map((o, i) => [{ text: o.slice(0, 200), callback_data: `o${i}` }]) } };
  }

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
  const member = (inst, email) => inst.email?.toLowerCase() === email || (inst.team ?? []).some((t) => t.email?.toLowerCase() === email);
  const status = (link, inst) => ({ linked: !!link, on: !!link?.sites?.includes(inst.id) });
  async function unlink(email) {
    const link = await tg.take(`link:${email}`);
    if (!link) return;
    await tg.del(`chat:${link.chat}`);
    await tg.del(`last:${link.chat}`);
    await bot("sendMessage", { chat_id: link.chat, text: "Disconnected from Agent Keyboard. You won't get any more messages here." }).catch(() => {});
  }

  // ─── spec 42: members' own bots ───
  const TG = "https://api.telegram.org/bot";
  /** A call as a member's bot, with its token (only while handing it over). */
  const as = (token, method, body = {}) => fetch(TG + token + "/" + method, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(15e3) }).then((r) => r.json()).catch(() => ({}));
  /** Hand `token` (bot `b`: { id, username }) to `inst` for `email`: connector, webhook, the Sprite. The bot's @username, or throws. */
  async function handover(inst, email, owner, b, token) {
    if (!inst.url) throw new Error("no Sprite URL");
    const api = await spritesOf(inst), key = `tgbot:${inst.id}:${email}`;
    const conn = (await api.createConnection({ name: `ak-tg-${inst.id}-${randomBytes(3).toString("hex")}`, base_api_url: TG + token, access_token: "unused", auth_method: "header", auth_header_prefix: "Bearer" })).id;
    try {
      await api.setPolicy(conn, inst.id); // only this Sprite
      const secret = randomBytes(24).toString("hex");
      if (!(await as(token, "setWebhook", { url: `${inst.url}/telegram/managed`, secret_token: secret, allowed_updates: ["message", "callback_query"] })).ok) throw new Error("setWebhook failed");
      const code = await toSite(inst, "telegram/bot", { email, api: await api.gateway(conn), bot: b.username, owner, secret }).catch(() => 502);
      if (code !== 200) throw Object.assign(new Error(`the site answered ${code}`), { code });
    } catch (e) {
      await api.removeConnection(conn).catch(() => {});
      throw e;
    }
    const old = await tg.get(key);
    if (old?.conn && old.conn !== conn) await api.removeConnection(old.conn).catch(() => {});
    await tg.put(key, { bot: b.id, username: b.username, owner, conn });
    await tg.update(`link:${email}`, (l) => l && { ...l, sites: l.sites.filter((x) => x !== inst.id) }); // its master-bot messages stop
    return b.username;
  }
  const failed = (e, inst) => (console.error("telegram handover", inst?.id, e.message), e.code === 404 ? `${dom(inst)} needs an update first. Update it from the dashboard, then tap Connect Telegram again.` : "Couldn't set up your bot. Tap Connect Telegram in the bar to try again.");
  /** /start with a managed code: reuse their bot for that site, else offer to create one. */
  async function startManaged(c, chat, say) {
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
    const inst = await find(p.inst);
    if (!inst) return say("That site isn't on Agent Keyboard anymore.");
    const token = await bot("getManagedBotToken", { user_id: mb.bot.id }).catch(() => null);
    if (!token) return say("Couldn't set up your bot. Tap Connect Telegram in the bar to try again.");
    return handover(inst, p.email, owner, mb.bot, token).then((n) => say(`Open @${n} and tap Start. That's your bot for ${dom(inst)}: your requests there report to it, and you can message it to ask for more.`), (e) => say(failed(e, inst)));
  }

  async function update(u) {
    if (u.managed_bot) return managedBot(u.managed_bot);
    if (u.message?.managed_bot_created) return; // the managed_bot update does the work
    const cq = u.callback_query, tap = cq?.message && /^o(\d+)$/.exec(cq.data ?? "");
    if (cq) await bot("answerCallbackQuery", { callback_query_id: cq.id }).catch(() => {});
    // A tapped option button: its label, sent as a reply to the notification it's on.
    const m = tap ? { message_id: cq.message.message_id, chat: cq.message.chat, text: cq.message.reply_markup?.inline_keyboard?.[+tap[1]]?.[0]?.text, reply_to_message: cq.message } : u.message;
    if (!m || m.chat?.type !== "private") return;
    const chat = m.chat.id, text = (m.text ?? "").trim();
    const say = (t) => bot("sendMessage", { chat_id: chat, text: t, reply_parameters: { message_id: m.message_id } }).catch(() => {});
    const start = /^\/start(?:\s+(\S+))?$/.exec(text);
    if (start) {
      const c = start[1] && /^[\w-]{8,64}$/.test(start[1]) ? await tg.take(`code:${start[1]}`) : undefined;
      if (!c) return say(`That link has expired. ${CONNECT}`);
      if (c.managed) return startManaged(c, chat, say);
      const old = await tg.get(`chat:${chat}`); // one email per chat, one chat per email
      if (old && old.email !== c.email) await tg.del(`link:${old.email}`);
      const prev = await tg.get(`link:${c.email}`);
      if (prev && prev.chat !== chat) await tg.del(`chat:${prev.chat}`);
      await tg.update(`link:${c.email}`, (l) => ({ email: c.email, chat, sites: [...new Set([...(l?.sites ?? []), c.inst])] }));
      await tg.put(`chat:${chat}`, { email: c.email });
      const inst = await find(c.inst);
      if (inst) await tg.put(`last:${chat}`, { inst: inst.id, site: inst.siteId, page: "/" }); // a plain message before any notification goes to its home page
      return say(`Connected to ${inst?.domain ?? "your site"} as ${c.email}. You'll get a message here when your requests there finish. Reply to one to answer it, or send a message to start a new request. /stop disconnects.`);
    }
    const email = (await tg.get(`chat:${chat}`))?.email;
    if (!email) return say(`This chat isn't connected. ${CONNECT}`);
    if (text === "/stop") return unlink(email);
    if (!text) return say("Only text for now: photos and voice notes aren't sent yet.");
    if (text.startsWith("/")) return say("Send a message to start a request, or reply to a notification to answer it. /stop disconnects.");
    const replied = m.reply_to_message ? await tg.get(`msg:${chat}:${m.reply_to_message.message_id}`) : undefined;
    const to = replied ?? (await tg.get(`last:${chat}`));
    if (!to) return say("Nothing to answer yet. Reply to a notification once you get one.");
    const [link, inst] = await Promise.all([tg.get(`link:${email}`), find(to.inst)]);
    if (!inst) return say("That site isn't on Agent Keyboard anymore.");
    const where = `${dom(inst)}${to.page === "/" ? "" : to.page}`;
    if (!link?.sites?.includes(inst.id)) return say(`Telegram is off for ${where}, so nothing was sent. Turn it on from the bar's settings menu.`);
    if (!member(inst, email)) return say(`You're no longer a member of ${dom(inst)}.`);
    const code = await toSite(inst, "telegram/inbound", { email, text, page: to.page }, to.site).catch(() => 502);
    if (code !== 200) return say(code === 403 ? `You're no longer a member of ${dom(inst)}.` : code === 404 ? `${dom(inst)} needs an update before it takes replies from Telegram.` : code === 410 ? "That sandbox is closed. Open the live site to continue." : `Couldn't send it (${code || "no answer"}). Try again in a minute.`);
    if (tap) await Promise.all([bot("editMessageReplyMarkup", { chat_id: chat, message_id: m.message_id }).catch(() => {}), say(`→ ${text}`)]);
    else if (replied) await bot("setMessageReaction", { chat_id: chat, message_id: m.message_id, reaction: [{ type: "emoji", emoji: "👀" }] }).catch(() => say("Sent."));
    else await say(`→ ${where}`);
  }

  /** Handles POST /cloud/notify and /cloud/telegram/*; false for anything else. */
  return async function route(req, res, u) {
    const p = u.pathname;
    if (req.method !== "POST" || !(p === "/cloud/notify" || p.startsWith("/cloud/telegram/"))) return false;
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
    const b = await json(req, 4e4);
    if (p === "/cloud/notify") {
      const email = String(b.email ?? "").toLowerCase(), text = typeof b.text === "string" ? b.text.slice(0, 4096) : "";
      const site = typeof b.site === "string" && /^[\w-]{1,100}$/.test(b.site) && (b.site === inst.siteId || b.site.startsWith(`${inst.siteId}--sb-`)) ? b.site : inst.siteId, page = typeof b.page === "string" && b.page.startsWith("/") ? b.page.slice(0, 300) : "/";
      if (!text.trim() || !member(inst, email)) return send(res, 400, { error: "a member's email and text required" }), true;
      const link = await tg.get(`link:${email}`);
      if (!link?.sites?.includes(inst.id)) return send(res, 200, { sent: false }), true;
      // The Sprite retries a slow call with the same id: answer the repeat from the first send instead of sending twice.
      const key = typeof b.id === "string" && b.id ? `${inst.id}:${b.id.slice(0, 100)}` : null;
      if (key && sent.has(key)) return send(res, 200, await sent.get(key)), true;
      const go = (async () => {
        const btn = buttons(text, typeof b.html === "string" ? b.html.slice(0, 12000) : "");
        const plain = { chat_id: link.chat, text: btn.text, link_preview_options: { is_disabled: true }, ...(btn.reply_markup && { reply_markup: btn.reply_markup }) };
        const html = btn.html.trim(); // the Sprite's Markdown as Telegram HTML
        // Plain text only if Telegram rejects the HTML: after a timeout it may already have sent it.
        const m = await (html ? bot("sendMessage", { ...plain, text: html, parse_mode: "HTML" }).catch((e) => (/can't parse/i.test(e.message) ? bot("sendMessage", plain) : Promise.reject(e))) : bot("sendMessage", plain));
        const to = { inst: inst.id, site, page };
        await Promise.all([tg.put(`msg:${link.chat}:${m.message_id}`, { ...to, exp: Date.now() + 30 * 864e5 }), tg.put(`last:${link.chat}`, to)]);
        return { sent: true };
      })();
      // Spec 42: this Sprite can give them a bot of their own: offer the switch once (the link lasts 7 days).
      if (b.managed === true) go.then(async () => {
        if (!(await tg.add(`moved:${inst.id}:${email}`, { at: Date.now() }))) return;
        const code = randomBytes(12).toString("base64url");
        await tg.put(`code:${code}`, { email, inst: inst.id, managed: true, exp: Date.now() + 7 * 864e5 });
        await bot("sendMessage", { chat_id: link.chat, text: `${dom(inst)} can now have its own bot: a chat just for this site, that only you use. Switch with this link (it reuses this one tap, nothing else changes): https://t.me/${await botName()}?start=${code}`, link_preview_options: { is_disabled: true } });
      }).catch((e) => console.error("telegram offer", e.message));
      if (key) {
        sent.set(key, go);
        go.catch(() => sent.delete(key)); // a failed send may be retried
        setTimeout(() => sent.delete(key), 10 * 60e3).unref();
      }
      return send(res, 200, await go), true;
    }
    const email = await userEmail(req);
    if (!email) return send(res, 401, { error: "not signed in" }), true;
    if (p === "/cloud/telegram/status") return send(res, 200, status(await tg.get(`link:${email}`), inst)), true;
    if (p === "/cloud/telegram/link") {
      const code = randomBytes(12).toString("base64url");
      await tg.put(`code:${code}`, { email, inst: inst.id, ...(b.managed === true && { managed: true }), exp: Date.now() + 10 * 60e3 });
      return send(res, 200, { url: `https://t.me/${await botName()}?start=${code}` }), true;
    }
    if (p === "/cloud/telegram/sites") {
      const link = await tg.update(`link:${email}`, (l) => l && { ...l, sites: [...new Set(l.sites.filter((s) => s !== inst.id).concat(b.on === true ? [inst.id] : []))] });
      return send(res, 200, status(link, inst)), true;
    }
    if (p === "/cloud/telegram/unbot") { // spec 42: the Sprite already dropped the webhook; the connector goes, the bot's id stays
      const key = `tgbot:${inst.id}:${email}`, rec = await tg.get(key);
      if (rec?.conn) await (await spritesOf(inst)).removeConnection(rec.conn).catch((e) => (e.status === 404 ? null : console.error("telegram unbot", e.message)));
      if (rec) await tg.put(key, { ...rec, conn: null });
      return send(res, 200, { ok: true }), true;
    }
    if (p === "/cloud/telegram/unlink") return await unlink(email), send(res, 200, { ok: true }), true;
    return send(res, 404, { error: "not found" }), true;
  };
}
