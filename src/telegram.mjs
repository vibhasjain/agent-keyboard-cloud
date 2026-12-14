// Telegram notifications (agent-keyboard Notes spec 41): the master bot for hosted sites. Sprites never see its token.
// A member taps "Connect Telegram" in a site's bar: the Sprite asks /cloud/telegram/link with the user's own session, we
// mint a single-use t.me start code, and /start links that chat to their email and turns that site on. Sprites then
// send through /cloud/notify (their own key; we check the link, the site switch and membership). A reply to one of our
// messages (or a plain message: the last one's site) goes to that Sprite's POST /sites/:id/telegram/inbound, which checks
// membership again and sends it like the bar.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export function telegram({ db, env, BASE, supabase, send, bySpriteKey, find, toSite }) {
  const TOKEN = env.TELEGRAM_BOT_TOKEN ?? "";
  // link:<email> → { email, chat, sites: [instance ids] } · chat:<id> → { email } · code:<c> → { email, inst } (10 min)
  // msg:<chat>:<message id> → { inst, site, page } (30 days) · last:<chat> → the same, for plain messages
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
    await bot("setWebhook", { url: `${BASE}/cloud/telegram/webhook`, secret_token: secret, allowed_updates: ["message", "callback_query"] });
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

  async function update(u) {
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
    const where = `${inst.domain}${to.page === "/" ? "" : to.page}`;
    if (!link?.sites?.includes(inst.id)) return say(`Telegram is off for ${where}, so nothing was sent. Turn it on from the bar's settings menu.`);
    if (!member(inst, email)) return say(`You're no longer a member of ${inst.domain}.`);
    const code = await toSite(inst, "telegram/inbound", { email, text, page: to.page }, to.site).catch(() => 502);
    if (code !== 200) return say(code === 403 ? `You're no longer a member of ${inst.domain}.` : code === 404 ? `${inst.domain} needs an update before it takes replies from Telegram.` : code === 410 ? "That sandbox is closed. Open the live site to continue." : `Couldn't send it (${code || "no answer"}). Try again in a minute.`);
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
      await tg.put(`code:${code}`, { email, inst: inst.id, exp: Date.now() + 10 * 60e3 });
      return send(res, 200, { url: `https://t.me/${await botName()}?start=${code}` }), true;
    }
    if (p === "/cloud/telegram/sites") {
      const link = await tg.update(`link:${email}`, (l) => l && { ...l, sites: [...new Set(l.sites.filter((s) => s !== inst.id).concat(b.on === true ? [inst.id] : []))] });
      return send(res, 200, status(link, inst)), true;
    }
    if (p === "/cloud/telegram/unlink") return await unlink(email), send(res, 200, { ok: true }), true;
    return send(res, 404, { error: "not found" }), true;
  };
}
