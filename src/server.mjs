// The control plane's web server: /start (sign up and provision), /signin, /dashboard (manage),
// and their JSON API under /cloud/. Zero deps. agentkeyboard.com proxies these paths here.
//
// Env: PORT, DATA_DIR, PUBLIC_URL (https://agentkeyboard.com), CLOUD_KEY (64 hex: encrypts
// stored Fly assertions + signs cookies), SETUP_KEY (guards the one-time App manifest page),
// SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_KEY, AK_REF (agent-keyboard ref, default main),
// GH_APP_* (or the manifest flow).

import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { claudeLoginFinish, claudeLoginStart } from "./claude.mjs";
import { mint, pollClaim, register, sprites, whenDead } from "./fly.mjs";
import { appReady, authorizeUrl, createdFromManifest, installationPage, installUrl, loadApp, manifest, refreshUser, signIn, userRepos } from "./githubapp.mjs";
import { mcp } from "./mcp.mjs";
import { addTag, getRepo, putSecret, putVariable, removeDeploySetup, writeFile } from "./github.mjs";
import { TOKEN_URL, WORKFLOW, addPagesDomain, addRecords, cnameOf, deleteProject, ensureProject, findZone, isApex, pagesDomain, pagesMemory, CF_MEMORY, pointDns, removePagesDomain, verify, accountLabel } from "./cloudflare.mjs";
import { provision, slug, spriteName } from "./provision.mjs";
import { DAILY, FREE, MIN, TOPUPS, checkout, forward, stripeEvent } from "./billing.mjs";
import { checkKey, deleteKey, ensureDomain, fqdn, getDomain, sendingKey, verifyDomain } from "./resend.mjs";

const env = process.env;
const DATA = env.DATA_DIR ?? "./data";
const BASE = (env.PUBLIC_URL ?? `http://localhost:${env.PORT ?? 8787}`).replace(/\/$/, "");
const KEY = Buffer.from(env.CLOUD_KEY ?? "", "hex");
if (KEY.length !== 32) throw new Error("CLOUD_KEY must be 64 hex chars");
const REF = env.AK_REF ?? "main";
// Spec 27: "Agent Keyboard's Claude" (our API key, prepaid credit on Stripe) is offered only once all three are set.
const PAID = !!(env.ANTHROPIC_API_KEY && env.STRIPE_SECRET_KEY && env.STRIPE_WEBHOOK_SECRET);
const supabase = { url: env.SUPABASE_URL, anonKey: env.SUPABASE_ANON_KEY, serviceKey: env.SUPABASE_SERVICE_KEY };
mkdirSync(DATA, { recursive: true });
loadApp(DATA);
const PAGES = new URL("../public/", import.meta.url);

// ---- store: one JSON file of instances; the Fly assertion is AES-256-GCM encrypted ----
const DB = `${DATA}/instances.json`;
// Oldest first: upsert re-appends what it updates, so the file's order moves whenever a site changes.
const load = () => (existsSync(DB) ? JSON.parse(readFileSync(DB, "utf8")) : []).sort((a, b) => String(a.createdAt ?? "").localeCompare(String(b.createdAt ?? "")));
function save(list) {
  const before = new Map(load().map((i) => [i.id, JSON.stringify(i)])), after = new Set(list.map((i) => i.id));
  for (const i of list) if (before.get(i.id) !== JSON.stringify(i)) notify(i.email);
  for (const i of load()) if (!after.has(i.id)) notify(i.email);
  writeFileSync(`${DB}.tmp`, JSON.stringify(list, null, 1), { mode: 0o600 });
  renameSync(`${DB}.tmp`, DB);
}
// ---- server push: /cloud/events streams a revision per user; it moves whenever their sites or connections change ----
const streams = new Map(), revs = new Map(), BOOT = Date.now(); // email → Set(res) / revision
function notify(email) {
  if (!email) return;
  const rev = (revs.get(email) ?? BOOT) + 1;
  revs.set(email, rev);
  for (const res of streams.get(email) ?? []) res.write(`data: ${rev}\n\n`);
}
const eventsUrl = (email) => {
  const e64 = Buffer.from(email).toString("base64url"), exp = Date.now() + 24 * 3600e3;
  return `${env.FLY_APP_NAME ? `https://${env.FLY_APP_NAME}.fly.dev` : BASE}/cloud/events?t=${e64}.${exp}.${mac(`events ${email} ${exp}`)}`;
};
const upsert = (inst) => save([...load().filter((i) => i.id !== inst.id), { ...inst, updatedAt: new Date().toISOString() }]);
function seal(s) {
  const iv = randomBytes(12), c = createCipheriv("aes-256-gcm", KEY, iv);
  const enc = Buffer.concat([c.update(s, "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), enc]).toString("base64");
}
function open(s) {
  const b = Buffer.from(s, "base64"), d = createDecipheriv("aes-256-gcm", KEY, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8");
}
const pub = ({ assertion, joins, ...i }) => i; // never send the assertion (or teammates' join tokens) anywhere

// ---- sessions: signed cookie {login,email,exp}; the GitHub user token stays in memory ----
const mac = (s) => createHmac("sha256", KEY).update(s).digest("base64url");
function cookies(req) {
  return Object.fromEntries((req.headers.cookie ?? "").split(/;\s*/).filter(Boolean).map((c) => [c.slice(0, c.indexOf("=")), decodeURIComponent(c.slice(c.indexOf("=") + 1))]));
}
function session(req) {
  const [v, sig] = (cookies(req).akc ?? "").split(".");
  if (!v || !sig || sig.length !== mac(v).length || !timingSafeEqual(Buffer.from(sig), Buffer.from(mac(v)))) return null;
  const s = JSON.parse(Buffer.from(v, "base64url").toString());
  return s.exp > Date.now() ? s : null;
}
const secure = BASE.startsWith("https:") ? "; Secure" : "";
function setSession(res, s) {
  const v = Buffer.from(JSON.stringify({ ...s, exp: Date.now() + 7 * 864e5 })).toString("base64url");
  res.setHeader("Set-Cookie", `akc=${v}.${mac(v)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800${secure}`);
}
// login → { token, installations, exp }: GitHub user tokens, sealed on the volume so deploys don't sign people out.
const USERS = `${DATA}/users.json`;
let users;
try { users = new Map(Object.entries(existsSync(USERS) ? JSON.parse(open(readFileSync(USERS, "utf8"))) : {})); } catch { users = new Map(); }
const saveUsers = () => writeFileSync(USERS, seal(JSON.stringify(Object.fromEntries(users))), { mode: 0o600 });
// email → { token (sealed), accountId, accountName }: the user's Cloudflare connection, reused for every instance (spec #13).
const CF = `${DATA}/cloudflare.json`;
let cfs;
try { cfs = new Map(Object.entries(existsSync(CF) ? JSON.parse(open(readFileSync(CF, "utf8"))) : {})); } catch { cfs = new Map(); }
const saveCfs = () => writeFileSync(CF, seal(JSON.stringify(Object.fromEntries(cfs))), { mode: 0o600 });
// email → { key (sealed), label }: the user's Resend connection (spec #17), reused for every site's email.
const RS = `${DATA}/resend.json`;
let resends;
try { resends = new Map(Object.entries(existsSync(RS) ? JSON.parse(open(readFileSync(RS, "utf8"))) : {})); } catch { resends = new Map(); }
const saveResends = () => writeFileSync(RS, seal(JSON.stringify(Object.fromEntries(resends))), { mode: 0o600 });
const resendKey = (email) => resends.get(email) && open(resends.get(email).key);
const ghUser = (login) => { const u = users.get(login); return u && u.exp > Date.now() ? u : null; };
const keep = (u) => ({ token: u.token, exp: Date.now() + (u.expiresIn ?? 8 * 3600) * 1000 - 60e3, refresh: u.refresh, refreshExp: u.refresh && Date.now() + (u.refreshExpiresIn ?? 15552000) * 1000 - 60e3 });
// An expired GitHub user token is swapped for a new one with its refresh token, so sign-ins (and MCP connectors) last.
const refreshing = new Map();
async function fresh(login) {
  const u = users.get(login);
  if (!u || u.exp > Date.now() || !u.refresh || !(u.refreshExp > Date.now())) return;
  if (!refreshing.has(login)) refreshing.set(login, refreshUser(u.refresh).then((t) => { users.set(login, { ...u, ...keep(t) }); saveUsers(); }, (e) => console.error("refresh", login, e.message)).finally(() => refreshing.delete(login)));
  await refreshing.get(login);
}
const flows = new Map(); // email → the start flow in progress
const states = new Map(); // oauth state → "start" | "dashboard"

// ---- the start flow ----
const ipHits = new Map();
function limited(ip) {
  const now = Date.now(), hits = (ipHits.get(ip) ?? []).filter((t) => now - t < 3600e3);
  hits.push(now);
  ipHits.set(ip, hits);
  return hits.length > 20;
}

function step(flow, s, extra = {}) {
  Object.assign(flow, { step: s, detail: "", error: null }, extra);
}

// Fly and Claude are connected once per account, like Cloudflare (accounts.json), and shared by every site:
// one Claude connector for all the user's ak-* Sprites. Users from before keep their newest site's.
const ACCT = `${DATA}/accounts.json`;
let accts;
try { accts = new Map(Object.entries(existsSync(ACCT) ? JSON.parse(open(readFileSync(ACCT, "utf8"))) : {})); } catch { accts = new Map(); }
const writeAccts = () => writeFileSync(ACCT, seal(JSON.stringify(Object.fromEntries(accts))), { mode: 0o600 });
const setAcct = (email, v) => { accts.set(email, { ...accts.get(email), ...v }); writeAccts(); notify(email); };
const newest = (email) => load().filter((i) => i.email === email).sort((a, b) => (b.createdAt ?? "").localeCompare(a.createdAt ?? ""))[0];
const flyOf = (email) => accts.get(email)?.assertion ?? (newest(email) && open(newest(email).assertion));
const claudeOf = (email) => accts.get(email)?.claude ?? newest(email)?.connection; // "ak": Agent Keyboard's Claude (spec 27)
// Spec 35: Fly rejected an account's sign-in (revoked or expired). The dashboard sends the user to /start to sign in again.
const flyDead = (email) => !!accts.get(email)?.flyDead;
whenDead((a) => {
  for (const email of new Set([...accts.keys(), ...load().map((i) => i.email)])) {
    if (flyOf(email) === a && !flyDead(email)) (console.log("fly sign-in dead", email), setAcct(email, { flyDead: true }));
  }
});

// ---- spec 27: Agent Keyboard's Claude. A paid site's agent reaches our metering proxy (direct to Fly: no proxy timeout
// mid-stream) with a per-site token in CLAUDE_CODE_OAUTH_TOKEN (the bar's server strips ANTHROPIC_API_KEY); we keep its hash. ----
const PROXY = `${env.FLY_APP_NAME ? `https://${env.FLY_APP_NAME}.fly.dev` : BASE}/cloud/anthropic`;
const aiToken = () => `sk-ant-ak-${randomBytes(24).toString("hex")}`;
const oursEnv = (token) => ({ ANTHROPIC_BASE_URL: PROXY, CLAUDE_CODE_OAUTH_TOKEN: token, ANTHROPIC_MODEL: "sonnet" });
const byocEnv = (conn) => ({ ANTHROPIC_BASE_URL: `https://api.sprites.dev/v1/gateway/custom_api/${conn}`, CLAUDE_CODE_OAUTH_TOKEN: "placeholder" });
// Rewrite a Sprite's Claude lines in ~/ak.env and restart its bar.
const setClaudeEnv = (api, id, vars) => api.exec(id, [
  `grep -v -E '^(ANTHROPIC_BASE_URL|CLAUDE_CODE_OAUTH_TOKEN|ANTHROPIC_MODEL)=' ~/ak.env > ~/ak.env.new`,
  `printf %s ${shq(Buffer.from(Object.entries(vars).map(([k, v]) => `${k}=${shq(v)}\n`).join("")).toString("base64"))} | base64 -d >> ~/ak.env.new`,
  `chmod 600 ~/ak.env.new && mv ~/ak.env.new ~/ak.env`,
  `sprite-env services restart ak`,
].join(" && "), { timeoutMs: 120e3 });
// First switch to ours: the free credit.
const useOurs = (email) => { const a = accts.get(email) ?? {}; setAcct(email, { claude: "ak", ...(a.freeGiven ? {} : { freeGiven: true, credit: (a.credit ?? 0) + FREE }) }); };
function charge(email, c) {
  const a = accts.get(email) ?? {}, now = new Date().toISOString(), d = now.slice(0, 10), m = now.slice(0, 7);
  accts.set(email, { ...a, credit: (a.credit ?? 0) - c, day: { d, spent: (a.day?.d === d ? a.day.spent : 0) + c }, month: { m, spent: (a.month?.m === m ? a.month.spent : 0) + c } });
  writeAccts(); // no notify: the dashboard would redraw on every request
}
const apiErr = (type, message) => ({ type: "error", error: { type, message } });
// Claude Code calls HEAD /api/hello, then /v1/messages (and count_tokens). A 402 isn't retried and reaches the bar as written.
async function anthropicProxy(req, res, u) {
  const path = u.pathname.slice("/cloud/anthropic".length) + u.search;
  if (req.method === "HEAD" || (req.method === "GET" && path.startsWith("/api/hello"))) return send(res, 200, {});
  if (req.method !== "POST" || !/^\/v1\/messages(\/count_tokens)?(\?|$)/.test(path)) return send(res, 404, apiErr("not_found_error", "not found"));
  const tok = String(req.headers.authorization ?? "").replace(/^Bearer\s+/i, "") || String(req.headers["x-api-key"] ?? "");
  const k = PAID && tok && sha(tok); // a site's token, or an anymcp agent's (spec 31)
  const site = k && load().find((i) => i.aiKey === k), agent = k && !site && [...accts].find(([, a]) => a.anymcp?.some((x) => x.aiKey === k));
  const email = site?.email ?? agent?.[0], a = email && accts.get(email); // an anymcp agent's token outlives a switch away from ours
  if (!a || (site && a.claude !== "ak")) return send(res, 401, apiErr("authentication_error", `This site isn't on Agent Keyboard's Claude. Reconnect Claude at ${BASE}/dashboard`));
  if ((a.credit ?? 0) < MIN) return send(res, 402, apiErr("billing_error", `Out of Agent Keyboard credit ($${Math.max(0, (a.credit ?? 0) / 1e6).toFixed(2)} left). Top up at ${BASE}/dashboard`));
  if (a.day?.d === new Date().toISOString().slice(0, 10) && a.day.spent >= DAILY) return send(res, 402, apiErr("billing_error", `Today's $${DAILY / 1e6} limit on Agent Keyboard's Claude is used up. It resets at midnight UTC, or switch to your own Claude at ${BASE}/dashboard`));
  const c = await forward(req, res, path, env.ANTHROPIC_API_KEY);
  if (c) charge(email, c);
}

// ---- spec 31: turn on anymcp with the user's Fly + Claude. anymcp's bar makes a one-time code (one app user, 10 min,
// single use) and sends the user here with it in the URL fragment; holding it is the permission, so the call isn't signed.
// anymcp names these Sprites ak-anymcp-*, so the shared connection's ak- policy covers them; they aren't our instances.
// No resends: a Claude switch here keeps an agent's old access working until a fresh code from anymcp's bar replaces it. ----
const ANYMCP = (env.ANYMCP_URL ?? "https://anymcp.chat").replace(/\/$/, "");
const anymcpOf = (email) => accts.get(email)?.anymcp ?? []; // [{ sprite, app, at, connection? | aiKey? }]
async function anymcpHandoff(email, code) {
  const conn = claudeOf(email), token = conn === "ak" ? aiToken() : null, flyKey = randomBytes(32).toString("base64url");
  const r = await fetch(`${ANYMCP}/api/handoff`, {
    method: "POST", headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(60e3),
    body: JSON.stringify({ code, identity_assertion: flyOf(email), fly: { url: `${BASE}/cloud/anymcp/fly`, key: flyKey }, ...(token ? { claude: { base_url: PROXY, token, model: "sonnet" } } : { connection_id: conn }) }),
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof d.error === "string" ? d.error.slice(0, 300) : `anymcp.chat answered ${r.status}`);
  if (!/^ak-anymcp-[a-z0-9-]{1,60}$/.test(d.sprite ?? "")) throw new Error("anymcp.chat sent back an unexpected agent name");
  return { sprite: d.sprite, app: String(d.app || d.sprite).slice(0, 80), flyKey: sha(flyKey), ...(token ? { aiKey: sha(token) } : { connection: conn }) };
}
// A Claude connection kept only for anymcp agents (after a Reconnect) goes once none of them, and no site, uses it.
function retire(email, before) {
  const used = new Set([claudeOf(email), ...anymcpOf(email).map((a) => a.connection), ...load().filter((i) => i.email === email).map((i) => i.connection)]);
  const drop = [...new Set(before.map((a) => a.connection))].filter((c) => c && c !== "ak" && !used.has(c));
  if (drop.length) mint(flyOf(email)).then((c) => Promise.all(drop.map((id) => sprites(c).removeConnection(id).catch((e) => (e.status === 404 ? null : Promise.reject(e)))))).catch((e) => console.error("retire connector", e.message));
}
const setAnymcp = (email, list) => { const before = anymcpOf(email); setAcct(email, { anymcp: list }); retire(email, before); }; // a dropped aiKey stops working at once
// Its Claude no longer matches the account's choice: the user switches it from anymcp's bar.
const anymcpStale = (email, a) => (a.aiKey ? claudeOf(email) !== "ak" : a.connection !== claudeOf(email));
// The code arrives in the fragment (never in logs or a Referer) and is kept across sign-in in sessionStorage.
const anymcpPage = (s) => {
  const conn = s && claudeOf(s.email), ready = s && flyOf(s.email) && conn && (conn !== "ak" || PAID);
  const claude = conn === "ak" ? `Uses your Agent Keyboard credit ($${Math.max(0, (accts.get(s.email)?.credit ?? 0) / 1e6).toFixed(2)} left, $${DAILY / 1e6}/day limit), like your sites.` : "Uses your Claude subscription, the same connection as your sites.";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><title>Set up the chat agent</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet"><link rel="stylesheet" href="/cloud/cloud.css"></head>
<body><div class="wrap"><div class="top"><a class="brand" href="/dashboard"><img src="https://agentkeyboard.com/typewriter-mark.png" alt=""><b>Agent Keyboard</b></a></div>
<h1>Set up <span class="app">this app</span>'s chat agent</h1>
${!s ? "<p>Signing you in…</p>" : !ready ? `<div class="card"><p>Connect Fly and Claude on Agent Keyboard first, then start again from <span class="app">the app</span>.</p><div class="row"><a class="btn" href="/dashboard">Open the dashboard</a></div></div>` : `<p>It uses what you already connected here, so you don't sign in to Fly or Claude again.</p>
<div class="card" id="ask"><div class="meta"><b>Fly.io</b></div><p>Runs on its own Sprite (<code>ak-anymcp-…</code>) in your Fly account.</p><div class="meta"><b>Claude</b></div><p>${claude}</p>
<p class="small">Turn it off any time from the chat bar or your dashboard. That deletes only its Sprite.</p>
<div class="row"><button class="btn" id="on">Continue</button><button class="btn ghost" id="no" type="button">Cancel</button></div></div>`}<p id="msg" role="alert"></p></div>
<script>
const KEY = "ak-anymcp", h = new URLSearchParams(location.hash.slice(1)).get("code") ? location.hash.slice(1) : sessionStorage.getItem(KEY) ?? "";
const p = new URLSearchParams(h), code = p.get("code") ?? "", app = (p.get("app") || "").slice(0, 80);
history.replaceState(null, "", location.pathname);
if (app) document.querySelectorAll(".app").forEach((e) => (e.textContent = app));
const m = document.getElementById("msg"), on = document.getElementById("on");
if (!/^[\\w-]{16,128}$/.test(code)) { on?.remove(); m.className = "err"; m.textContent = "This link is broken or incomplete. Start again from the app."; }
else if (${!s}) { sessionStorage.setItem(KEY, h); location.replace("/signin?next=" + encodeURIComponent("/anymcp")); }
else if (on) {
  sessionStorage.removeItem(KEY);
  // The bar opened this tab, so it may close itself; if the browser won't, say so.
  const done = (now, after) => { document.getElementById("ask").hidden = true; m.className = ""; m.textContent = now; setTimeout(() => { window.close(); m.textContent = after; }, 1200); };
  document.getElementById("no").onclick = () => done("Cancelled.", "Cancelled. You can close this tab.");
  on.onclick = async () => {
    on.disabled = true; m.className = ""; m.textContent = "Turning on…";
    const r = await fetch("/cloud/anymcp/enable", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
    const d = await r.json().catch(() => ({}));
    if (r.ok) { done("Done. Taking you back to " + (app || "the app") + "…", "Done. You can close this tab: " + (app || "the app") + "'s bar is setting up the agent."); }
    else { on.disabled = false; on.textContent = "Try again"; m.className = "err"; m.textContent = d.error || "Something went wrong (" + r.status + ")"; }
  };
}
</script></body></html>`;
};
// Stripe's checkout.session.completed adds the credit, once per session.
async function stripeWebhook(req, res) {
  let raw = "";
  for await (const c of req) if ((raw += c).length > 1e6) return send(res, 413, { error: "too large" });
  const ev = env.STRIPE_WEBHOOK_SECRET && stripeEvent(env.STRIPE_WEBHOOK_SECRET, raw, String(req.headers["stripe-signature"] ?? ""));
  if (!ev) return send(res, 400, { error: "bad signature" });
  const o = ev.data?.object ?? {}, email = o.metadata?.email;
  if (ev.type === "checkout.session.completed" && o.payment_status === "paid" && email && !(accts.get(email)?.paid ?? []).includes(o.id)) {
    const a = accts.get(email) ?? {};
    setAcct(email, { credit: (a.credit ?? 0) + o.amount_total * 1e4, paid: [...(a.paid ?? []).slice(-99), o.id] });
    console.log("topup", email, o.amount_total);
  }
  send(res, 200, { received: true });
}
const LOGIN = "ak-claude-signin"; // a short-lived Sprite the Claude sign-in runs on, deleted after
const loginTimers = new Map(); // email → timer that deletes LOGIN if the sign-in is abandoned
// Start a Claude sign-in on LOGIN (created if missing); it's deleted 30 min later unless finished first.
async function startLogin(email, assertion, api) {
  if (!(await api.get(LOGIN).catch((e) => (e.status === 404 ? null : Promise.reject(e))))) await api.create(LOGIN);
  clearTimeout(loginTimers.get(email));
  loginTimers.set(email, setTimeout(() => dropLogin(email, assertion), 30 * 60_000).unref());
  return claudeLoginStart(api, LOGIN);
}
function dropLogin(email, assertion) {
  clearTimeout(loginTimers.get(email));
  loginTimers.delete(email);
  mint(assertion).then((c) => sprites(c).remove(LOGIN)).catch((e) => (e.status === 404 ? null : console.error("remove", LOGIN, e.message)));
}
// The timers above live in memory, so a deploy drops them: hourly (and after boot) delete any LOGIN older than 30 min
// in an account with no sign-in pending here.
async function sweepLogins() {
  for (const email of new Set([...accts.keys(), ...load().map((i) => i.email)])) {
    if (loginTimers.has(email) || !flyOf(email)) continue;
    try {
      const api = sprites(await mint(flyOf(email)));
      const s = await api.get(LOGIN).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
      if (s && Date.now() - Date.parse(s.created_at) > 30 * 60_000) await api.remove(LOGIN).then(() => console.log("swept", LOGIN, email));
    } catch (e) { console.error("sweep", LOGIN, email, e.message); }
  }
}
setTimeout(sweepLogins, 60e3).unref();
setInterval(sweepLogins, 3600e3).unref();

// The start flow: Fly (once), Claude (once), then the site if one was picked; with none it ends at "ready".
async function runFly(flow) {
  try {
    const known = flyOf(flow.email);
    let creds = known && !flyDead(flow.email) ? await mint(known).catch(() => null) : null;
    const reg = creds ? null : await register(flow.email);
    if (reg) step(flow, "fly", { userCode: reg.claim.user_code, verifyUrl: reg.claim.verification_uri_complete ?? reg.claim.verification_uri });
    const until = Date.now() + (reg?.claim.expires_in ?? 600) * 1000;
    while (!creds) {
      if (Date.now() > until) throw new Error("The Fly code expired. Start again.");
      await new Promise((r) => setTimeout(r, Math.max(5, reg.claim.interval ?? 5) * 1000));
      creds = await pollClaim(reg.claim_token);
    }
    flow.assertion = creds.identity_assertion ?? known;
    if (flow.assertion !== accts.get(flow.email)?.assertion || flyDead(flow.email)) {
      setAcct(flow.email, { assertion: flow.assertion, flyDead: false });
      const sealed = seal(flow.assertion); // the account's sites run on the same Fly account: they take the new sign-in too
      save(load().map((i) => (i.email === flow.email ? { ...i, assertion: sealed } : i)));
    }
    const api = sprites(creds), conn = claudeOf(flow.email);
    if (conn === "ak") return await runSite(flow);
    if (conn && (await api.connections()).some((c) => c.id === conn)) {
      if (conn !== accts.get(flow.email)?.claude) setAcct(flow.email, { claude: conn });
      return await runSite(flow);
    }
    step(flow, "claude", { detail: "starting Claude sign-in" });
    flow.loginUrl = await startLogin(flow.email, flow.assertion, api);
    step(flow, "claude"); // the code the user pastes continues in runClaude
  } catch (e) {
    step(flow, "error", { error: e.message });
  }
}

// Reconnect Claude (same or another account): a fresh sign-in on the LOGIN Sprite, a new connector, every site's
// ANTHROPIC_BASE_URL pointed at it (one restart each), then the old connector removed. Runs in the
// background (it outlasts the proxy's timeout); the dashboard polls GET /cloud/claude/switch.
const switches = new Map(); // email → { step: "starting" | "code" | "switching" | "done" | "error", url, error, failed }
async function claudeSwitch(email, code) {
  const st = switches.get(email);
  try {
    const creds = await mint(flyOf(email)), api = sprites(creds);
    if (!code) {
      return Object.assign(st, { step: "code", url: await startLogin(email, flyOf(email), api) });
    }
    const conn = await claudeLoginFinish(api, LOGIN, code, creds);
    await api.setPolicy(conn, "ak-");
    dropLogin(email, flyOf(email));
    const old = claudeOf(email), failed = [];
    for (const i of load().filter((i) => i.email === email)) {
      try {
        const sapi = sprites(await mint(open(i.assertion)));
        if (!(await sapi.connections()).some((c) => c.id === conn)) throw new Error("on another Fly account");
        await setClaudeEnv(sapi, i.id, byocEnv(conn));
        upsert({ ...(load().find((x) => x.id === i.id) ?? i), connection: conn, aiKey: undefined });
      } catch (e) {
        console.error("claude switch", i.id, e.message);
        failed.push(i.id);
      }
    }
    setAcct(email, { claude: conn });
    if (old && old !== "ak" && old !== conn && !failed.length && !anymcpOf(email).some((a) => a.connection === old)) await api.removeConnection(old).catch((e) => (e.status === 404 ? null : console.error("remove connector", e.message)));
    Object.assign(st, { step: "done", failed });
  } catch (e) {
    Object.assign(st, { step: "error", error: e.message });
    if (code) dropLogin(email, flyOf(email)); // the sign-in is spent; Reconnect starts a fresh one
  }
}

// Switch every site to Agent Keyboard's Claude: a new proxy token each, then restart. The connector stays for switching back.
async function oursSwitch(email) {
  const st = switches.get(email), failed = [];
  useOurs(email);
  for (const i of load().filter((i) => i.email === email)) {
    try {
      const token = aiToken();
      await setClaudeEnv(sprites(await mint(open(i.assertion))), i.id, oursEnv(token));
      upsert({ ...(load().find((x) => x.id === i.id) ?? i), aiKey: sha(token) });
    } catch (e) {
      console.error("ours switch", i.id, e.message);
      failed.push(i.id);
    }
  }
  Object.assign(st, { step: "done", failed });
}

async function runClaude(flow, code) {
  try {
    step(flow, "connector", { detail: "signing in to Claude" });
    const creds = await mint(flow.assertion), api = sprites(creds);
    const connection = await claudeLoginFinish(api, LOGIN, code, creds);
    await api.setPolicy(connection, "ak-"); // every one of the user's Sprites
    setAcct(flow.email, { claude: connection });
    flow.loginUrl = null;
    dropLogin(flow.email, flow.assertion);
    await runSite(flow);
  } catch (e) {
    // Claude's login is single-use: drop the old link (the page waits) and start a fresh one.
    if (flow.step === "connector") flow.loginUrl = null;
    step(flow, flow.step === "connector" ? "claude" : "error", { error: e.message });
    if (flow.step === "claude") {
      mint(flow.assertion).then((c) => startLogin(flow.email, flow.assertion, sprites(c))).then((u) => (flow.loginUrl = u), (e2) => step(flow, "error", { error: e2.message }));
    }
  }
}

async function runSite(flow) {
  if (!flow.sprite) return step(flow, "ready");
  step(flow, "install");
  const version = await latest().catch(() => null); // what REF holds now = what this install gets, so a new site isn't "behind"
  const user = ghUser(flow.login);
  if (!user) throw new Error("Your GitHub sign-in expired. Sign in again.");
  const ours = claudeOf(flow.email) === "ak", token = ours ? aiToken() : null;
  const r = await provision(
    { assertion: flow.assertion, email: flow.email, repo: flow.repo, domain: flow.domain, name: flow.name, ref: REF, githubToken: user.token, supabase, ...(ours ? { claudeEnv: oursEnv(token) } : { connector: claudeOf(flow.email) }) },
    (d) => (flow.detail = d),
  );
  // A brought site gets the tag committed to its index.html; if there isn't one, the page shows it to paste.
  // One with an older bar keeps it until its notes are brought over or skipped (swapBar).
  const { path: tagPath, previous } = r.starter ? { path: null, previous: null } : await addTag(user.token, r.repo, r.tag, undefined, true).catch(() => ({ path: null, previous: null }));
  upsert({ id: r.sprite, tagPath, previous, email: flow.email, login: flow.login, siteId: r.siteId, repo: r.repo, domain: r.domain, url: r.url, connection: r.connection, starter: r.starter, tag: r.tag, feedback: r.feedback, via: flow.via, ready: false, ref: REF, version, ...(ours ? { aiKey: sha(token) } : {}), createdAt: new Date().toISOString(), assertion: seal(flow.assertion) });
  flow.assertion = null;
  // Every site is hosted on Cloudflare Pages (connected before the flow starts).
  flow.detail = "hosting your site on Cloudflare Pages";
  await setupPages(r.sprite, user.token, cfs.get(flow.email));
  let inst = load().find((i) => i.id === r.sprite);
  // The live domain typed at setup becomes the site's custom domain, as if added on the dashboard.
  if (flow.domain && inst?.pages?.state === "live" && HOST.test(flow.domain) && !/\.(pages\.dev|sprites\.app|workers\.dev)$/.test(flow.domain)) {
    flow.detail = `connecting ${flow.domain}`;
    await addDomain(inst, cfs.get(flow.email), flow.domain).catch((e) => console.error("domain", r.sprite, e.message));
    // Moving a domain between Pages projects takes it down for about a minute (522). Don't say done before
    // it serves again: "Bring them over" checks the live page for the old bar and falls back to a password page.
    flow.detail = `waiting for ${flow.domain} to come back up`;
    for (let t = 0; t < 36 && !(await fetch(`https://${flow.domain}/`, { signal: AbortSignal.timeout(5000) }).then((x) => x.ok, () => false)); t++) await new Promise((ok) => setTimeout(ok, 5000));
    inst = load().find((i) => i.id === r.sprite);
  }
  if (inst) upsert({ ...inst, ready: true }); // the dashboard's Bring them over un-grays
  const pages = inst?.pages ?? {};
  step(flow, "done", { result: { url: pages.live ?? r.url, pagesError: pages.state === "error" ? pages.error : null, tag: r.tag, starter: r.starter, repo: r.repo, tagPath, previous } });
}

const flowView = (f) => f && { step: f.step, detail: f.detail, error: f.error, userCode: f.userCode, verifyUrl: f.verifyUrl, loginUrl: f.loginUrl, result: f.result, sprite: f.sprite, migrate: f.sprite && load().find((i) => i.id === f.sprite)?.migrate?.state };

// ---- Cloudflare Pages (spec #13): project, repo secret + variables, the workflow, then the Sprite's config ----
const WORKFLOW_PATH = ".github/workflows/agent-keyboard-pages.yml";
async function setupPages(id, ghToken, c) {
  const set = (pages) => { const i = load().find((x) => x.id === id); if (i) upsert({ ...i, pages: { ...i.pages, ...pages } }); };
  try {
    const inst = load().find((x) => x.id === id);
    const token = open(c.token);
    set({ state: "setting up", detail: "creating the Pages project", error: null });
    const gr = await getRepo(ghToken, inst.repo), live = gr.default_branch || "main";
    const p = await ensureProject(token, c.accountId, inst.siteId, live, { id: gr.id, owner: gr.owner?.login, name: gr.name });
    set({ detail: p.git ? `using your Pages project ${p.name}` : "adding the deploy workflow to your repo", project: p.name, sub: p.subdomain, git: !!p.git, created: p.created || (inst.pages?.created && inst.pages.project === p.name) });
    // A project already Git-connected to the repo deploys every push itself: a workflow too would deploy twice.
    if (!p.git) {
      await putSecret(ghToken, inst.repo, "CLOUDFLARE_API_TOKEN", token);
      await putVariable(ghToken, inst.repo, "CLOUDFLARE_ACCOUNT_ID", c.accountId);
      await putVariable(ghToken, inst.repo, "CLOUDFLARE_PAGES_PROJECT", p.name);
      await writeFile(ghToken, inst.repo, live, WORKFLOW_PATH, WORKFLOW, "Deploy to Cloudflare Pages (Agent Keyboard)");
    }
    set({ detail: "turning on sandboxes" });
    // The Sprite: sandbox previews on Pages, the Pages origins allowed to call the bar, and the agent's memory.
    const api = sprites(await mint(open(inst.assertion)));
    const { out } = await api.exec(id, `. ~/ak.env; printf '%s\\n%s' "$SITES" "$EXTRA_ORIGINS"`, { timeoutMs: 60e3 });
    const [sitesJson, had = ""] = out.trim().split("\n");
    const sites = JSON.parse(sitesJson);
    sites[0].branch = live; // the bar commits to the live branch (older sites were staged on ak-staging)
    sites[0].sandbox = { preview: `https://{branch}.${p.subdomain}` };
    const extra = [...new Set([...had.split(",").filter(Boolean), `https://${p.subdomain}`])].join(",");
    const lines = `SITES=${shq(JSON.stringify(sites))}\nEXTRA_ORIGINS=${shq(extra)}\nAK_LIVE_URL=${shq(inst.customDomain?.host ? `https://${inst.customDomain.host}` : `https://${p.subdomain}`)}\nCLOUDFLARE_API_TOKEN=${shq(token)}\nCLOUDFLARE_ACCOUNT_ID=${shq(c.accountId)}\n`;
    const memory = pagesMemory({ sub: p.subdomain, live, domain: inst.customDomain?.host, git: p.git });
    await api.exec(id, [
      `grep -v -e '^SITES=' -e '^EXTRA_ORIGINS=' -e '^AK_LIVE_URL=' -e '^CLOUDFLARE_API_TOKEN=' -e '^CLOUDFLARE_ACCOUNT_ID=' ~/ak.env > ~/ak.env.new`,
      `printf %s ${shq(Buffer.from(lines).toString("base64"))} | base64 -d >> ~/ak.env.new`,
      `chmod 600 ~/ak.env.new && mv ~/ak.env.new ~/ak.env`,
      `mkdir -p ~/.claude && touch ~/.claude/CLAUDE.md && { grep '^<!-- ak-' ~/.claude/CLAUDE.md || true; } > ~/.ak-keep && printf %s ${shq(Buffer.from(memory).toString("base64"))} | base64 -d > ~/.claude/CLAUDE.md && sed 's/^/\\n/' ~/.ak-keep >> ~/.claude/CLAUDE.md`,
      `sprite-env services restart ak`,
    ].join(" && "), { timeoutMs: 120e3 });
    set({ state: "live", detail: "", branch: live, live: `https://${p.subdomain}` });
  } catch (e) {
    console.error("pages", id, e.message);
    const perms = /Resource not accessible by integration/.test(e.message);
    const permsUrl = perms ? await installationPage(ghToken, load().find((x) => x.id === id)?.repo.split("/")[0] ?? "").catch(() => null) : null;
    // Pages failed, but the agent still gets the owner's Cloudflare token (DNS and the rest).
    const inst = load().find((x) => x.id === id);
    if (inst && c) cfOnSprite(inst, c).catch((e) => console.error("cloudflare", id, e.message));
    set({ state: "error", detail: "", permsUrl, error: perms ? "Agent Keyboard needs new GitHub permissions (secrets, variables, workflows). Accept them on GitHub, then try again." : e.message });
  }
}
/** The owner's Cloudflare token on a Sprite (and a line in the agent's memory unless it already knows), then restart the bar. */
async function cfOnSprite(inst, c) {
  const lines = `CLOUDFLARE_API_TOKEN=${shq(open(c.token))}\nCLOUDFLARE_ACCOUNT_ID=${shq(c.accountId)}\n`;
  await sprites(await mint(open(inst.assertion))).exec(inst.id, [
    `{ grep -v -e '^CLOUDFLARE_API_TOKEN=' -e '^CLOUDFLARE_ACCOUNT_ID=' ~/ak.env || true; } > ~/ak.env.new`,
    `printf %s ${shq(Buffer.from(lines).toString("base64"))} | base64 -d >> ~/ak.env.new`,
    `chmod 600 ~/ak.env.new && mv ~/ak.env.new ~/ak.env`,
    `mkdir -p ~/.claude && touch ~/.claude/CLAUDE.md && { grep -q CLOUDFLARE_API_TOKEN ~/.claude/CLAUDE.md || printf '\n%s\n' ${shq(CF_MEMORY)} >> ~/.claude/CLAUDE.md; }`,
    `sprite-env services restart ak`,
  ].join(" && "), { timeoutMs: 120e3 });
}
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

// ---- custom domain (spec #13 M4): attach to Pages, point DNS when the zone is on Cloudflare, else show what to add ----
const HOST = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
async function checkDomain(id, c) {
  const inst = load().find((x) => x.id === id);
  const d = inst?.customDomain;
  if (!d) return;
  const token = open(c.token), { project, sub } = inst.pages;
  const next = { ...d, checkedAt: Date.now(), error: null };
  try {
    const z = await findZone(token, c.accountId, d.host);
    next.zone = z && { status: z.status, ns: z.name_servers ?? [] };
    if (z && !d.dns) { await pointDns(token, z.id, d.host, sub); next.dns = true; }
    if (!z) [next.apex, next.now] = await Promise.all([isApex(d.host), cnameOf(d.host)]);
    const pd = await pagesDomain(token, c.accountId, project, d.host);
    next.status = pd.status === "active" ? "active" : "pending";
  } catch (e) {
    console.error("domain", id, e.message);
    next.error = e.message;
  }
  const cur = load().find((x) => x.id === id);
  if (cur?.customDomain?.host !== d.host) return;
  upsert({ ...cur, customDomain: next });
  // Email was on before the domain changed: set it up again on the new one.
  if (next.status === "active" && d.status !== "active" && cur.mailWanted && !cur.mail && resendKey(cur.email)) {
    upsert({ ...load().find((x) => x.id === id), mailWanted: false, mail: { status: "setting up", detail: "starting" } });
    setupEmail(id);
  }
}
/** Attach `host` to the site's Pages project, then point or explain its DNS (dashboard "Add domain", and the domain typed at setup). */
async function addDomain(inst, c, host) {
  await addPagesDomain(open(c.token), c.accountId, inst.pages.project, host);
  upsert({ ...load().find((x) => x.id === inst.id), customDomain: { host, status: "pending" } });
  await syncDomain(inst.id, c, `https://${host}`);
  await checkDomain(inst.id, c);
}
/** After a custom domain change: let the bar on `origin` call the Sprite (CORS, EXTRA_ORIGINS), and
 *  rewrite the agent's memory so it knows the site's address and has the Cloudflare token. */
async function syncDomain(id, c, origin) {
  const inst = load().find((x) => x.id === id);
  const api = sprites(await mint(open(inst.assertion)));
  const { out } = await api.exec(id, `. ~/ak.env; printf '%s' "$EXTRA_ORIGINS"`, { timeoutMs: 60e3 });
  const had = out.trim().split(",").filter(Boolean);
  const lines = `EXTRA_ORIGINS=${shq([...new Set([...had, ...(origin ? [origin] : [])])].join(","))}\nAK_LIVE_URL=${shq(liveUrl(inst))}\nCLOUDFLARE_API_TOKEN=${shq(open(c.token))}\nCLOUDFLARE_ACCOUNT_ID=${shq(c.accountId)}\n`;
  const memory = pagesMemory({ sub: inst.pages.sub, live: inst.pages.branch ?? "main", domain: inst.customDomain?.host, git: inst.pages.git });
  await api.exec(id, [
    `grep -v -e '^EXTRA_ORIGINS=' -e '^AK_LIVE_URL=' -e '^CLOUDFLARE_API_TOKEN=' -e '^CLOUDFLARE_ACCOUNT_ID=' ~/ak.env > ~/ak.env.new`,
    `printf %s ${shq(Buffer.from(lines).toString("base64"))} | base64 -d >> ~/ak.env.new`,
    `chmod 600 ~/ak.env.new && mv ~/ak.env.new ~/ak.env`,
    `mkdir -p ~/.claude && touch ~/.claude/CLAUDE.md && { grep '^<!-- ak-' ~/.claude/CLAUDE.md || true; } > ~/.ak-keep && printf %s ${shq(Buffer.from(memory).toString("base64"))} | base64 -d > ~/.claude/CLAUDE.md && sed 's/^/\\n/' ~/.ak-keep >> ~/.claude/CLAUDE.md`,
    `sprite-env services restart ak`,
  ].join(" && "), { timeoutMs: 120e3 });
}

// ---- dashboard actions ----
const INSTALL = `curl -fsSL https://raw.githubusercontent.com/vibhasjain/agent-keyboard/${REF}/server/sprite-install.sh -o ~/sprite-install.sh && AK_REF=${REF} bash ~/sprite-install.sh`;
// The version a Sprite runs = the last commits touching server/ and widget/ at REF (site/ changes don't count).
let latestCache = { at: 0, v: null };
async function latest() {
  if (Date.now() - latestCache.at < 600e3) return latestCache.v;
  const shas = await Promise.all(["server", "widget"].map(async (path) => {
    const r = await fetch(`https://api.github.com/repos/vibhasjain/agent-keyboard/commits?sha=${REF}&path=${path}&per_page=1`, { headers: { "User-Agent": "agent-keyboard-cloud" } });
    if (!r.ok) throw new Error(`github ${r.status}`);
    return (await r.json())[0].sha.slice(0, 7);
  }));
  latestCache = { at: Date.now(), v: shas.join("+") };
  return latestCache.v;
}
// Spec 23: each Sprite holds AK_FEEDBACK_KEY so its agent can send us bug reports; we keep only the hash.
// A Sprite without one gets it on its next (re)install: `cmd` writes it into ~/ak.env before INSTALL restarts the bar.
const sha = (k) => createHash("sha256").update(k).digest("hex");
function feedbackKey(inst) {
  if (inst.feedback) return { cmd: "", hash: inst.feedback };
  const k = randomBytes(24).toString("hex");
  return { cmd: `{ grep -v '^AK_FEEDBACK_KEY=' ~/ak.env || true; } > ~/ak.env.new && echo AK_FEEDBACK_KEY=${k} >> ~/ak.env.new && chmod 600 ~/ak.env.new && mv ~/ak.env.new ~/ak.env && `, hash: sha(k) };
}
const feedbackCounts = new Map(); // instance → { day, n }
async function feedback(req, res) {
  const inst = load().find((i) => i.feedback && i.feedback === sha(String(req.headers["x-ak-feedback"] ?? "")));
  if (!inst) return send(res, 401, { error: "unknown instance" });
  let raw = "";
  for await (const c of req) if ((raw += c).length > 25e3) return send(res, 413, { error: "too large" });
  let f;
  try { f = JSON.parse(raw); } catch { return send(res, 400, { error: "JSON body required" }); }
  const str = (v, n) => (typeof v === "string" ? v : "").slice(0, n);
  if (!str(f.title, 1).trim() || !str(f.body, 1).trim()) return send(res, 400, { error: "title and body required" });
  const day = new Date().toISOString().slice(0, 10), c = feedbackCounts.get(inst.id);
  const n = c?.day === day ? c.n + 1 : 1;
  if (n > 20) return send(res, 429, { error: "20 reports a day per site; try again tomorrow" });
  feedbackCounts.set(inst.id, { day, n });
  const report = { id: `fb_${randomBytes(6).toString("hex")}`, instance: inst.id, site: str(f.site, 100) || inst.siteId, owner: inst.email, at: new Date().toISOString(), title: str(f.title, 120), body: str(f.body, 20e3), page: str(f.page, 300), sender: str(f.sender, 200) };
  appendFileSync(`${DATA}/feedback.jsonl`, JSON.stringify(report) + "\n", { mode: 0o600 });
  const r = await fetch(env.FEEDBACK_INBOX_URL ?? "https://agent-keyboard.fly.dev/sites/halo/feedback-inbox", {
    method: "POST", headers: { "Content-Type": "application/json", "x-ak-feedback": env.FEEDBACK_INBOX_SECRET ?? "" }, body: JSON.stringify(report), signal: AbortSignal.timeout(20e3),
  }).catch((e) => ({ ok: false, status: e.message }));
  if (!r.ok) console.error("feedback inbox", report.id, r.status); // kept in feedback.jsonl either way
  send(res, 200, { ok: true, id: report.id });
}
// Reply loop (spec 23): halo tells us what happened to a report; we post it into the reporting site's chat.
async function feedbackReply(req, res) {
  const want = Buffer.from(env.FEEDBACK_INBOX_SECRET ?? ""), got = Buffer.from(String(req.headers["x-ak-feedback"] ?? ""));
  if (!want.length || got.length !== want.length || !timingSafeEqual(got, want)) return send(res, 401, { error: "unauthorized" });
  let raw = "";
  for await (const c of req) if ((raw += c).length > 10e3) return send(res, 413, { error: "too large" });
  let f;
  try { f = JSON.parse(raw); } catch { return send(res, 400, { error: "JSON body required" }); }
  const report = existsSync(`${DATA}/feedback.jsonl`) && readFileSync(`${DATA}/feedback.jsonl`, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).find((r) => r.id === f.id);
  const inst = report && load().find((i) => i.id === report.instance);
  if (!inst || typeof f.text !== "string" || !f.text.trim()) return send(res, 404, { error: "unknown report" });
  // Say whether this site already runs the fix, so its agent doesn't check too early.
  latestCache.at = 0;
  const version = await latest().catch(() => null);
  const when = !version || inst.version === version ? "" : inst.autoUpdate === false
    ? "\n\n(Your site isn't on this version yet and auto-update is off: update it from the dashboard to get the fix.)"
    : "\n\n(Your site isn't on this version yet: auto-update installs it within the hour.)";
  // Sent as a message, not a note, so the site's agent wakes up and answers. The stream is cut after 20 s (curl exit 28); the job keeps running.
  const payload = Buffer.from(JSON.stringify({ text: f.text.slice(0, 5000) + when, page: report.page || "/", sender: "Agent Keyboard" })).toString("base64");
  const api = sprites(await mint(open(inst.assertion)));
  const { out } = await api.exec(inst.id, `. ~/ak.env; printf %s ${shq(payload)} | base64 -d | curl -sS -N --max-time 20 -o /dev/null -X POST "http://127.0.0.1:$PORT/sites/${inst.siteId}/messages" -H "x-ak-internal: $AK_INTERNAL_SECRET" -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}'; true`, { timeoutMs: 60e3 });
  const code = Number(out.trim().split("\n").pop());
  appendFileSync(`${DATA}/feedback.jsonl`, JSON.stringify({ reply: f.id, at: new Date().toISOString(), text: f.text.slice(0, 5000), code }) + "\n", { mode: 0o600 });
  send(res, code === 200 ? 200 : 502, code === 200 ? { ok: true } : { error: `the site answered ${code}` });
}
// Spec 30: a sleeping Sprite's cron timer sleeps too. Each Sprite reports when its next slot is due
// (every few minutes while awake); at that time we wake it with an exec that stays open past the bar's
// boot grace and first tick (7 min), then while a job runs (up to 1 h), so the Sprite stays up for the run.
async function wakeAt(req, res) {
  const inst = load().find((i) => i.feedback && i.feedback === sha(String(req.headers["x-ak-feedback"] ?? "")));
  if (!inst) return send(res, 401, { error: "unknown instance" });
  let raw = "";
  for await (const c of req) if ((raw += c).length > 1e3) return send(res, 413, { error: "too large" });
  let f;
  try { f = JSON.parse(raw); } catch { return send(res, 400, { error: "JSON body required" }); }
  const at = f?.at === null ? null : Date.parse(f?.at);
  if (at !== null && !Number.isFinite(at)) return send(res, 400, { error: "at must be an ISO time or null" });
  const iso = at === null ? undefined : new Date(at).toISOString();
  if (inst.wakeAt !== iso) upsert({ ...inst, wakeAt: iso });
  send(res, 200, { ok: true });
}
const WAKE = `sleep 420; for i in $(seq 120); do cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' ' | grep -q 'output-forma[t] stream-json' || break; sleep 30; done; true`;
const waking = new Set();
setInterval(() => {
  for (const inst of load().filter((i) => i.wakeAt && Date.parse(i.wakeAt) <= Date.now() && !waking.has(i.id))) {
    waking.add(inst.id);
    upsert({ ...inst, wakeAt: undefined }); // once awake it reports its next slot
    console.log("cron wake", inst.id);
    (async () => sprites(await mint(open(inst.assertion))).exec(inst.id, WAKE, { timeoutMs: 75 * 60e3 }))()
      .catch((e) => console.error("cron wake", inst.id, e.message))
      .finally(() => waking.delete(inst.id));
  }
}, 60e3).unref();
// Auto-update (on unless the owner turned it off): hourly, each Sprite behind the latest version reinstalls,
// skipping any that is running a job (a Claude CLI turn) so nothing is cut off; it tries again in 5 minutes.
async function autoUpdate() {
  const version = await latest();
  let busy = false;
  for (const inst of load().filter((i) => i.autoUpdate !== false && i.version !== version)) {
    try {
      const fk = feedbackKey(inst);
      const { out } = await sprites(await mint(open(inst.assertion))).exec(inst.id, `if cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' ' | grep -q 'output-forma[t] stream-json'; then echo AK_BUSY; else ${fk.cmd}${liveUrlCmd(inst)}${INSTALL}; fi`);
      if (out.includes("AK_BUSY")) { busy = true; console.log("autoupdate", inst.id, "busy, retrying in 5 min"); continue; }
      const cur = load().find((i) => i.id === inst.id);
      if (cur) upsert({ ...cur, ref: REF, version, feedback: fk.hash });
      console.log("autoupdate", inst.id, version);
    } catch (e) { console.error("autoupdate", inst.id, e.message); }
  }
  if (busy) setTimeout(tick, 300e3).unref(); // a busy Sprite gets another try soon, not at the next hourly pass
}
let updating = null; // one pass at a time (the hourly timer and a release ping can coincide)
// A failed pass (e.g. GitHub 504 on the version lookup) retries in 5 minutes, not at the next hourly pass.
const tick = () => (updating ??= autoUpdate().catch((e) => { console.error("autoupdate", e.message); setTimeout(tick, 300e3).unref(); }).finally(() => { updating = null; }));
setTimeout(tick, 60e3).unref(); // also right after a deploy, so frequent deploys never starve it
setInterval(tick, 3600e3).unref();

async function act(inst, action, s, b) {
  const creds = await mint(open(inst.assertion));
  const api = sprites(creds);
  if (action === "restart") await api.exec(inst.id, "sprite-env services restart ak", { timeoutMs: 60e3 });
  else if (action === "update") {
    const version = await latest().catch(() => null), fk = feedbackKey(inst);
    const { out } = await api.exec(inst.id, fk.cmd + liveUrlCmd(inst) + INSTALL);
    if (out.includes("AK_BUSY")) throw Object.assign(new Error("Its agent is still working, so we didn't restart it. Try again when it's done."), { code: 409 });
    upsert({ ...(load().find((i) => i.id === inst.id) ?? inst), ref: REF, version, feedback: fk.hash });
  } else if (action === "delete") {
    // What we added outside the Sprite goes too (best effort: the site is deleted either way; misses come back as warnings).
    const warnings = [], c = cfs.get(inst.email), pg = inst.pages;
    if (pg?.project && !pg.git) {
      await fresh(s.login);
      const gu = ghUser(s.login);
      await (gu ? removeDeploySetup(gu.token, inst.repo, WORKFLOW_PATH) : Promise.reject(new Error("signed out"))).catch((e) => { console.error("delete repo", inst.id, e.message); warnings.push(`We couldn't remove the Cloudflare deploy from ${inst.repo}. Delete ${WORKFLOW_PATH}, the CLOUDFLARE_API_TOKEN secret and the CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_PAGES_PROJECT variables there yourself.`); });
    }
    const rk = resendKey(inst.email);
    if (inst.mail?.keyId) await (rk ? deleteKey(rk, inst.mail.keyId) : Promise.reject(new Error("no key"))).catch(() => warnings.push("We couldn't delete the site's sending key on Resend. Delete it there yourself."));
    if (b?.offline === true && pg?.created) await (c ? deleteProject(open(c.token), c.accountId, pg.project) : Promise.reject(new Error("no token"))).catch((e) => { console.error("delete pages", inst.id, e.message); warnings.push(`We couldn't delete the Cloudflare Pages project ${pg.project}. Delete it there yourself.`); });
    await api.remove(inst.id).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
    // The Claude connector is shared by the user's sites: it stays while the account or another site uses it.
    const shared = (c) => c === inst.connection && (c === accts.get(inst.email)?.claude || load().some((o) => o.id !== inst.id && o.connection === c));
    for (const c of [inst.connection, inst.mcp?.connection].filter((c) => c && !shared(c))) await api.removeConnection(c).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
    mcpServer.revoke(inst.id);
    save(load().filter((i) => i.id !== inst.id));
    return warnings;
  }
}

// The page the bar lives on: the custom domain or Pages, the Sprite, or the owner's own host.
function siteUrl(inst) {
  const pg = inst.pages?.state === "live" && inst.pages;
  return pg ? (inst.customDomain?.status === "active" ? `https://${inst.customDomain.host}` : pg.live) : inst.starter ? inst.url : `https://${inst.domain}`;
}
// The production address for the Sprite's AK_LIVE_URL ("Back to live", MCP sign-in return): the custom domain once added.
const liveUrl = (inst) => (inst.customDomain?.host ? `https://${inst.customDomain.host}` : siteUrl(inst));
const liveUrlCmd = (inst) => `{ grep -v '^AK_LIVE_URL=' ~/ak.env || true; } > ~/ak.env.new && echo AK_LIVE_URL=${shq(liveUrl(inst))} >> ~/ak.env.new && chmod 600 ~/ak.env.new && mv ~/ak.env.new ~/ak.env && `;
/** The site, already signed in to the bar as `email`: a single-use magic-link token the widget redeems from #ak_handoff=. */
async function handoff(inst, email) {
  const site = siteUrl(inst), token = await linkToken(email);
  return token ? `${site}/#ak_handoff=${encodeURIComponent(token)}` : site;
}
async function linkToken(email) {
  const r = await fetch(`${supabase.url}/auth/v1/admin/generate_link`, {
    method: "POST",
    headers: { apikey: supabase.serviceKey, Authorization: `Bearer ${supabase.serviceKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({ type: "magiclink", email }),
  }).catch(() => null);
  const d = (await r?.json().catch(() => null)) ?? {};
  return d.hashed_token ?? d.properties?.hashed_token;
}
// A Sprite's bar moving to a sandbox preview (POST /auth/handoff there): Sprites don't hold the service key, so they ask us.
// The caller's own bar session (verified with Supabase) gets a magic-link token for that same email only; the Sprite's key shows it's ours.
async function sandboxHandoff(req, res) {
  if (!load().some((i) => i.feedback && i.feedback === sha(String(req.headers["x-ak-feedback"] ?? "")))) return send(res, 401, { error: "unknown instance" });
  const u = await fetch(`${supabase.url}/auth/v1/user`, { headers: { apikey: supabase.anonKey, Authorization: String(req.headers.authorization ?? "") } }).catch(() => null);
  const email = u?.ok ? (await u.json().catch(() => null))?.email : null;
  if (!email) return send(res, 401, { error: "not signed in" });
  const token = await linkToken(email);
  return token ? send(res, 200, { token_hash: token }) : send(res, 502, { error: "couldn't mint a handoff token" });
}
// ---- spec 19: bring an older bar's notes, memory, settings and skills over ----
/** Swap the older bar for this one, once its notes came over or the user started fresh. Returns the page changed, or null
 *  (GitHub sign-in expired, or it failed: the dashboard then offers "Add the tag for me"). */
async function swapBar(id) {
  const inst = load().find((i) => i.id === id);
  if (!inst || inst.tagPath || inst.starter) return null;
  await fresh(inst.login);
  const gu = ghUser(inst.login);
  if (!gu) return null;
  try {
    const { path } = await addTag(gu.token, inst.repo, inst.tag);
    upsert({ ...load().find((i) => i.id === id), tagPath: path });
    return path;
  } catch (e) { console.error("swap bar", id, e.message); return null; }
}
// The Sprite's own server pulls the bundle from the old instance (POST /sites/:id/import, internal secret, loopback).
async function runImport(inst, auth) {
  const cur = () => load().find((x) => x.id === inst.id) ?? inst;
  if (cur().migrate?.state === "running") return { error: "Already bringing them over" };
  upsert({ ...cur(), migrate: { state: "running" } });
  try {
    const api = sprites(await mint(open(inst.assertion)));
    const payload = Buffer.from(JSON.stringify({ origin: inst.previous.origin, site: inst.previous.siteId, ...auth })).toString("base64");
    const { out } = await api.exec(inst.id, `. ~/ak.env; printf %s ${shq(payload)} | base64 -d | curl -sS -X POST "http://127.0.0.1:$PORT/sites/${inst.siteId}/import" -H "x-ak-internal: $AK_INTERNAL_SECRET" -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}'`, { timeoutMs: 600e3 });
    const lines = out.trim().split("\n"), code = Number(lines.pop());
    const r = JSON.parse(lines.join("\n") || "{}");
    if (code !== 200) throw new Error(r.error ?? `import answered ${code}`);
    r.applied = await applyMoved(api, inst.id, r).catch((e) => (console.error("import apply", inst.id, e.message), null));
    const swapped = await swapBar(inst.id);
    const report = importReport(r, inst.previous.origin) + (swapped ? " The bar on your site now points here; your host redeploys in a minute." : "");
    upsert({ ...cur(), migrate: { state: "done", result: r, report, at: new Date().toISOString() } });
    return { ...r, report };
  } catch (e) {
    console.error("import", inst.id, e.message);
    upsert({ ...cur(), migrate: { state: "error", error: e.message } });
    return { error: e.message };
  }
}
/** The old site's origins (CORS) and sandbox preview pattern, onto the Sprite: origins are added, a preview
 *  only when it has none yet (Connect Cloudflare sets its own later). Returns what it applied. */
async function applyMoved(api, id, r) {
  const origins = (r.origins ?? []).filter((o) => /^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(o));
  if (!origins.length && !r.sandboxPreview) return null;
  const { out } = await api.exec(id, `. ~/ak.env; printf '%s\\n%s' "$SITES" "$EXTRA_ORIGINS"`, { timeoutMs: 60e3 });
  const [sitesJson, had = ""] = out.trim().split("\n");
  const sites = JSON.parse(sitesJson), was = had.split(",").filter(Boolean);
  const preview = !sites[0].sandbox && r.sandboxPreview ? r.sandboxPreview : null;
  if (preview) sites[0].sandbox = { preview };
  const added = origins.filter((o) => !was.includes(o));
  if (!added.length && !preview) return null;
  const lines = `SITES=${shq(JSON.stringify(sites))}\nEXTRA_ORIGINS=${shq([...was, ...added].join(","))}\n`;
  await api.exec(id, [
    `grep -v -e '^SITES=' -e '^EXTRA_ORIGINS=' ~/ak.env > ~/ak.env.new`,
    `printf %s ${shq(Buffer.from(lines).toString("base64"))} | base64 -d >> ~/ak.env.new`,
    `chmod 600 ~/ak.env.new && mv ~/ak.env.new ~/ak.env`,
    `sprite-env services restart ak`,
  ].join(" && "), { timeoutMs: 120e3 });
  return { origins: added, preview };
}
/** What came over, in a sentence (the popup, the dashboard and the MCP say the same). */
function importReport(r, origin) {
  const host = new URL(origin).host;
  if (r.error) return r.error;
  const what = r.notesOnly ? `${r.notes} notes (memory and settings need ${host} updated first)` : `${r.notes} notes, ${r.memories} memories, settings${r.env?.length ? `, keys (${r.env.join(", ")})` : ""}${r.files ? `, ${r.files} working files` : ""}${r.skills?.length ? `, ${r.skills.length} skill${r.skills.length > 1 ? "s" : ""}` : ""}${r.sandboxes?.length ? ` and ${r.sandboxes.length} open sandboxes` : ""}`;
  const a = r.applied;
  return `Brought over ${what} from ${host}.` +
    (a?.origins?.length ? ` The bar now also works on ${a.origins.map((o) => o.replace(/^https:\/\//, "")).join(", ")}.` : "") +
    (a?.preview ? ` Sandboxes preview at ${a.preview}.` : "") +
    (r.envNames?.length ? ` Paste these values again by asking the bar: ${r.envNames.join(", ")}.` : "");
}
const page = (title, inner) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><link rel="stylesheet" href="/cloud/cloud.css"></head><body><div class="wrap"><main class="card">${inner}</main></div></body></html>`;
const escH = (v) => String(v).replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const importDone = (r) => page("Agent Keyboard", `<p${r.error ? ' class="err"' : ""}>${escH(r.error ?? r.report)}</p><p class="small">You can close this window. The dashboard shows what came over.</p><script>setTimeout(() => window.opener && window.close(), 4000)</script>`);
function oldSignIn(inst, sb, anon) {
  const host = new URL(inst.previous.origin).host, js = (v) => JSON.stringify(v).replace(/</g, "\\u003c");
  return page("Bring your notes over", `<h2>Sign in to ${escH(host)}</h2>
<p class="small">That Agent Keyboard is older and can only send its notes. Sign in with the email and password you use on its bar. Your password goes to it, not to us.</p>
<form id="f"><label for="em">Email</label><input id="em" type="email" autocomplete="username" required><label for="pw">Password</label><input id="pw" type="password" autocomplete="current-password" required><div class="row"><button class="btn">Bring the notes over</button></div></form><p id="msg" role="alert"></p>
<script>
document.getElementById("f").onsubmit = async (e) => {
  e.preventDefault();
  const b = e.target.querySelector("button"), msg = (t, err) => { const m = document.getElementById("msg"); m.textContent = t; m.className = err ? "err" : ""; };
  b.disabled = true; msg("Signing in…");
  try {
    const s = await fetch(${js(sb)} + "/auth/v1/token?grant_type=password", { method: "POST", headers: { apikey: ${js(anon)}, "Content-Type": "application/json" }, body: JSON.stringify({ email: document.getElementById("em").value.trim(), password: document.getElementById("pw").value }) }).then((r) => r.json());
    if (!s.access_token) throw new Error(s.error_description || s.msg || "Wrong email or password.");
    msg("Bringing the notes over…");
    const r = await fetch("/cloud/instances/${inst.id}/import", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ bearer: s.access_token }) }).then((r) => r.json());
    if (r.error) throw new Error(r.error);
    msg(r.report + " You can close this window."); setTimeout(() => window.opener && window.close(), 3000);
  } catch (err) { msg(err.message, true); b.disabled = false; }
};
</script>`);
}

// Spec #16: "Allow this agent to talk with your other sites' agents". A grant in a Custom API connector for BASE (this Sprite only):
// the Sprite's egress adds it, so the token never reaches the Sprite. ~/ak-mcp.json points Claude Code at the
// gateway; the Sprite server passes it only to owners' turns. A marked line in ~/.claude/CLAUDE.md says what it's for.
const MCP_NOTE = "<!-- ak-mcp -->";
async function siteMcp(inst, talk, manage) {
  const on = talk || manage;
  const api = sprites(await mint(open(inst.assertion)));
  if (inst.mcp?.connection) await api.removeConnection(inst.mcp.connection).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
  mcpServer.revoke(inst.id);
  let mcp = null;
  if (on) {
    const conn = await api.createConnection({ name: `ak-mcp-${inst.id}`, base_api_url: BASE, access_token: mcpServer.grant(inst, talk, manage), auth_method: "header", auth_header_prefix: "Bearer" });
    await api.setPolicy(conn.id, inst.id);
    mcp = { connection: conn.id, talk: !!talk, manage: !!manage };
  }
  upsert({ ...(load().find((i) => i.id === inst.id) ?? inst), mcp });
  const cfg = JSON.stringify({ mcpServers: { "agent-keyboard": { type: "http", url: `https://api.sprites.dev/v1/gateway/custom_api/${mcp?.connection}/mcp` } } });
  const note = `${MCP_NOTE} You have the agent-keyboard MCP tools when the site's owner sends a message (not for teammates): use them ${[talk && "to read the owner's other Agent Keyboard sites' conversations and to ask those sites' agents for changes (send_message)", manage && "to manage the owner's sites, this one included (restart, update, delete, domains, teammates; confirm destructive steps first)"].filter(Boolean).join(", and ")}. Use only these injected tools: never add another MCP server, run an OAuth flow, or send anyone an Agent Keyboard sign-in link.`;
  await api.exec(inst.id, [
    `mkdir -p ~/.claude && touch ~/.claude/CLAUDE.md && sed -i '/${MCP_NOTE}/d' ~/.claude/CLAUDE.md`,
    on ? `printf '%s\n' ${shq(cfg)} > ~/ak-mcp.json && printf '\n%s\n' ${shq(note)} >> ~/.claude/CLAUDE.md` : "rm -f ~/ak-mcp.json",
  ].join(" && "), { timeoutMs: 60e3 });
}
// ---- email from the site's own domain (spec #17) ----
// With the user's Resend key (connected once, like Cloudflare): the domain in Resend (the Cloudflare zone's root, e.g.
// example.com), its DNS records in that zone, and a sending-only key for that one domain, which goes on the Sprite.
const EMAIL_NOTE = "<!-- ak-email -->";
const setMail = (id, patch) => { const cur = load().find((x) => x.id === id); if (cur?.mail) upsert({ ...cur, mail: { ...cur.mail, ...patch } }); };
async function setupEmail(id) {
  try {
    const inst = load().find((x) => x.id === id), c = cfs.get(inst.email), token = c && open(c.token), key = resendKey(inst.email);
    if (!c) throw new Error("Connect Cloudflare first");
    if (!key) throw new Error("Connect Resend first");
    const zone = await findZone(token, c.accountId, inst.customDomain.host);
    const domain = zone?.name ?? inst.customDomain.host.replace(/^www\./, "");
    setMail(id, { domain, detail: "adding the domain to Resend" });
    const d = await ensureDomain(key, domain);
    // In Cloudflare we write full names; elsewhere the user gets Resend's own (relative) names, as on resend.com.
    const records = (d.records ?? []).map((r) => ({ type: r.type, name: zone ? fqdn(r.name, domain) : r.name, content: r.value, ...(r.priority != null ? { priority: r.priority } : {}) }));
    if (zone) { setMail(id, { detail: "adding its DNS records to Cloudflare" }); await addRecords(token, zone.id, records); }
    setMail(id, { domainId: d.id, from: `notify@${domain}`, records: zone ? null : records, since: Date.now() });
    if (d.status === "verified") return await installEmail(id);
    await verifyDomain(key, d.id).catch(() => {});
    setMail(id, { status: "verifying", detail: "" });
    watchEmail(id);
  } catch (e) {
    console.error("email", id, e.message);
    setMail(id, { status: "error", detail: "", error: e.message });
  }
}
/** Once the domain is verified: a sending key on the Sprite. Not before, so the bar never offers email that Resend would refuse. */
async function installEmail(id) {
  const inst = load().find((x) => x.id === id), key = resendKey(inst.email);
  if (inst.mail.keyId) await deleteKey(key, inst.mail.keyId).catch(() => {});
  const k = await sendingKey(key, inst.mail.domainId, `Agent Keyboard (${inst.siteId})`);
  setMail(id, { keyId: k.id, detail: "installing it on your Sprite" });
  await emailOnSprite(inst, { token: k.token, domain: inst.mail.domain });
  setMail(id, { status: "active", detail: "", records: null });
}
/** Poll Resend until the domain verifies (every 30 s, asking it to re-check every 5 min); Resend gives up after 72 h. Resumes at boot. */
async function watchEmail(id) {
  for (let t = 1; ; t++) {
    await new Promise((r) => setTimeout(r, 30e3));
    const i = load().find((x) => x.id === id), key = i && resendKey(i.email);
    if (i?.mail?.status !== "verifying" || !key) return;
    const now = (await getDomain(key, i.mail.domainId).catch(() => null))?.status;
    if (now === "verified") return installEmail(id).catch((e) => setMail(id, { status: "error", detail: "", error: e.message }));
    if (now === "failed" || Date.now() - (i.mail.since ?? 0) > 72 * 3600e3) return setMail(id, { status: "error", error: `Resend couldn't verify ${i.mail.domain}. Check its DNS records, then set up email again.` });
    if (t % 10 === 0) await verifyDomain(key, i.mail.domainId).catch(() => {});
  }
}
for (const i of load()) {
  if (i.mail?.status === "verifying") watchEmail(i.id);
  else if (i.mail?.status === "setting up") upsert({ ...i, mail: { ...i.mail, status: "error", detail: "", error: "Setup was interrupted. Try again." } });
}
/** Put the sending key on the Sprite (or take it off: e = null), with a line in the agent's memory, and restart the bar. */
async function emailOnSprite(inst, e) {
  const lines = e ? `RESEND_API_KEY=${shq(e.token)}\nEMAIL_FROM=${shq(`Agent Keyboard <notify@${e.domain}>`)}\n` : "";
  const note = e && `${EMAIL_NOTE} RESEND_API_KEY (in the environment) sends email for this site through Resend's API, only from addresses at ${e.domain} (EMAIL_FROM is the default sender). It can't send from other domains or manage the Resend account.`;
  await sprites(await mint(open(inst.assertion))).exec(inst.id, [
    `{ grep -v -e '^RESEND_API_KEY=' -e '^EMAIL_FROM=' ~/ak.env || true; } > ~/ak.env.new`,
    `printf %s ${shq(Buffer.from(lines).toString("base64"))} | base64 -d >> ~/ak.env.new`,
    `chmod 600 ~/ak.env.new && mv ~/ak.env.new ~/ak.env`,
    `mkdir -p ~/.claude && touch ~/.claude/CLAUDE.md && sed -i '/${EMAIL_NOTE}/d' ~/.claude/CLAUDE.md`,
    ...(note ? [`printf '\n%s\n' ${shq(note)} >> ~/.claude/CLAUDE.md`] : []),
    `sprite-env services restart ak`,
  ].join(" && "), { timeoutMs: 120e3 });
}
/** Stop sending email: the key comes off the Sprite and is deleted on Resend. `wanted`: set it up again on the next domain. */
async function removeEmail(inst, wanted = false) {
  await emailOnSprite(inst, null);
  const key = resendKey(inst.email);
  if (key && inst.mail?.keyId) await deleteKey(key, inst.mail.keyId).catch(() => {});
  upsert({ ...(load().find((x) => x.id === inst.id) ?? inst), mail: null, mailWanted: wanted });
}
/** Add or remove a teammate on the Sprite's bar allow-list (the server rereads it within 10 s). */
async function teamOnSprite(inst, email, add) {
  const js = `const fs=require("fs"),p=(process.env.AGENT_DATA_DIR||"/data")+"/agent-keyboard/allowed-emails.json",e=${JSON.stringify(email)};let l=[];try{l=JSON.parse(fs.readFileSync(p,"utf8"))}catch{}if(!Array.isArray(l))l=[];l=l.filter(x=>(typeof x==="string"?x:x&&x.email||"").toLowerCase()!==e);${add ? "l.push(e);" : ""}fs.mkdirSync(require("path").dirname(p),{recursive:true});fs.writeFileSync(p+".tmp",JSON.stringify(l,null,2));fs.renameSync(p+".tmp",p)`;
  await sprites(await mint(open(inst.assertion))).exec(inst.id, `set -a; . ~/ak.env; set +a; node -e ${shq(js)}`, { timeoutMs: 60e3 });
}
/** A bar sign-in account for a teammate, confirmed, no email sent (their join link signs them in). */
async function barAccount(email) {
  const r = await fetch(`${supabase.url}/auth/v1/admin/users`, {
    method: "POST",
    headers: { apikey: supabase.serviceKey, Authorization: `Bearer ${supabase.serviceKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({ email, email_confirm: true }),
  });
  if (!r.ok && r.status !== 422) throw new Error(`supabase: ${r.status} ${(await r.text()).slice(0, 200)}`);
}

const lastStatus = new Map(); // Sprite id -> its last status from Fly
async function status(inst) {
  const c = inst.customDomain?.status === "pending" && Date.now() - (inst.customDomain.checkedAt ?? 0) > 30e3 && cfs.get(inst.email);
  if (c) { await checkDomain(inst.id, c); inst = load().find((x) => x.id === inst.id) ?? inst; }
  try {
    // Fly's Sprites API sometimes takes 10 s+: don't hold the dashboard for it. Past 2.5 s show the last status seen
    // (or "checking"); the lookup still finishes and is remembered for the next load.
    const get = mint(open(inst.assertion)).then((m) => sprites(m).get(inst.id)).then((s) => (lastStatus.set(inst.id, s.status ?? "unknown"), s.status ?? "unknown"));
    get.catch(() => {});
    const st = await Promise.race([get, new Promise((r) => setTimeout(r, 2500, null))]);
    return { ...pub(inst), status: st ?? lastStatus.get(inst.id) ?? "checking" };
  } catch (e) {
    if (e.status === 401 && !flyDead(inst.email)) mint(open(inst.assertion), true).catch(() => {}); // revoked? re-check with Fly (marks it dead)
    return { ...pub(inst), status: e.status === 401 || e.status === 400 ? "reconnect Fly" : lastStatus.get(inst.id) ?? "checking" }; // a 429 or a timeout isn't the site's fault
  }
}

// ---- http ----
function send(res, code, body, type = "application/json") {
  res.writeHead(code, { "Content-Type": type, "Cache-Control": "no-store" });
  res.end(type === "application/json" ? JSON.stringify(body) : body);
}
const redirect = (res, to) => (res.writeHead(302, { Location: to }), res.end());
async function body(req) {
  if (!/^application\/json/.test(req.headers["content-type"] ?? "")) throw Object.assign(new Error("JSON only"), { code: 415 });
  let s = "";
  for await (const c of req) if ((s += c).length > 1e4) throw Object.assign(new Error("too large"), { code: 413 });
  return s ? JSON.parse(s) : {};
}

const routes = {
  "GET /": (q, req, res) => redirect(res, "/start"),
  // Sign-in redirects happen here, before the page renders, so there's no flash of the wrong page.
  "GET /start": (q, req, res, s) => {
    if (appReady() && !(s && ghUser(s.login))) return redirect(res, "/signin?next=start");
    send(res, 200, readFileSync(new URL("start.html", PAGES)), "text/html; charset=utf-8");
  },
  "GET /dashboard": (q, req, res, s) => {
    if (!s) return redirect(res, "/signin");
    if (!load().some((i) => i.email === s.email)) return redirect(res, "/start");
    send(res, 200, readFileSync(new URL("dashboard.html", PAGES)), "text/html; charset=utf-8");
  },
  "GET /signin": (q, req, res, s) => {
    if (s && ghUser(s.login)) return redirect(res, q.get("next") === "start" ? "/start" : "/dashboard");
    send(res, 200, readFileSync(new URL("signin.html", PAGES)), "text/html; charset=utf-8");
  },
  "GET /anymcp": (q, req, res, s) => {
    res.setHeader("Referrer-Policy", "no-referrer");
    send(res, 200, anymcpPage(s), "text/html; charset=utf-8");
  },
  "POST /cloud/anymcp/enable": async (q, req, res, s, b) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    const conn = claudeOf(s.email);
    if (!/^[\w-]{16,128}$/.test(String(b.code ?? ""))) return send(res, 400, { error: "This link is broken. Start again from the app." });
    if (!flyOf(s.email) || !conn || (conn === "ak" && !PAID)) return send(res, 400, { error: "Connect Fly and Claude on your dashboard first" });
    const r = await anymcpHandoff(s.email, b.code);
    setAnymcp(s.email, [...anymcpOf(s.email).filter((x) => x.sprite !== r.sprite), { ...r, at: new Date().toISOString() }]); // a new code for the same agent replaces its Claude
    send(res, 200, { sprite: r.sprite, app: r.app });
  },
  // The dashboard's list. A Sprite deleted from anymcp's side (or on Fly) drops off here, and its token stops working.
  "GET /cloud/anymcp": async (q, req, res, s) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    const list = anymcpOf(s.email), api = list.length && sprites(await mint(flyOf(s.email)));
    const gone = (await Promise.all(list.map((a) => api.get(a.sprite).then(() => null, (e) => (e.status === 404 ? a.sprite : null))))).filter(Boolean);
    if (gone.length) setAnymcp(s.email, anymcpOf(s.email).filter((x) => !gone.includes(x.sprite)));
    send(res, 200, { agents: list.filter((a) => !gone.includes(a.sprite)).map((a) => ({ sprite: a.sprite, app: a.app, at: a.at, stale: anymcpStale(s.email, a) })) });
  },
  // Spec 35: an anymcp agent fetches the account's current Fly sign-in (Bearer = the fly.key from the handoff) instead of
  // keeping the old one. {dead: <assertion>} reports one Fly rejected; we re-check it with Fly before believing it.
  "POST /cloud/anymcp/fly": async (q, req, res, s, b) => {
    const k = sha(String(req.headers.authorization ?? "").replace(/^Bearer\s+/i, ""));
    const email = [...accts].find(([, a]) => a.anymcp?.some((x) => x.flyKey === k))?.[0];
    if (!email) return send(res, 401, { error: "Unknown anymcp agent" });
    const a = flyOf(email);
    if (b?.dead && b.dead === a && !flyDead(email)) await mint(a, true).catch(() => {}); // a rejection marks it dead (whenDead)
    if (flyDead(email) || !a) return send(res, 409, { error: "reconnect_fly", reconnect: `${BASE}/start?reconnect=fly` });
    send(res, 200, { identity_assertion: a });
  },
  "POST /cloud/anymcp/off": async (q, req, res, s, b) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    if (!anymcpOf(s.email).some((a) => a.sprite === b.sprite)) return send(res, 404, { error: "No such anymcp agent" });
    await sprites(await mint(flyOf(s.email))).remove(b.sprite).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
    setAnymcp(s.email, anymcpOf(s.email).filter((x) => x.sprite !== b.sprite));
    send(res, 200, { ok: true });
  },
  "GET /cloud/cloud.css": (q, req, res) => send(res, 200, readFileSync(new URL("cloud.css", PAGES)), "text/css"),
  "GET /cloud/health": (q, req, res) => send(res, 200, { ok: true, app: appReady() }),

  // One-time: create the GitHub App from our manifest (whoever opens this owns the App).
  "GET /cloud/github/setup": (q, req, res) => {
    if (!env.SETUP_KEY || q.get("key") !== env.SETUP_KEY || appReady()) return send(res, 404, { error: "not found" });
    const m = JSON.stringify(manifest(BASE)).replace(/&/g, "&amp;").replace(/"/g, "&quot;");
    const org = q.get("org");
    const action = org ? `https://github.com/organizations/${encodeURIComponent(org)}/settings/apps/new` : "https://github.com/settings/apps/new";
    send(res, 200, `<form method="post" action="${action}"><input type="hidden" name="manifest" value="${m}"><button>Create the Agent Keyboard GitHub App</button></form><script>document.forms[0].submit()</script>`, "text/html");
  },
  "GET /cloud/github/created": async (q, req, res) => {
    if (appReady()) return send(res, 404, { error: "already set up" });
    const a = await createdFromManifest(q.get("code"), DATA);
    send(res, 200, `GitHub App "${a.slug}" created and saved. <a href="/start">Continue</a>`, "text/html");
  },

  "GET /cloud/github/login": (q, req, res) => {
    if (!appReady()) return send(res, 503, { error: "GitHub App not set up yet" });
    const state = randomBytes(16).toString("hex");
    const n = q.get("next") ?? "";
    states.set(state, n === "dashboard" || n.startsWith("/oauth/authorize?") || n === "/anymcp" ? n : "start");
    redirect(res, authorizeUrl(state));
  },
  // OAuth callback, and the App's post-install redirect (which also carries a code).
  // Accepting new App permissions also lands here (setup_action=update): back to the dashboard, retrying the
  // Pages setups that failed for lack of them.
  "GET /cloud/github/callback": async (q, req, res, s) => {
    const update = q.get("setup_action") === "update";
    const next = update ? "dashboard" : states.get(q.get("state")) ?? "start";
    states.delete(q.get("state"));
    const retry = (email, token) => {
      const c = cfs.get(email);
      if (c) for (const i of load().filter((i) => i.email === email && i.pages?.permsUrl)) {
        upsert({ ...i, pages: { ...i.pages, state: "setting up", detail: "starting", error: null, permsUrl: null } });
        setupPages(i.id, token, c);
      }
    };
    if (!q.get("code")) {
      const gu = update && s && ghUser(s.login);
      if (gu) retry(s.email, gu.token);
      return redirect(res, `/${next}`);
    }
    const u = await signIn(q.get("code"));
    users.set(u.login, { installations: u.installations, ...keep(u) });
    saveUsers();
    setSession(res, { login: u.login, email: u.email });
    if (update) retry(u.email, u.token);
    if (next === "start" && !u.installations.length) {
      const state = randomBytes(16).toString("hex");
      states.set(state, "start");
      return redirect(res, installUrl(state));
    }
    redirect(res, next.startsWith("/") ? next : `/${next}`);
  },
  "POST /cloud/logout": (q, req, res, s) => {
    if (s && users.delete(s.login)) saveUsers();
    res.setHeader("Set-Cookie", `akc=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`);
    send(res, 200, { ok: true });
  },

  // Opened straight on the Fly app (Netlify's proxy buffers streams), so it's authorized by the signed URL from
  // /cloud/me rather than the cookie. Signed out or expired: 204, which tells EventSource not to reconnect.
  "GET /cloud/events": (q, req, res) => {
    const [e64 = "", exp = "0", sig = ""] = (q.get("t") ?? "").split(".");
    const email = Buffer.from(e64, "base64url").toString(), want = mac(`events ${email} ${exp}`);
    const s = email && Number(exp) > Date.now() && sig.length === want.length && timingSafeEqual(Buffer.from(sig), Buffer.from(want)) && { email };
    res.setHeader("Access-Control-Allow-Origin", "*"); // the stream only carries a revision number
    if (!s) return (res.writeHead(204), res.end());
    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Accel-Buffering": "no" });
    res.write(`retry: 3000\ndata: ${revs.get(s.email) ?? BOOT}\n\n`);
    const set = streams.get(s.email) ?? new Set();
    streams.set(s.email, set.add(res));
    const ping = setInterval(() => res.write(": ping\n\n"), 20e3);
    res.on("close", () => { clearInterval(ping); set.delete(res); if (!set.size) streams.delete(s.email); });
  },
  "GET /cloud/me": (q, req, res, s) => {
    if (!s) return send(res, 200, { signedIn: false, app: appReady() });
    const inst = load().find((i) => i.email === s.email);
    send(res, 200, { signedIn: true, login: s.login, email: s.email, github: !!ghUser(s.login), installUrl: appReady() ? installUrl("start") : null, instance: inst && pub(inst), claudeAccount: !!claudeOf(s.email), cloudflare: accountLabel(cfs.get(s.email)?.accountName), resend: resends.get(s.email)?.label ?? null, fly: !!flyOf(s.email) && !flyDead(s.email), flyDead: flyDead(s.email), claudeSignIn: !!claudeOf(s.email), cloudflareTokenUrl: TOKEN_URL, claude: mcpServer.claude(s.login), billing: PAID ? { ours: claudeOf(s.email) === "ak", credit: accts.get(s.email)?.credit ?? 0, month: accts.get(s.email)?.month?.m === new Date().toISOString().slice(0, 7) ? accts.get(s.email).month.spent : 0, free: !accts.get(s.email)?.freeGiven && FREE, topups: TOPUPS } : null, anymcp: anymcpOf(s.email).length > 0, events: eventsUrl(s.email), flow: flowView(flows.get(s.email)) });
  },
  "GET /cloud/repos": async (q, req, res, s) => {
    const u = s && ghUser(s.login);
    if (!u) return send(res, 401, { error: "Sign in with GitHub again" });
    send(res, 200, { repos: await userRepos(u.token, u.installations) });
  },
  "POST /cloud/start": async (q, req, res, s, b) => {
    const u = s && ghUser(s.login);
    if (!u) return send(res, 401, { error: "Sign in with GitHub again" });
    if (!cfs.get(s.email)) return send(res, 400, { error: "Connect Cloudflare first" });
    const f = flows.get(s.email);
    if (f && !["error", "done", "ready"].includes(f.step)) return send(res, 200, flowView(f));
    // A repo by that name already (an earlier try, say): ask whether to use it instead of failing mid-setup. Before the
    // rate limit, so the question doesn't use up a try.
    const mine = b.account !== true && !b.repo && (await userRepos(u.token, u.installations)).find((r) => r.full_name.toLowerCase() === `${s.login}/${slug(String(b.name ?? "my-site"))}`.toLowerCase());
    if (mine) return send(res, 409, { exists: mine.full_name, error: `You already have a repo called ${mine.full_name}.` });
    if (limited(s.email)) return send(res, 429, { error: "Too many attempts. Try again in an hour." });
    let repo = null, domain = null, name = null;
    if (b.account === true) {
      const flow = { email: s.email, login: s.login }; // Fly and Claude only; the site is picked after
      step(flow, "fly", { detail: "registering with Fly" });
      flows.set(s.email, flow);
      runFly(flow);
      return send(res, 200, flowView(flow));
    }
    if (b.repo) {
      if (!(await userRepos(u.token, u.installations)).some((r) => r.full_name === b.repo)) return send(res, 400, { error: "Pick a repo you gave Agent Keyboard access to" });
      repo = b.repo;
      domain = String(b.domain ?? "").trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "").toLowerCase() || null; // none: staged on the Sprite
      if (domain && !/^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?$/.test(domain)) return send(res, 400, { error: "Enter your site's domain, like example.com, or leave it blank" });
    } else {
      name = slug(String(b.name ?? "my-site"));
    }
    const flow = { email: s.email, login: s.login, repo, domain, name, via: b.via === "mcp" ? "mcp" : undefined, sprite: spriteName(slug(repo ? repo.split("/")[1] : name)) };
    if (flow.sprite === LOGIN || flow.sprite.startsWith("ak-anymcp-") || load().some((i) => i.id === flow.sprite)) return send(res, 409, { error: `You already have ${flow.sprite}. Manage it from the dashboard, or pick another repo or name.` });
    step(flow, "fly", { detail: "registering with Fly" });
    flows.set(s.email, flow);
    runFly(flow);
    send(res, 200, flowView(flow));
  },
  "GET /cloud/start": (q, req, res, s) => send(res, 200, (s && flowView(flows.get(s.email))) ?? { step: null }),
  "POST /cloud/start/claude": (q, req, res, s, b) => {
    const f = s && flows.get(s.email);
    if (!f || f.step !== "claude") return send(res, 409, { error: "No Claude sign-in is waiting" });
    if (!/^[\w#.~-]{10,400}$/.test(String(b.code ?? "").trim())) return send(res, 400, { error: "Paste the code Claude showed you" });
    runClaude(f, String(b.code).trim());
    step(f, "connector", { detail: "signing in to Claude" });
    send(res, 200, flowView(f));
  },

  // Spec 27: choose Agent Keyboard's Claude, at setup's Claude step or from the dashboard (every site switches).
  "POST /cloud/claude/ours": async (q, req, res, s) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    if (!PAID) return send(res, 400, { error: "Agent Keyboard's Claude isn't available yet" });
    const f = flows.get(s.email);
    if (f?.step === "claude") {
      useOurs(s.email);
      f.loginUrl = null;
      dropLogin(s.email, f.assertion);
      runSite(f).catch((e) => step(f, "error", { error: e.message }));
      return send(res, 200, flowView(f));
    }
    if (switches.get(s.email)?.step === "switching") return send(res, 409, { error: "Already switching" });
    switches.set(s.email, { step: "switching" });
    oursSwitch(s.email).catch((e) => Object.assign(switches.get(s.email), { step: "error", error: e.message }));
    send(res, 200, switches.get(s.email));
  },
  "POST /cloud/billing/topup": async (q, req, res, s, b) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    if (!PAID || !TOPUPS.includes(b.usd)) return send(res, 400, { error: "Pick a top-up amount" });
    send(res, 200, { url: await checkout(env.STRIPE_SECRET_KEY, s.email, b.usd, `${BASE}/dashboard`) });
  },

  // Connect Cloudflare once (spec #13): verify the pasted token and keep it sealed for this user's instances.
  "POST /cloud/cloudflare": async (q, req, res, s, b) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    const token = String(b.token ?? "").trim();
    if (!/^[\w-]{30,80}$/.test(token)) return send(res, 400, { error: "Paste the token Cloudflare showed you" });
    const a = await verify(token);
    cfs.set(s.email, { token: seal(token), ...a });
    saveCfs();
    notify(s.email);
    const gu = ghUser(s.login);
    // Sites already on Pages get the new token; the rest set up Pages (and get it even if that fails).
    for (const i of load().filter((i) => i.email === s.email && i.pages?.state === "live")) cfOnSprite(i, cfs.get(s.email)).catch((e) => console.error("cloudflare", i.id, e.message));
    if (gu) for (const i of load().filter((i) => i.email === s.email && !["live", "setting up"].includes(i.pages?.state))) {
      upsert({ ...i, pages: { ...i.pages, state: "setting up", detail: "starting", error: null, permsUrl: null } });
      setupPages(i.id, gu.token, cfs.get(s.email));
    }
    send(res, 200, { accountName: a.accountName });
  },

  // Connect Resend once (spec #17): check the pasted key can manage domains, keep it sealed for every site's email.
  "POST /cloud/resend": async (q, req, res, s, b) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    const key = String(b.key ?? "").trim();
    if (!/^re_[\w-]{10,}$/.test(key)) return send(res, 400, { error: "Paste the API key Resend showed you (it starts with re_)" });
    await checkKey(key);
    resends.set(s.email, { key: seal(key), label: `key …${key.slice(-4)}` });
    saveResends();
    notify(s.email);
    send(res, 200, { ok: true });
  },

  // Disconnect: forget our sealed copy. Copies already handed out (repo secrets, each site's own key) stay until revoked at the source.
  "POST /cloud/cloudflare/remove": (q, req, res, s) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    if (cfs.delete(s.email)) saveCfs();
    notify(s.email);
    send(res, 200, { ok: true });
  },
  "POST /cloud/resend/remove": (q, req, res, s) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    if (resends.delete(s.email)) saveResends();
    notify(s.email);
    send(res, 200, { ok: true });
  },

  // Delete my account, once every site is deleted: the shared Claude connector, then every credential and record we keep for this user.
  "POST /cloud/account/delete": async (q, req, res, s) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    if (load().some((i) => i.email === s.email)) return send(res, 400, { error: "Delete your sites first" });
    if (anymcpOf(s.email).length) return send(res, 400, { error: "Turn off your anymcp agents first" });
    if (["install", "connector"].includes(flows.get(s.email)?.step)) return send(res, 409, { error: "A site is being set up. Let it finish and delete it first" });
    const a = accts.get(s.email);
    let warning = null;
    if (a?.claude && a.assertion) await mint(a.assertion).then((c) => sprites(c).removeConnection(a.claude)).catch((e) => { if (e.status !== 404) warning = "We couldn't remove the Agent Keyboard Claude connector from your Fly account. Delete it there yourself."; });
    flows.delete(s.email);
    if (accts.delete(s.email)) writeFileSync(ACCT, seal(JSON.stringify(Object.fromEntries(accts))), { mode: 0o600 });
    if (cfs.delete(s.email)) saveCfs();
    if (resends.delete(s.email)) saveResends();
    if (users.delete(s.login)) saveUsers();
    mcpServer.forget(s.login, s.email);
    res.setHeader("Set-Cookie", `akc=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`);
    send(res, 200, { ok: true, warning });
  },

  "GET /cloud/claude/switch": (q, req, res, s) => send(res, s ? 200 : 401, s ? switches.get(s.email) ?? { step: null } : { error: "Sign in" }),
  "POST /cloud/claude/switch": (q, req, res, s, b) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    if (!flyOf(s.email)) return send(res, 400, { error: "Connect Fly first" });
    const st = switches.get(s.email), code = String(b.code ?? "").trim();
    if (code) {
      if (st?.step !== "code") return send(res, 409, { error: "No Claude sign-in is waiting. Start again." });
      if (!/^[\w#.~-]{10,400}$/.test(code)) return send(res, 400, { error: "Paste the code Claude showed you" });
      st.step = "switching";
    } else {
      if (["starting", "switching"].includes(st?.step)) return send(res, 409, { error: "Already in progress" });
      switches.set(s.email, { step: "starting" });
    }
    claudeSwitch(s.email, code);
    send(res, 200, switches.get(s.email));
  },

  "GET /cloud/instances": async (q, req, res, s) => {
    if (!s) return send(res, 401, { error: "Sign in" });
    send(res, 200, { instances: await Promise.all(load().filter((i) => i.email === s.email).map(status)), latest: await latest().catch(() => null) });
  },
};

// Every page and /cloud/ API route. The MCP server calls this too, with the session its access token stands for.
async function dispatch(req, res, u, s, b) {
    // Open the site already signed in to the bar: a single-use magic-link token the widget
    // redeems from #ak_handoff= (the same handoff sandboxes use).
    const o = u.pathname.match(/^\/cloud\/open\/([\w-]+)$/);
    if (req.method === "GET" && o) {
      const inst = s && load().find((i) => i.id === o[1] && i.email === s.email);
      if (!inst) return redirect(res, "/dashboard");
      return redirect(res, await handoff(inst, inst.email));
    }
    // Spec 19: bring an older bar's notes and memory over. The popup goes to the old instance's consent page,
    // which signs in there and comes back to .../done with a single-use export token; the Sprite pulls the bundle itself.
    const im = u.pathname.match(/^\/cloud\/import\/([\w-]+)(\/done)?$/);
    if (req.method === "GET" && im) {
      const inst = s && load().find((i) => i.id === im[1] && i.email === s.email);
      if (!inst?.previous) return send(res, 404, "Nothing to bring over.", "text/plain; charset=utf-8");
      const { origin, siteId } = inst.previous;
      if (im[2]) {
        if (u.searchParams.get("origin") !== origin || u.searchParams.get("site") !== siteId || !u.searchParams.get("token")) return send(res, 400, "That link doesn't match this site.", "text/plain; charset=utf-8");
        const r = await runImport(inst, { token: u.searchParams.get("token") });
        return send(res, 200, importDone(r), "text/html; charset=utf-8");
      }
      const consent = `${origin}/export-consent?site=${encodeURIComponent(siteId)}&return=${encodeURIComponent(`${BASE}/cloud/import/${inst.id}/done`)}`;
      const st = await fetch(consent).then((r) => r.status, () => 0);
      if (st === 200) return redirect(res, consent);
      if (st !== 404) return send(res, 200, importDone({ error: st ? `${new URL(origin).host} doesn't have the site ${siteId} any more (${st}).` : `Couldn't reach ${new URL(origin).host}.` }), "text/html; charset=utf-8");
      // Older instances have no /export: sign in to their Supabase here (in the browser) and bring the notes over.
      const js = await fetch(`${origin}/widget.js`).then((r) => (r.ok ? r.text() : ""), () => "");
      const sb = js.match(/https:\/\/[a-z0-9-]+\.supabase\.(?:co|in)/)?.[0], anon = js.match(/eyJ[\w-]+\.[\w-]+\.[\w-]+|sb_publishable_[\w-]+/)?.[0];
      if (!sb || !anon) return send(res, 200, importDone({ error: `${new URL(origin).host} is an older Agent Keyboard. Update it first (tell its bar "update yourself"), then try again.` }), "text/html; charset=utf-8");
      return send(res, 200, oldSignIn(inst, sb, anon), "text/html; charset=utf-8");
    }
    // A teammate's join link: single-use, 7 days. Signs them in to the bar on that site.
    const j = u.pathname.match(/^\/cloud\/join\/([\w-]{20,})$/);
    if (req.method === "GET" && j) {
      const h = createHash("sha256").update(j[1]).digest("base64url");
      const inst = load().find((i) => i.joins?.[h]);
      const join = inst?.joins[h];
      if (!join) return send(res, 410, "This invite link was already used or has expired. Ask whoever invited you for a new one.", "text/plain; charset=utf-8");
      const { [h]: _, ...rest } = inst.joins;
      upsert({ ...inst, joins: rest });
      if (join.exp < Date.now() || !inst.team?.includes(join.email)) return send(res, 410, "This invite link has expired. Ask whoever invited you for a new one.", "text/plain; charset=utf-8");
      return redirect(res, await handoff(inst, join.email));
    }
    // agent-keyboard's deploy workflow pings this after each server/widget push, so Sprites update now, not at the next hourly pass.
    if (req.method === "POST" && u.pathname === "/cloud/release") {
      const k = Buffer.from(req.headers["x-release-key"] ?? ""), want = Buffer.from(env.RELEASE_KEY ?? "");
      if (!want.length || k.length !== want.length || !timingSafeEqual(k, want)) return send(res, 401, "unauthorized", "text/plain");
      latestCache.at = 0;
      (updating ?? Promise.resolve()).then(tick); // after any pass already running (it may have used the old version)
      return send(res, 202, "updating", "text/plain");
    }
    const m = u.pathname.match(/^\/cloud\/instances\/([\w-]+)\/(restart|update|autoupdate|delete|tag|pages|domain|domain-remove|invite|uninvite|mcp|email|email-remove|import|import-skip)$/);
    if (req.method === "POST" && m) {
      const inst = s && load().find((i) => i.id === m[1] && i.email === s.email);
      if (!inst) return send(res, 404, { error: "No such instance" });
      if (m[2] === "autoupdate") {
        upsert({ ...inst, autoUpdate: inst.autoUpdate === false });
        return send(res, 200, { ok: true });
      }
      if (m[2] === "import-skip") {
        upsert({ ...inst, migrate: { state: "skipped" } });
        return send(res, 200, { ok: true, path: await swapBar(inst.id) });
      }
      if (m[2] === "import") { // the notes-only fallback page, with the user's session on the old instance
        if (!inst.previous || typeof b?.bearer !== "string") return send(res, 400, { error: "Nothing to bring over" });
        return send(res, 200, await runImport(inst, { bearer: b.bearer }));
      }
      if (m[2] === "mcp") {
        await siteMcp(inst, b?.talk === true, b?.manage === true);
        return send(res, 200, { ok: true });
      }
      if (m[2] === "invite" || m[2] === "uninvite") {
        const email = String(b?.email ?? "").trim().toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return send(res, 400, { error: "Type an email like name@example.com" });
        if (email === inst.email) return send(res, 400, { error: "That's you, the owner" });
        const add = m[2] === "invite";
        if (add) await barAccount(email);
        await teamOnSprite(inst, email, add);
        const team = (inst.team ?? []).filter((e) => e !== email).concat(add ? [email] : []);
        const now = Date.now(), joins = Object.fromEntries(Object.entries(inst.joins ?? {}).filter(([, v]) => v.exp > now && v.email !== email));
        const token = add && randomBytes(24).toString("base64url");
        if (token) joins[createHash("sha256").update(token).digest("base64url")] = { email, exp: now + 7 * 864e5 };
        upsert({ ...inst, team, joins });
        return send(res, 200, add ? { ok: true, link: `${BASE}/cloud/join/${token}` } : { ok: true });
      }
      if (m[2] === "tag") {
        const gu = ghUser(s.login);
        if (!gu || inst.starter) return send(res, gu ? 400 : 401, { error: gu ? "Starter sites already have the bar" : "Sign in with GitHub again" });
        const { path, previous } = await addTag(gu.token, inst.repo, inst.tag);
        upsert({ ...inst, tagPath: path, previous: inst.previous ?? previous });
        return send(res, 200, { ok: true, path });
      }
      if (m[2] === "domain" || m[2] === "domain-remove") {
        const c = cfs.get(s.email);
        if (!c || inst.pages?.state !== "live") return send(res, 400, { error: "Host the site on Cloudflare Pages first" });
        const token = open(c.token);
        if (m[2] === "domain-remove") {
          if (inst.mail) await removeEmail(inst, true); // the sender has to be on the site's domain; it follows to the next one
          if (inst.customDomain) await removePagesDomain(token, c.accountId, inst.pages.project, inst.customDomain.host);
          upsert({ ...load().find((x) => x.id === inst.id), customDomain: null });
          await syncDomain(inst.id, c);
          return send(res, 200, { ok: true });
        }
        const host = String(b?.host ?? "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/:].*$/, "").replace(/\.$/, "");
        if (!HOST.test(host) || /\.(pages\.dev|sprites\.app|workers\.dev)$/.test(host)) return send(res, 400, { error: "Type a domain like www.example.com" });
        await addDomain(inst, c, host);
        return send(res, 200, { ok: true });
      }
      if (m[2] === "email") {
        if (inst.customDomain?.status !== "active" || !cfs.get(s.email)) return send(res, 400, { error: "Connect your own domain first" });
        if (!resends.get(s.email)) return send(res, 400, { error: "Connect Resend first" });
        if (inst.mail?.status === "setting up") return send(res, 409, { error: "Already setting up" });
        upsert({ ...inst, mail: { ...inst.mail, status: "setting up", detail: "starting", error: null } });
        setupEmail(inst.id);
        return send(res, 200, { ok: true });
      }
      if (m[2] === "email-remove") {
        await removeEmail(inst);
        return send(res, 200, { ok: true });
      }
      if (m[2] === "pages") {
        const gu = ghUser(s.login), c = cfs.get(s.email);
        if (!gu) return send(res, 401, { error: "Sign in with GitHub again" });
        if (!c) return send(res, 400, { error: "Connect Cloudflare first" });
        if (inst.pages?.state === "setting up") return send(res, 409, { error: "Already setting up" });
        upsert({ ...inst, pages: { ...inst.pages, state: "setting up", detail: "starting", error: null, permsUrl: null } });
        setupPages(inst.id, gu.token, c);
        return send(res, 200, { ok: true });
      }
      const warnings = await act(inst, m[2], s, b);
      return send(res, 200, { ok: true, ...(warnings?.length ? { warning: warnings.join(" ") } : {}) });
    }
    const h = routes[`${req.method} ${u.pathname.replace(/\/$/, "") || "/"}`];
    if (!h) return send(res, 404, { error: "not found" });
    await h(u.searchParams, req, res, s, b);
}

const mcpServer = mcp({ notify, BASE, DATA, seal, open, session, ghUser, fresh, dispatch, send, redirect, mac, load, supabase });
createServer(async (req, res) => {
  const u = new URL(req.url, BASE);
  const s = session(req);
  try {
    if (s) await fresh(s.login);
    if (await mcpServer(req, res, u, s)) return;
    if (u.pathname.startsWith("/cloud/anthropic/")) return await anthropicProxy(req, res, u);
    if (req.method === "POST" && u.pathname === "/cloud/stripe/webhook") return await stripeWebhook(req, res);
    if (req.method === "POST" && u.pathname === "/cloud/feedback") return await feedback(req, res); // its own 20 KB body cap
    if (req.method === "POST" && u.pathname === "/cloud/wake-at") return await wakeAt(req, res);
    if (req.method === "POST" && u.pathname === "/cloud/feedback-reply") return await feedbackReply(req, res);
    if (req.method === "POST" && u.pathname === "/cloud/handoff") return await sandboxHandoff(req, res);
    await dispatch(req, res, u, s, req.method === "POST" ? await body(req) : null);
  } catch (e) {
    console.error(req.method, u.pathname, e.message);
    if (!res.headersSent) send(res, e.code >= 400 && e.code < 600 ? e.code : 500, { error: e.message });
  }
}).listen(Number(env.PORT ?? 8787), () => console.log(`agent-keyboard-cloud on ${BASE}`));
