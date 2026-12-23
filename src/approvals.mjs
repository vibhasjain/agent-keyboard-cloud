// Spec 47 part 2: what an AI can ask for but not do. When an AI (a session with `ai`, set only by mcp.mjs) deletes, transfers or
// publishes a site's repo, buys a domain or invites someone, the route saves the request here instead, and the owner approves it on
// /cloud/approve/<id>, signed in. Approving runs the saved request, once. Model: agent-keyboard's server/tla/Approval.tla.
import { randomBytes } from "node:crypto";

const HOUR = 3600e3, LOST = 10 * 60e3; // LOST: still "running" after this, the server restarted in the middle. Never re-run (a domain could be bought twice).
export const APPROVE = /^\/cloud\/approve\/([\w-]{24})(\/status)?$/;

// What the user reads and the AI relays, once it's done. r is the route's answer.
const DONE = {
  delete: (r, a) => `Deleted ${a.label}.${r.warning ? ` ${r.warning}` : ""}`,
  transfer: (r, a) => `Moved: the repo is now ${r.repo}. Its old address forwards there, and the site's agent was restarted.${r.deployKeysOff ? ` One more step: ${a.body.owner} has deploy keys switched off, so the site's agent can't fetch or push. An owner of ${a.body.owner} must tick "Allow deploy keys" at ${r.deployKeysOff} .` : ""} If Agent Keyboard's GitHub app isn't installed on ${a.body.owner} yet, install it there so teammates and setup keep working.`,
  visibility: (r) => `${r.repo} is now ${r.visibility}.`,
  "domain-buy": (r, a) => `${r.state === "succeeded" ? `Bought ${r.domain} for ${r.price}.` : `Cloudflare is registering ${r.domain} (${r.price}).`} It's being attached to ${a.label} now, usually within a few minutes.`,
  invite: (r) => `Invited @${r.login}. ${r.github === "invited" ? "GitHub emailed them an invite to the repo. They accept it, then " : "They "}open this link and sign in with GitHub (it works once, within 7 days): ${r.link}`,
};

export function approvals({ db, BASE, send, redirect, find, ghUser, dispatch, page, escH, signOut }) {
  const rows = db.table("cloud_approvals", { sealed: true }); // sealed: an invite's result has its join link
  const lost = (a) => a.state === "running" && a.started < Date.now() - LOST;
  const LOST_TEXT = "This was approved, but we lost track of it before it finished. Check the dashboard (or Cloudflare, for a domain) before asking again.";

  /** Save the request instead of doing it. `body` is exactly what the route gets on approval; title and lines are what the owner sees. */
  async function hold(res, s, inst, action, body, title, lines) {
    const waiting = (await rows.rows(`email=eq.${encodeURIComponent(s.email)}`)).filter(([, a]) => a.state === "waiting");
    const same = waiting.find(([, a]) => a.site === inst.id && a.action === action && a.ai === s.ai && a.title === title && JSON.stringify([a.body, a.lines]) === JSON.stringify([body, lines]));
    if (!same && waiting.length >= 20) return send(res, 429, { error: "20 requests are already waiting for the user's approval. Ask them to open those links first." });
    const id = same?.[0] ?? randomBytes(18).toString("base64url");
    if (!same) await rows.add(id, { email: s.email, login: s.login, ai: s.ai, site: inst.id, repo: inst.repo, created: inst.createdAt, label: inst.customDomain?.host ?? inst.siteId, action, body, title, lines, state: "waiting", exp: Date.now() + HOUR });
    console.log("approval", same ? "again" : "asked", s.email, action, inst.id, s.ai);
    return send(res, 202, { approve: `${BASE}/cloud/approve/${id}`, approval: id });
  }

  async function run(id, a) {
    let end;
    try {
      const inst = await find(a.site);
      if (inst?.email !== a.email || inst.createdAt !== a.created || inst.repo !== a.repo) throw new Error("The site has changed since this was asked, so nothing was done. Ask again.");
      let code = 200, out = {};
      const res = { headersSent: false, setHeader() {}, writeHead(c) { code = c; }, end(x) { out = JSON.parse(x); } };
      await dispatch({ method: "POST", headers: {}, socket: {} }, res, new URL(`/cloud/instances/${a.site}/${a.action}`, BASE), { login: a.login, email: a.email }, a.body);
      if (code >= 400) throw new Error(out.error ?? `HTTP ${code}`);
      end = { state: "done", result: DONE[a.action](out, a) };
    } catch (e) { end = { state: "failed", result: e.message }; }
    console.log("approval", end.state, a.email, a.action, a.site);
    await rows.update(id, (cur) => cur && { ...cur, ...end, exp: Date.now() + 24 * HOUR });
  }

  const BRAND = `<p><a class="brand" href="/dashboard"><img src="https://agentkeyboard.com/typewriter-mark.png" alt=""><b>Agent Keyboard</b></a></p>`;
  const html = (res, code, inner) => {
    res.setHeader("X-Frame-Options", "DENY"); // no site can put the Approve button under someone's cursor
    res.setHeader("Content-Security-Policy", "frame-ancestors 'none'");
    send(res, code, page("Approve a request · Agent Keyboard", BRAND + inner), "text/html; charset=utf-8");
  };
  const linked = (t) => escH(t).replace(/https:\/\/[^\s<&]+/g, (l) => `<a href="${l}">${l}</a>`);
  const back = `<div class="row"><a class="btn ghost" href="/dashboard">Open your dashboard</a></div>`;

  async function route(req, res, u, s, b) {
    const [, id, status] = u.pathname.match(APPROVE) ?? [];
    if (!id) return false;
    const a = await rows.get(id);
    if (status) { // for the AI that asked (approval_status), so JSON
      if (!s || a?.email !== s.email) send(res, 404, { error: "No such request, or it expired. Unless the user approved it, nothing was done." });
      else send(res, 200, { state: lost(a) ? "lost" : a.state, result: lost(a) ? LOST_TEXT : a.result, approve: `${BASE}/cloud/approve/${id}` });
      return true;
    }
    if (req.method === "POST") {
      if (!s || s.ai) return send(res, 401, { error: "Sign in" }), true; // an AI's session never approves
      if (a?.email !== s.email || typeof b?.ok !== "boolean") return send(res, 404, { error: "This request has expired." }), true;
      let mine;
      const now = await rows.update(id, (cur) => ((mine = cur?.state === "waiting") ? { ...cur, state: b.ok ? "running" : "denied", started: Date.now(), exp: Date.now() + 24 * HOUR } : undefined));
      if (mine) console.log("approval", b.ok ? "approved" : "denied", s.email, a.action, a.site);
      if (mine && b.ok) run(id, a).catch((e) => console.error("approval", id, e.message)); // the page follows along: a delete can outlast the proxy
      return send(res, now ? 200 : 404, now ? { state: now.state } : { error: "This request has expired." }), true;
    }
    if (!s || !(await ghUser(s.login))) return redirect(res, `/signin?next=${encodeURIComponent(u.pathname)}`), true;
    if (!a) html(res, 410, `<h1>This request has expired</h1><p>Requests last an hour. If you didn't approve it, nothing was done. Ask again if you still want it.</p>${back}`);
    else if (a.email !== s.email) html(res, 403, `<h1>This request is for another account</h1><p>You're signed in as <b>@${escH(s.login)}</b>. Sign out of GitHub too if it keeps bringing you back here.</p><div class="row">${signOut}</div>`);
    else if (a.state === "waiting") html(res, 200, `<h1>${escH(a.title)}</h1><p><b>${escH(a.ai)}</b> asked to do this. It only happens if you approve.</p><ul class="facts">${a.lines.map((l) => `<li>${escH(l)}</li>`).join("")}</ul>
<div class="row"><button class="btn" data-ok="1">Approve</button><button class="btn ghost" data-ok="">Don't allow</button></div><p id="msg" class="err" role="alert"></p><p class="small">Signed in as @${escH(s.login)}. Didn't ask for this? Choose Don't allow.</p>
<script>
for (const b of document.querySelectorAll("[data-ok]")) b.onclick = async () => {
  const all = document.querySelectorAll("[data-ok]"), msg = document.getElementById("msg");
  all.forEach((x) => { x.disabled = true; }); msg.textContent = "";
  try {
    const r = await fetch(location.pathname, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ok: !!b.dataset.ok }) });
    if (r.status >= 500) throw 0;
    location.reload();
  } catch { msg.textContent = "Couldn't reach Agent Keyboard. Check your connection and try again."; all.forEach((x) => { x.disabled = false; }); }
};
</script>`);
    else if (lost(a)) html(res, 200, `<h1>Check whether this finished</h1><p>${escH(a.title)}</p><p>${LOST_TEXT}</p>${back}`);
    else if (a.state === "running") html(res, 200, `<h1>Working on it…</h1><p role="status">${escH(a.title.replace(/\?$/, ""))}. This can take a minute. You can close this page; it carries on.</p><script>setTimeout(() => location.reload(), 2500)</script>`);
    else if (a.state === "denied") html(res, 200, `<h1>Not allowed</h1><p>${escH(a.title)}</p><p>You said no, so nothing was done.</p>${back}`);
    else html(res, 200, `<h1>${a.state === "done" ? "Done" : "That didn't work"}</h1>${a.state === "done" ? "" : `<p>${escH(a.title)}</p>`}<p class="result${a.state === "done" ? "" : " err"}">${linked(a.result)}</p>${back}`);
    return true;
  }
  return { hold, route, table: rows, forget: (email) => rows.delWhere(`email=eq.${encodeURIComponent(email)}`) };
}
