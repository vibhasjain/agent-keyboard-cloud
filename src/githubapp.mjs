// The "Agent Keyboard" GitHub App: sign-in (user-to-server OAuth), installs, and the
// one-click manifest flow that creates the App itself. Credentials come from env
// (GH_APP_*) or from <DATA_DIR>/github-app.json written by the manifest flow.

import { createSign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const API = "https://api.github.com";
let app = null;

export function loadApp(dataDir) {
  const f = `${dataDir}/github-app.json`;
  const e = process.env;
  if (e.GH_APP_ID) app = { id: e.GH_APP_ID, slug: e.GH_APP_SLUG, client_id: e.GH_APP_CLIENT_ID, client_secret: e.GH_APP_CLIENT_SECRET, pem: e.GH_APP_PRIVATE_KEY };
  else if (existsSync(f)) app = JSON.parse(readFileSync(f, "utf8"));
  return app;
}
export const appReady = () => !!app;

async function gh(token, method, path, body) {
  const res = await fetch(path.startsWith("https:") ? path : `${API}${path}`, {
    method,
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) throw Object.assign(new Error(`github ${path}: ${res.status} ${data.message ?? data.error_description ?? data.error ?? ""}`), { status: res.status });
  return data;
}

/** The manifest for "Create GitHub App" (POSTed by a form to github.com/settings/apps/new). */
export function manifest(base) {
  return {
    name: "Agent Keyboard",
    url: "https://agentkeyboard.com",
    description: "A prompt bar that edits the site it's on. Installs a deploy key on the repo you pick.",
    redirect_url: `${base}/cloud/github/created`,
    callback_urls: [`${base}/cloud/github/callback`],
    setup_url: `${base}/cloud/github/callback`,
    setup_on_update: true,
    request_oauth_on_install: true,
    public: true,
    hook_attributes: { url: `${base}/cloud/github/hook`, active: false },
    default_permissions: { administration: "write", contents: "write", metadata: "read", emails: "read", secrets: "write", actions_variables: "write", workflows: "write" },
  };
}

/** Finish the manifest flow: swap the one-time code for the App's credentials and keep them. */
export async function createdFromManifest(code, dataDir) {
  const d = await gh(null, "POST", `/app-manifests/${encodeURIComponent(code)}/conversions`);
  app = { id: String(d.id), slug: d.slug, client_id: d.client_id, client_secret: d.client_secret, pem: d.pem };
  writeFileSync(`${dataDir}/github-app.json`, JSON.stringify(app), { mode: 0o600 });
  return app;
}

export const authorizeUrl = (state) => `https://github.com/login/oauth/authorize?client_id=${app.client_id}&state=${state}`;
export const installUrl = (state) => `https://github.com/apps/${app.slug}/installations/new?state=${state}`;

/** OAuth code → the signed-in user: { token, login, email, installations: [id] }. */
export async function signIn(code) {
  const t = await gh(null, "POST", "https://github.com/login/oauth/access_token", { client_id: app.client_id, client_secret: app.client_secret, code });
  const token = t.access_token;
  const [user, emails, inst] = await Promise.all([gh(token, "GET", "/user"), gh(token, "GET", "/user/emails"), gh(token, "GET", "/user/installations")]);
  const email = (emails.find((e) => e.primary && e.verified) ?? emails.find((e) => e.verified))?.email;
  if (!email) throw new Error("your GitHub account has no verified email");
  const installations = inst.installations.filter((i) => i.app_id === Number(app.id)).map((i) => i.id);
  return { token, expiresIn: t.expires_in, refresh: t.refresh_token, refreshExpiresIn: t.refresh_token_expires_in, login: user.login, email: email.toLowerCase(), installations };
}

/** Swap a refresh token for a new user token (GitHub App user tokens expire after 8 h; the refresh token after 6 months). */
export async function refreshUser(refresh) {
  const t = await gh(null, "POST", "https://github.com/login/oauth/access_token", { client_id: app.client_id, client_secret: app.client_secret, grant_type: "refresh_token", refresh_token: refresh });
  return { token: t.access_token, expiresIn: t.expires_in, refresh: t.refresh_token, refreshExpiresIn: t.refresh_token_expires_in };
}

/** The page where GitHub asks `owner` to accept the App's new permissions (straight to it: on mobile the "Review request" button is off-screen). */
export async function installationPage(token, owner) {
  const d = await gh(token, "GET", "/user/installations?per_page=100");
  const i = d.installations.find((i) => i.app_id === Number(app.id) && i.account.login.toLowerCase() === owner.toLowerCase());
  return i ? `${i.html_url}/permissions/update` : null;
}

/** Repos the user gave the App, as "owner/name" with homepage. */
export async function userRepos(token, installations) {
  const out = [];
  for (const id of installations) {
    const d = await gh(token, "GET", `/user/installations/${id}/repositories?per_page=100`);
    for (const r of d.repositories) out.push({ full_name: r.full_name, homepage: r.homepage || "" });
  }
  return out;
}

// ---- spec 40: teammates are repo collaborators. Calls made as the App on the site's repo (installation token),
// so they work when the owner's 8-hour user token has lapsed.
function appJwt() {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString("base64url"), now = Math.floor(Date.now() / 1000);
  const head = `${b({ alg: "RS256", typ: "JWT" })}.${b({ iat: now - 60, exp: now + 540, iss: app.id })}`;
  return `${head}.${createSign("RSA-SHA256").update(head).sign(app.pem, "base64url")}`;
}
async function repoToken(fullName) {
  const { id } = await gh(appJwt(), "GET", `/repos/${fullName}/installation`).catch((e) => Promise.reject(e.status === 404 ? Object.assign(new Error(`Agent Keyboard's GitHub app can't reach ${fullName}. Add that repo to the app on GitHub (Settings → Applications), then try again.`), { code: 400 }) : e));
  return (await gh(appJwt(), "POST", `/app/installations/${id}/access_tokens`, { repositories: [fullName.split("/")[1]] })).token;
}
/** Rename a site's repo (as the App: it has Administration write). The new "owner/name". GitHub redirects the old name. */
export async function renameRepo(fullName, name) {
  return (await gh(await repoToken(fullName), "PATCH", `/repos/${fullName}`, { name })).full_name;
}
/** Make a site's repo public or private (as the App: Administration write). */
export async function setRepoVisibility(fullName, visibility) {
  return (await gh(await repoToken(fullName), "PATCH", `/repos/${fullName}`, { visibility })).visibility;
}
/** Move a site's repo to another account or organisation, as the signed-in owner (their user token: GitHub checks they
 *  may create repos there). Keeps the name. The new "owner/name"; GitHub redirects the old one. */
export async function transferRepo(token, fullName, owner) {
  // Already moved (a repeat call, e.g. to repair a record): GitHub redirects the old name to where it lives now.
  const cur = await gh(token, "GET", `/repos/${fullName}`).catch(() => null);
  if (cur?.owner?.login?.toLowerCase() === owner.toLowerCase()) return cur.full_name;
  // The 202 answers before the move finishes, still naming the old owner, so the new name is built here.
  await gh(token, "POST", `/repos/${fullName}/transfer`, { new_owner: owner });
  return `${owner}/${fullName.split("/")[1]}`;
}
/** Are deploy keys switched off for the repo (an org policy; the site's agent pushes with one)? GitHub hides the setting,
 *  so this adds an empty key: nothing is saved, but the 422 says "Deploy keys are disabled" when they are. */
export async function deployKeysOff(fullName) {
  const e = await gh(await repoToken(fullName), "POST", `/repos/${fullName}/keys`, { title: "probe", key: "" }).then(() => null, (e) => e);
  return /deploy keys are disabled/i.test(e?.message ?? "");
}
/** A public GitHub user by login: { id, login }, or null. */
export const githubUser = (login) => gh(null, "GET", `/users/${encodeURIComponent(login)}`).then((u) => ({ id: u.id, login: u.login }), (e) => (e.status === 404 ? null : Promise.reject(e)));
/** May `login` push to the repo? true for write, maintain or admin. */
export async function canPush(fullName, login) {
  const p = await gh(await repoToken(fullName), "GET", `/repos/${fullName}/collaborators/${encodeURIComponent(login)}/permission`).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
  return ["admin", "maintain", "write"].includes(p?.permission);
}
/** Add `login` with push. "added" when they're already on it, "invited" when GitHub sent them an invite, "denied" when the
 *  App can't add people there (an org that only lets admins invite). */
export async function addCollaborator(fullName, login) {
  const token = await repoToken(fullName);
  const res = await fetch(`${API}/repos/${fullName}/collaborators/${encodeURIComponent(login)}`, { method: "PUT", headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json" }, body: JSON.stringify({ permission: "push" }) });
  if (res.status === 201) return "invited";
  if (res.status === 204) return "added";
  if ([403, 404, 422].includes(res.status)) return console.error("collaborator", fullName, login, res.status, (await res.text()).slice(0, 200)), "denied";
  throw new Error(`github collaborators: ${res.status}`);
}
/** Take `login` off the repo, and cancel a pending invite (Remove's "also on GitHub"). */
export async function removeCollaborator(fullName, login) {
  const token = await repoToken(fullName), gone = (e) => (e.status === 404 ? null : Promise.reject(e)), me = login.toLowerCase();
  await gh(token, "DELETE", `/repos/${fullName}/collaborators/${encodeURIComponent(login)}`).catch(gone);
  for (const i of await gh(token, "GET", `/repos/${fullName}/invitations?per_page=100`)) if (i.invitee?.login.toLowerCase() === me) await gh(token, "DELETE", `/repos/${fullName}/invitations/${i.id}`).catch(gone);
}
