// GitHub calls for provisioning. Takes any token with repo rights: today a PAT,
// later a GitHub App installation token minted per action (spec #12).

const API = "https://api.github.com";

export async function gh(token, method, path, body) {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = res.status === 204 ? {} : await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(`github ${method} ${path}: ${res.status} ${data.message ?? ""} ${JSON.stringify(data.errors ?? "")}`.trim());
    err.status = res.status;
    throw err;
  }
  return data;
}

export const getRepo = (token, fullName) => gh(token, "GET", `/repos/${fullName}`);

/** A new private repo under the token's user, holding just `files` ({path: content}). */
export async function createRepo(token, name, description, files) {
  const repo = await gh(token, "POST", "/user/repos", { name, description, private: true, auto_init: false }).catch((e) => {
    if (e.status === 422 && /already exists/.test(e.message)) throw new Error(`You already have a repo called ${name} on GitHub. Pick another name, or add that repo to Agent Keyboard on GitHub and pick it from the list.`);
    throw e;
  });
  for (const [path, content] of Object.entries(files)) {
    await gh(token, "PUT", `/repos/${repo.full_name}/contents/${path}`, {
      message: `Starter site: ${path}`,
      content: Buffer.from(content).toString("base64"),
    });
  }
  return repo;
}

/** True when the repo has nothing but a README/LICENSE/.gitignore (or no commits): no site yet. */
export async function isBlank(token, fullName) {
  const files = await gh(token, "GET", `/repos/${fullName}/contents/`).catch((e) => (e.status === 404 ? [] : Promise.reject(e)));
  return files.every((f) => /^(readme|license|copying|\.git)/i.test(f.name));
}

/** Add `path` to the repo's default branch (it must not exist yet). */
export const putFile = (token, fullName, path, content, message) =>
  gh(token, "PUT", `/repos/${fullName}/contents/${path}`, { message, content: Buffer.from(content).toString("base64") });

/** Give the Sprite push access with its own public key (the private half never leaves it). */
export async function addDeployKey(token, fullName, title, key) {
  try {
    await gh(token, "POST", `/repos/${fullName}/keys`, { title, key, read_only: false });
  } catch (e) {
    if (e.status === 422 && /already in use/.test(e.message)) return; // re-run: same key, already there
    throw e;
  }
}

const OLD_BAR = /<script\b(?=[^>]*\/widget\.js["'])(?=[^>]*\bdata-site=)[^>]*>\s*<\/script>/gi;

/** The new tag, carrying over the old tag's data-* settings it doesn't set itself (data-accent, data-theme…). */
function mergeTag(tag, old) {
  const extra = [...old.matchAll(/\s(data-[\w-]+)(?:=("[^"]*"|'[^']*'|[^\s>]+))?/g)]
    .filter((m) => !new RegExp(`\\s${m[1]}[\\s=>]`).test(tag))
    .map((m) => m[0])
    .join("");
  return tag.replace(/><\/script>$/, `${extra}></script>`);
}

/** Where an old bar tag pointed: its server's base URL (the src minus /widget.js) and site id (null for a relative src). */
function previousOf(old) {
  const src = old.match(/\ssrc=["']?([^"'\s>]+)/)?.[1], siteId = old.match(/\sdata-site=["']?([^"'\s>]+)/)?.[1];
  return /^https?:\/\//.test(src ?? "") && siteId ? { origin: src.replace(/\/widget\.js([?#].*)?$/, ""), siteId } : null;
}

// A bar loaded from code (document.createElement("script"), a <Script> component…): another server's widget.js URL as a
// string, outside a plain tag. Counted only when that server answers /health as Agent Keyboard (not some vendor's widget.js).
const BAR_URL = /["'`](https?:\/\/[^"'`\s]+?)\/widget\.js(?:[?#][^"'`\s]*)?["'`]/g;
const isBar = new Map();
const barServer = (origin) => {
  if (!isBar.has(origin)) isBar.set(origin, fetch(`${origin}/health`, { signal: AbortSignal.timeout(5000) }).then((r) => r.json()).then((j) => j?.service === "agent-keyboard", () => false));
  return isBar.get(origin);
};
/** The site id such code sets: a literal (data-site="x", dataset.site = "x", setAttribute("data-site", "x")), or the
 *  string constant it names (dataset.site = SITE_ID … const SITE_ID = "x"). Null if neither. */
function siteIdIn(code) {
  const lit = code.match(/(?:data-site["']?\s*[:=,]\s*\{?|dataset\.site\s*=\s*)(["'`])([\w-]+)\1/);
  if (lit) return lit[2];
  const id = code.match(/(?:data-site["']?\s*[:=,]\s*\{?|dataset\.site\s*=\s*)([A-Za-z_$][\w$]*)/)?.[1];
  return (id && code.match(new RegExp(`\\b${id.replace(/\$/g, "\\$")}\\s*[:=]\\s*["'\`]([\\w-]+)["'\`]`))?.[1]) ?? null;
}
/** Another Agent Keyboard bar loaded from code in this file: its { origin, siteId (null if unknown) }, or null. */
async function injectedBar(code, src) {
  for (const [, origin] of code.replace(OLD_BAR, "").matchAll(BAR_URL)) {
    if (!src.startsWith(`${origin}/`) && (await barServer(origin))) return { origin, siteId: siteIdIn(code) };
  }
  return null;
}

/**
 * Put the bar's script tag on the site. Other Agent Keyboard bars (an older instance, or self-hosted)
 * are swapped for it on every .html page (and in code files that write the tag), keeping their data-* settings, so each page has one bar.
 * With none, it goes before </body> in the site's index.html when that's its only HTML page (else it throws, code 422). One commit. Returns { path: the first
 * page changed, previous: the replaced bar's { origin, siteId } or null }. With `hold`, a site that already has
 * another bar is left as it is ({ path: null, previous }): it switches once its notes are brought over or skipped.
 * A bar loaded from code isn't rewritten here: that throws (code 422) for the site's agent to swap.
 */
export async function addTag(token, fullName, tag, branch, hold) {
  branch ??= (await getRepo(token, fullName)).default_branch;
  const src = tag.match(/src="([^"]+)"/)[1];
  const read = async (path) => {
    const f = await gh(token, "GET", `/repos/${fullName}/contents/${path}?ref=${encodeURIComponent(branch)}`).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
    return f?.content ? Buffer.from(f.content, "base64").toString("utf8") : null;
  };
  const pages = await listPages(token, fullName, branch);
  const changes = {};
  let current = null, previous = null, coded = false;
  for (const { path } of pages) {
    const html = await read(path);
    if (!html) continue;
    if (html.includes(src)) current ??= path;
    const inj = await injectedBar(html, src);
    if (inj) { previous ??= inj; coded = true; }
    const next = html.replace(OLD_BAR, (old) => (old.includes(src) ? old : ((previous ??= previousOf(old)), mergeTag(tag, old))));
    if (next !== html) changes[path] = next;
  }
  if (hold && previous) return { path: null, previous };
  if (coded) throw Object.assign(new Error("Another bar is loaded from code: the site's agent swaps it."), { code: 422 });
  if (!Object.keys(changes).length) {
    if (current) return { path: current, previous: null }; // already there
    // Only a site whose one HTML page is an index.html in the usual place, and no framework (a single page, Vite, CRA). Anything else
    // (several pages, a framework layout or template, an index.html that isn't what's served) is the site's agent's
    // call: askForTag in server.mjs.
    const html = pages.filter((p) => /\.html?$/i.test(p.path));
    const framework = pages.some((p) => /(^|\/)((next|astro|svelte|nuxt|gatsby|remix)\.config\.[cm]?[jt]s|app\/layout\.[jt]sx?|pages\/_(app|document)\.[jt]sx?)$/.test(p.path));
    const path = !framework && html.length === 1 && ["index.html", "public/index.html", "site/index.html", "docs/index.html", "src/index.html"].includes(html[0].path) ? html[0].path : null;
    const page = path && (await read(path));
    const i = page?.toLowerCase().lastIndexOf("</body>") ?? -1;
    if (i >= 0) changes[path] = `${page.slice(0, i)}${tag}\n${page.slice(i)}`;
  }
  const paths = Object.keys(changes);
  if (!paths.length) throw Object.assign(new Error("Not a single index.html site: the site's agent adds the tag."), { code: 422 });
  const ref = await gh(token, "GET", `/repos/${fullName}/git/ref/heads/${branch}`);
  const parent = await gh(token, "GET", `/repos/${fullName}/git/commits/${ref.object.sha}`);
  const t = await gh(token, "POST", `/repos/${fullName}/git/trees`, {
    base_tree: parent.tree.sha,
    tree: paths.map((path) => ({ path, mode: "100644", type: "blob", content: changes[path] })),
  });
  const c = await gh(token, "POST", `/repos/${fullName}/git/commits`, { message: "Add the Agent Keyboard bar", tree: t.sha, parents: [ref.object.sha] });
  await gh(token, "PATCH", `/repos/${fullName}/git/refs/heads/${branch}`, { sha: c.sha });
  return { path: paths[0], previous };
}

/** Pages, and code that writes the tag itself (a Pages Function, a layout component…); not dependencies or build output. */
async function listPages(token, fullName, branch) {
  const { tree } = await gh(token, "GET", `/repos/${fullName}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
  return tree
    .filter((t) => t.type === "blob" && t.size < 512e3 && /\.(html?|[cm]?[jt]sx?|vue|svelte|astro|php|py|rb|go|liquid|njk|hbs|erb|ejs)$/i.test(t.path) && !/(^|\/)(node_modules|vendor|dist|build|out|\.next|\.svelte-kit|_site)\//.test(t.path) && !/\.min\.js$/.test(t.path))
    .sort((a, b) => /\.html?$/i.test(b.path) - /\.html?$/i.test(a.path))
    .slice(0, 300);
}

/**
 * Where the bar's tag stands in the repo (read only, for watching the site's agent add it: askForTag). Looks through pages and
 * code that writes tags (a layout component, a Pages Function…), not dependencies or build output. Returns { path: the
 * first file that loads this tag's widget.js, or null; previous: another Agent Keyboard bar's { origin, siteId }, or null }.
 */
export async function findTag(token, fullName, tag, branch) {
  branch ??= (await getRepo(token, fullName)).default_branch;
  const src = tag.match(/src="([^"]+)"/)[1];
  const pages = await listPages(token, fullName, branch);
  let path = null, previous = null;
  for (const t of pages) {
    const f = await gh(token, "GET", `/repos/${fullName}/contents/${t.path}?ref=${encodeURIComponent(branch)}`).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
    const html = f?.content ? Buffer.from(f.content, "base64").toString("utf8") : "";
    if (html.includes(src)) path ??= t.path;
    for (const old of html.match(OLD_BAR) ?? []) if (!old.includes(src)) previous ??= previousOf(old);
    previous ??= await injectedBar(html, src);
  }
  return { path, previous };
}

/** An Actions secret, sealed to the repo's public key (libsodium sealed box, as GitHub requires). */
export async function putSecret(token, fullName, name, value) {
  const { default: sodium } = await import("libsodium-wrappers");
  await sodium.ready;
  const { key, key_id } = await gh(token, "GET", `/repos/${fullName}/actions/secrets/public-key`);
  const sealed = sodium.crypto_box_seal(sodium.from_string(value), sodium.from_base64(key, sodium.base64_variants.ORIGINAL));
  await gh(token, "PUT", `/repos/${fullName}/actions/secrets/${name}`, { encrypted_value: sodium.to_base64(sealed, sodium.base64_variants.ORIGINAL), key_id });
}

/** An Actions variable (created, or updated if it exists). */
export async function putVariable(token, fullName, name, value) {
  await gh(token, "PATCH", `/repos/${fullName}/actions/variables/${name}`, { name, value }).catch((e) =>
    e.status === 404 ? gh(token, "POST", `/repos/${fullName}/actions/variables`, { name, value }) : Promise.reject(e));
}

/** Write `path` on `branch` (created or replaced). Returns false when it was already identical. */
export async function writeFile(token, fullName, branch, path, content, message) {
  const f = await gh(token, "GET", `/repos/${fullName}/contents/${path}?ref=${encodeURIComponent(branch)}`).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
  if (f?.content && Buffer.from(f.content, "base64").toString("utf8") === content) return false;
  await gh(token, "PUT", `/repos/${fullName}/contents/${path}`, { message, branch, content: Buffer.from(content).toString("base64"), ...(f ? { sha: f.sha } : {}) });
  return true;
}


/** Undo the Pages deploy setup on delete: the workflow file, the secret and the variables (each skipped when already gone). */
export async function removeDeploySetup(token, fullName, path, message = "Remove the Cloudflare Pages deploy (Agent Keyboard site deleted)") {
  const gone = (e) => (e.status === 404 ? null : Promise.reject(e));
  await gh(token, "DELETE", `/repos/${fullName}/actions/secrets/CLOUDFLARE_API_TOKEN`).catch(gone);
  for (const v of ["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_PAGES_PROJECT"]) await gh(token, "DELETE", `/repos/${fullName}/actions/variables/${v}`).catch(gone);
  const f = await gh(token, "GET", `/repos/${fullName}/contents/${path}`).catch(gone);
  if (f?.sha) await gh(token, "DELETE", `/repos/${fullName}/contents/${path}`, { message, sha: f.sha });
}
