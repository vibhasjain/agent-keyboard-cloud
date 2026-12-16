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

/** Where an old bar tag pointed: its server's base URL (the src minus /widget.js) and site id (null for a relative src). */
function previousOf(old) {
  const src = old.match(/\ssrc=["']?([^"'\s>]+)/)?.[1], siteId = old.match(/\sdata-site=["']?([^"'\s>]+)/)?.[1];
  return /^https?:\/\//.test(src ?? "") && siteId ? { origin: src.replace(/\/widget\.js([?#].*)?$/, ""), siteId } : null;
}

/**
 * Where the bar's tag stands in the repo (read only; the site's own agent adds it, see askForTag). Looks through pages and
 * code that writes tags (a layout component, a Pages Function…), not dependencies or build output. Returns { path: the
 * first file that loads this tag's widget.js, or null; previous: another Agent Keyboard bar's { origin, siteId }, or null }.
 */
export async function findTag(token, fullName, tag, branch) {
  branch ??= (await getRepo(token, fullName)).default_branch;
  const src = tag.match(/src="([^"]+)"/)[1];
  const { tree } = await gh(token, "GET", `/repos/${fullName}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
  const pages = tree
    .filter((t) => t.type === "blob" && t.size < 512e3 && /\.(html?|[cm]?[jt]sx?|vue|svelte|astro|php|py|rb|go|liquid|njk|hbs|erb|ejs)$/i.test(t.path) && !/(^|\/)(node_modules|vendor|dist|build|out|\.next|\.svelte-kit|_site)\//.test(t.path) && !/\.min\.js$/.test(t.path))
    .sort((a, b) => /\.html?$/i.test(b.path) - /\.html?$/i.test(a.path))
    .slice(0, 300);
  let path = null, previous = null;
  for (const t of pages) {
    const f = await gh(token, "GET", `/repos/${fullName}/contents/${t.path}?ref=${encodeURIComponent(branch)}`).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
    const html = f?.content ? Buffer.from(f.content, "base64").toString("utf8") : "";
    if (html.includes(src)) path ??= t.path;
    for (const old of html.match(OLD_BAR) ?? []) if (!old.includes(src)) previous ??= previousOf(old);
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
export async function removeDeploySetup(token, fullName, path) {
  const gone = (e) => (e.status === 404 ? null : Promise.reject(e));
  await gh(token, "DELETE", `/repos/${fullName}/actions/secrets/CLOUDFLARE_API_TOKEN`).catch(gone);
  for (const v of ["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_PAGES_PROJECT"]) await gh(token, "DELETE", `/repos/${fullName}/actions/variables/${v}`).catch(gone);
  const f = await gh(token, "GET", `/repos/${fullName}/contents/${path}`).catch(gone);
  if (f?.sha) await gh(token, "DELETE", `/repos/${fullName}/contents/${path}`, { message: "Remove the Cloudflare Pages deploy (Agent Keyboard site deleted)", sha: f.sha });
}
