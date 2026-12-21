// Cloudflare Pages hosting (spec #13): the user's own Cloudflare account, deployed by a GitHub
// Actions workflow in their repo. We only use their token to verify it and create the project.

const API = "https://api.cloudflare.com/client/v4";

/** The pre-filled "Create token" form: Pages edit, DNS edit, Zone read, account read, Registrar Domains admin (buying domains). */
export const TOKEN_URL =
  "https://dash.cloudflare.com/profile/api-tokens?accountId=*&zoneId=all&name=Agent%20Keyboard&permissionGroupKeys=" +
  encodeURIComponent(JSON.stringify([
    { key: "page", type: "edit" },
    { key: "dns", type: "edit" },
    { key: "zone", type: "read" },
    { key: "account_settings", type: "read" },
    { key: "registrar_domains", type: "admin" }, // Registrar has only Read and Admin levels
  ]));

async function cf(token, method, path, body) {
  const res = await fetch(`${API}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.success === false) {
    const msg = data.errors?.map((e) => e.message).join("; ") || res.statusText;
    throw Object.assign(new Error(`Cloudflare ${method} ${path}: ${res.status} ${msg}`), { status: res.status });
  }
  return data.result;
}

/** Cloudflare names a new account "<Email>'s Account" with the first letter capitalized; emails are lowercase. */
export const accountLabel = (name) => name?.replace(/^\S+@\S+(?='s Account$)/i, (e) => e.toLowerCase()) ?? null;

/** Check a pasted token. Returns { accountId, accountName }. */
export async function verify(token) {
  const t = await cf(token, "GET", "/user/tokens/verify").catch(() => null);
  if (t?.status !== "active") throw Object.assign(new Error("Cloudflare didn't accept that token. Copy it again from the token page."), { code: 400 });
  const accounts = await cf(token, "GET", "/accounts?per_page=50").catch(() => []);
  if (!accounts.length) throw Object.assign(new Error("That token can't see a Cloudflare account. Create it from our link so it has the right permissions."), { code: 400 });
  return { accountId: accounts[0].id, accountName: accountLabel(accounts[0].name) };
}

/** The Pages project for `repo` ({ id, owner, name }): one already Git-connected to it (it builds every push and
 *  branch itself, so git: true), else `name` (Direct Upload), created if missing. Returns { name, subdomain, git }. */
export async function ensureProject(token, accountId, name, productionBranch, repo) {
  const path = `/accounts/${accountId}/pages/projects`;
  for (let page = 1; repo && page <= 10; page++) {
    const list = await cf(token, "GET", `${path}?per_page=50&page=${page}`).catch(() => []);
    const c = (list ?? []).find(({ source: s }) => s?.type === "github" && (String(s.config?.repo_id ?? "") === String(repo.id) || `${s.config?.owner}/${s.config?.repo_name}`.toLowerCase() === `${repo.owner}/${repo.name}`.toLowerCase()));
    if (c) return { name: c.name, subdomain: c.subdomain, git: true };
    if ((list ?? []).length < 50) break;
  }
  const had = await cf(token, "GET", `${path}/${name}`).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
  const p = had ?? (await cf(token, "POST", path, { name, production_branch: productionBranch }));
  return { name: p.name, subdomain: p.subdomain, created: !had };
}

/** The workflow committed to the user's repo: build (if there's a build script) and deploy every branch. */
export const WORKFLOW = `# Added by Agent Keyboard: deploys every push to Cloudflare Pages
# (the live branch to production, every other branch to its own preview URL).
name: Cloudflare Pages
on: push
permissions:
  contents: read
concurrency:
  group: pages-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  deploy:
    if: \${{ vars.CLOUDFLARE_PAGES_PROJECT != '' }}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Build and deploy
        env:
          CLOUDFLARE_API_TOKEN: \${{ secrets.CLOUDFLARE_API_TOKEN }}
          CLOUDFLARE_ACCOUNT_ID: \${{ vars.CLOUDFLARE_ACCOUNT_ID }}
          PROJECT: \${{ vars.CLOUDFLARE_PAGES_PROJECT }}
        run: |
          DIR=
          if [ -f package.json ] && node -e 'process.exit(require("./package.json").scripts?.build ? 0 : 1)'; then
            if [ -f package-lock.json ]; then npm ci; else npm install; fi
            npm run build
            for d in dist build out _site; do if [ -d "$d" ]; then DIR=$d; break; fi; done
          fi
          if [ -z "$DIR" ]; then
            # Never upload a repo root that isn't a plain static site (it could be private code, or a site another host builds).
            if [ ! -f index.html ] || [ -f netlify.toml ] || [ -f vercel.json ]; then
              echo "::error::Not deploying: no build output, and the repo root isn't a plain static site (no index.html, or it has netlify.toml / vercel.json, so another host builds it). Add a build script that writes dist/, build/, out/ or _site/, or keep the site on its current host."
              exit 1
            fi
            DIR=$RUNNER_TEMP/site; mkdir -p "$DIR"
            tar --exclude='*/.*' --exclude=./node_modules --exclude=./functions -cf - . | tar -xf - -C "$DIR"
          fi
          npx -y wrangler@4 pages deploy "$DIR" --project-name="$PROJECT" --branch="$GITHUB_REF_NAME" --commit-dirty=true
`;

/** What the agent knows about the owner's Cloudflare token (every site gets it, Pages or not). */
export const CF_MEMORY = `\`CLOUDFLARE_API_TOKEN\` and \`CLOUDFLARE_ACCOUNT_ID\` in your environment are the owner's Cloudflare token and account (Pages: Edit, DNS: Edit, Zone: Read, Account Settings: Read). Use them for DNS records on their zones and for this Pages project, never ask the owner for another token for those, and never print the token. They can't change redirect rules, page rules or other zone settings: for those, tell the owner exactly what to set in the Cloudflare dashboard.`;

/** The Sprite agent's memory once the site is on Pages. */
export const MANAGED = `# Managed by Agent Keyboard\n\nThis is a managed instance: it was set up and is managed at https://agentkeyboard.com/dashboard (or from Claude through the Agent Keyboard connector). You can't invite people, restart, update or delete this instance yourself. When the owner asks to add a teammate (or remove one), tell them to use Teammates on https://agentkeyboard.com/dashboard, or ask Claude with the Agent Keyboard connector (invite_teammate, by GitHub username). They get a GitHub repo invite and a join link to send.\n`;
export function pagesMemory({ sub, live, domain, git }) {
  const hosting = `Every push deploys to Cloudflare Pages ${git ? "through the project's own Git integration (Cloudflare builds each push; there's no deploy workflow, don't add one)" : "through the GitHub Actions workflow \`.github/workflows/agent-keyboard-pages.yml\`"} (about a minute after the push): \`${live}\` → https://${sub}${domain ? ` and the custom domain https://${domain} (the site's real address: use it in links, metadata and replies)` : ""}, any other branch → https://<branch>.${sub} (lowercase, \`/\` → \`-\`). ${git ? "" : "Never remove that workflow. "}The site must build to static files (Pages Functions in \`functions/\` are fine); a database has to be hosted (e.g. Supabase), not on this machine.

${CF_MEMORY}`;
  return `${MANAGED}\n# Hosting\n\n${hosting}\n`;
}

// ---- custom domains (M4) ----
const domains = (a, p) => `/accounts/${a}/pages/projects/${p}/domains`;
const ok404 = (e) => (e.status === 404 ? null : Promise.reject(e));
/** Attach `host` to the Pages project (fine if it already is). If another project in the account has it
 *  (an older site moved here), move it: otherwise its DNS points here while that project still holds it, and it goes down. */
export async function addPagesDomain(token, a, p, host) {
  // Not before the project has a live deploy (a new one's first comes from the workflow a minute later):
  // the domain would serve nothing meanwhile, and a move's approval would find no bar on it.
  for (let t = 0; t < 36; t++) {
    const ds = await cf(token, "GET", `/accounts/${a}/pages/projects/${p}/deployments`).catch(() => []);
    if (ds.some((d) => d.latest_stage?.name === "deploy" && d.latest_stage.status === "success")) break;
    await new Promise((r) => setTimeout(r, 5000));
  }
  try { return await cf(token, "POST", domains(a, p), { name: host }); } catch (e) { if (!/already/i.test(e.message)) throw e; }
  if (await cf(token, "GET", `${domains(a, p)}/${host}`).catch(ok404)) return;
  for (const o of await cf(token, "GET", `/accounts/${a}/pages/projects`))
    if (o.name !== p && o.domains?.includes(host)) await cf(token, "DELETE", `${domains(a, o.name)}/${host}`);
  await cf(token, "POST", domains(a, p), { name: host });
}
export const removePagesDomain = (token, a, p, host) => cf(token, "DELETE", `${domains(a, p)}/${host}`).catch(ok404);
/** Pages' view of the domain: { status: "active" | "pending" | …, verification_data, validation_data }. */
/** Delete a Pages project (its custom domains first): the site goes offline. */
export async function deleteProject(token, a, p) {
  for (const d of (await cf(token, "GET", domains(a, p)).catch(ok404)) ?? []) await cf(token, "DELETE", `${domains(a, p)}/${d.name}`).catch(ok404);
  await cf(token, "DELETE", `/accounts/${a}/pages/projects/${p}`).catch(ok404);
}
export const pagesDomain = (token, a, p, host) => cf(token, "GET", `${domains(a, p)}/${host}`);

/** The zone in this account that holds `host` (host itself or a parent), or null. */
export async function findZone(token, accountId, host) {
  const labels = host.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const [z] = await cf(token, "GET", `/zones?name=${labels.slice(i).join(".")}&account.id=${accountId}`);
    if (z) return z;
  }
  return null;
}

/** Point `host` at the Pages project: one proxied CNAME, replacing the name's A/AAAA/CNAME records. */
export async function pointDns(token, zoneId, host, target) {
  const recs = await cf(token, "GET", `/zones/${zoneId}/dns_records?name=${host}&per_page=50`);
  const done = recs.some((r) => r.type === "CNAME" && r.content === target);
  for (const r of recs) if (["A", "AAAA", "CNAME"].includes(r.type) && !(r.type === "CNAME" && r.content === target)) await cf(token, "DELETE", `/zones/${zoneId}/dns_records/${r.id}`);
  if (!done) await cf(token, "POST", `/zones/${zoneId}/dns_records`, { type: "CNAME", name: host, content: target, proxied: true, ttl: 1 });
}

// Public DNS (DNS-over-HTTPS), for domains whose DNS isn't on Cloudflare.
async function doh(name, type) {
  const r = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`).then((r) => r.json()).catch(() => ({}));
  return (r.Answer ?? []).map((a) => ({ ...a, name: a.name.replace(/\.$/, ""), data: String(a.data).replace(/\.$/, "") }));
}
/** A root domain (it has its own SOA) needs its DNS on Cloudflare for Pages. */
export const isApex = async (host) => (await doh(host, "SOA")).some((a) => a.type === 6 && a.name === host);
/** What `host` is a CNAME for right now, or null. */
export const cnameOf = async (host) => (await doh(host, "CNAME")).find((a) => a.type === 5)?.data ?? null;

/** Add DNS records (email's MX/TXT) to a zone, skipping any already there. Never deletes anything. */
export async function addRecords(token, zoneId, records) {
  for (const r of records) {
    const have = await cf(token, "GET", `/zones/${zoneId}/dns_records?name=${encodeURIComponent(r.name)}&type=${r.type}&per_page=50`);
    const norm = (s) => String(s).replace(/^"|"$/g, "");
    if (have.some((h) => norm(h.content) === norm(r.content))) continue;
    await cf(token, "POST", `/zones/${zoneId}/dns_records`, { ...r, proxied: false, ttl: 1 });
  }
}

// ---- buying a domain (Registrar API, beta since 2026-04): charged to the account's default card, non-refundable ----
/** Where the user buys a domain by hand (a TLD the API doesn't sell, or the one-time card / contact / agreement setup). */
export const REGISTER_URL = "https://dash.cloudflare.com/?to=/:account/domains/register";
/** Real-time availability and price for up to 20 names: [{ name, registrable, reason?, pricing?: { currency, registration_cost, renewal_cost } }]. */
export const checkDomains = async (token, a, names) => (await cf(token, "POST", `/accounts/${a}/registrar/domain-check`, { domains: names })).domains ?? [];
/** Register `name` (Cloudflare answers within ~10 s, else in_progress). Returns its state: succeeded, in_progress, action_required, blocked or failed. */
export const registerDomain = async (token, a, name) => (await cf(token, "POST", `/accounts/${a}/registrar/registrations`, { domain_name: name })).state;
export const registrationState = async (token, a, name) => (await cf(token, "GET", `/accounts/${a}/registrar/registrations/${name}/registration-status`)).state;
