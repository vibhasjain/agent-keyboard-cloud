// Fly.io through auth.md (https://fly.io/auth.md, service_auth) and the Sprites REST API.
// We keep only the user's identity_assertion; mint() gets 24 h tokens from it, reused for an hour.

const FLY = "https://fly.io";

async function json(res, what) {
  const body = await res.text();
  let data;
  try {
    data = body ? JSON.parse(body) : {};
  } catch {
    data = { raw: body.slice(0, 300) };
  }
  if (!res.ok) {
    const err = new Error(`${what}: ${res.status} ${data.error ?? data.message ?? data.raw ?? ""}`.trim());
    err.status = res.status;
    err.code = data.error;
    throw err;
  }
  return data;
}

/** Step 3: register for `email`. Returns { claim_token, claim: { user_code, verification_uri, interval, ... } }. */
export async function register(email) {
  const res = await fetch(`${FLY}/agent/identity`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ type: "service_auth", login_hint: email }),
  });
  return json(res, "fly register");
}

async function token(params) {
  const res = await fetch(`${FLY}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params),
  });
  return json(res, "fly token");
}

/** Step 4: one poll. Returns the credentials, or null while the user hasn't confirmed yet. */
export async function pollClaim(claimToken) {
  try {
    return await token({ grant_type: "urn:workos:agent-auth:grant-type:claim", claim_token: claimToken });
  } catch (e) {
    if (e.code === "authorization_pending" || e.code === "slow_down" || e.status === 503) return null;
    throw e;
  }
}

/** Step 5: { access_token, sprites_token, sprites_api } from the stored assertion. The tokens last 24 h, so one
 *  mint serves an assertion for an hour: minting on every call (dashboard polls, anymcp) got the account rate-limited. */
const minted = new Map(); // assertion → { at, p }
let onDead = () => {};
/** Called with an assertion Fly rejected outright (revoked or expired, not rate-limited or down). */
export const whenDead = (f) => (onDead = f);
/** fresh: re-check with Fly unless minted in the last 5 min (a Sprites call just got a 401, or anymcp says it's dead). */
export function mint(identityAssertion, fresh = false) {
  const c = minted.get(identityAssertion);
  if (c && Date.now() - c.at < (fresh ? 300e3 : 3600e3)) return c.p;
  const p = token({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: identityAssertion });
  minted.set(identityAssertion, { at: Date.now(), p });
  p.catch((e) => {
    if (minted.get(identityAssertion)?.p === p) minted.delete(identityAssertion);
    if (e.code === "invalid_grant" || e.status === 401) onDead(identityAssertion);
  });
  return p;
}

/** A Sprites API client for one set of minted tokens. */
export function sprites({ sprites_api, sprites_token }) {
  const call = async (method, path, body) =>
    json(
      await fetch(`${sprites_api}${path}`, {
        method,
        headers: { Authorization: `Bearer ${sprites_token}`, ...(body ? { "Content-Type": "application/json" } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      }),
      `sprites ${method} ${path}`,
    );
  return {
    get: (name) => call("GET", `/sprites/${name}`).then((d) => d.data ?? d),
    create: (name) => call("POST", "/sprites", { name }).then((d) => d.data ?? d),
    remove: (name) => call("DELETE", `/sprites/${name}`),
    setPublic: (name) => call("PUT", `/sprites/${name}`, { url_settings: { auth: "public" } }),
    createConnection: (body) => call("POST", "/oauth/connections/custom_api", body).then((d) => d.connection ?? d.data ?? d),
    connections: () => call("GET", "/oauth/connections").then((d) => d.connections ?? d.data ?? d),
    removeConnection: (id) => call("DELETE", `/oauth/connections/${id}`),
    /** Where this account's Sprites reach connection `id`: Sprites 2 accounts (new ones) only via http://sprite.internal,
     *  older ones only via https://api.sprites.dev. The connection's usage snippet says which. */
    async gateway(id) {
      const c = await call("GET", `/oauth/connections/${id}`);
      const s2 = /http:\/\/sprite\.internal\//.test((c.connection ?? c).usage_snippet ?? "");
      return `${s2 ? "http://sprite.internal" : "https://api.sprites.dev"}/v1/gateway/custom_api/${id}`;
    },
    setPolicy: (id, namePrefix) => call("PUT", `/oauth/connections/${id}`, { access_policy: { name_prefix: namePrefix } }),
    /** Start `bash -c script` as a detachable session and disconnect once it exists; it keeps running on the
     *  Sprite (and, while it prints, keeps the Sprite awake) up to maxRun after we leave. */
    detach(name, script, { maxRun = "3h" } = {}) {
      const q = new URLSearchParams([["cmd", "bash"], ["cmd", "-c"], ["cmd", script], ["max_run_after_disconnect", maxRun]]);
      const ws = new WebSocket(`${sprites_api.replace(/^http/, "ws")}/sprites/${name}/exec?${q}`, { headers: { Authorization: `Bearer ${sprites_token}` } });
      return new Promise((resolve, reject) => {
        const t = setTimeout(() => (ws.close(), reject(new Error(`detach on ${name}: no session after 60 s`))), 60e3);
        ws.onmessage = (m) => typeof m.data === "string" && m.data.includes('"session_info"') && (clearTimeout(t), ws.close(), resolve());
        ws.onerror = (e) => (clearTimeout(t), reject(new Error(`detach on ${name}: ${e.message ?? "websocket error"}`)));
        ws.onclose = () => (clearTimeout(t), reject(new Error(`detach on ${name}: closed before the session started`)));
      });
    },
    /** Run `bash -lc script` on the Sprite. Returns { out, code }; throws on a non-zero exit. */
    async exec(name, script, { timeoutMs = 15 * 60_000 } = {}) {
      const q = new URLSearchParams([["cmd", "bash"], ["cmd", "-lc"], ["cmd", script]]);
      const res = await fetch(`${sprites_api}/sprites/${name}/exec?${q}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${sprites_token}` },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) await json(res, `sprites exec ${name}`);
      // The body is framed: 0x01 stdout / 0x02 stderr markers, then 0x03 <exit code> at the end.
      let buf = Buffer.from(await res.arrayBuffer());
      let code = null;
      if (buf.length >= 2 && buf[buf.length - 2] === 3) {
        code = buf[buf.length - 1];
        buf = buf.subarray(0, -2);
      }
      const out = Buffer.from(buf.filter((b) => b !== 1 && b !== 2))
        .toString("utf8")
        .split("\n")
        .filter((l) => !l.includes("bind: warning: line editing not enabled"))
        .join("\n")
        .trim();
      if (code !== 0) throw new Error(`exec on ${name} exited ${code}: ${out.slice(-800)}`);
      return { out, code };
    },
  };
}
