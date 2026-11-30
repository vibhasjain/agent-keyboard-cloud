// Supabase Postgres is the only store (spec 34), over PostgREST with the service key, so several instances can run.
// Every table has one shape (supabase/schema.sql): id (the map key), email (whose it is: dashboard push, account
// delete), data jsonb, or sealed (AES-GCM with CLOUD_KEY) for credentials, v (a version for compare-and-swap
// updates), exp (ms; expired rows are purged), at (created).
import { randomBytes } from "node:crypto";

export function store({ url, serviceKey }, { seal, open }) {
  if (!url || !serviceKey) throw new Error("SUPABASE_URL and SUPABASE_SERVICE_KEY are required (the store is in Supabase)");
  const H = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
  async function rest(method, path, body, prefer = "return=representation") {
    for (let t = 0; ; t++) {
      const r = await fetch(`${url}/rest/v1/${path}`, { method, headers: { ...H, Prefer: prefer }, body: body && JSON.stringify(body), signal: AbortSignal.timeout(15e3) }).catch((e) => ({ status: 0, e }));
      if ((r.status === 0 || r.status >= 500) && t < 2) { await new Promise((ok) => setTimeout(ok, 300 * (t + 1))); continue; }
      if (r.status === 0) throw new Error(`supabase ${method} ${path.split("?")[0]}: ${r.e.message}`);
      const text = await r.text();
      if (r.status === 409) return null; // a duplicate id (insert raced another instance)
      if (!r.ok) throw new Error(`supabase ${method} ${path.split("?")[0]}: ${r.status} ${text.slice(0, 200)}`);
      return text ? JSON.parse(text) : [];
    }
  }
  const q = (v) => encodeURIComponent(v);
  const ver = () => randomBytes(4).readInt32BE();

  function table(name, { sealed = false, emailKey = false } = {}) {
    const pack = (id, v) => ({ id, email: (emailKey ? id : v?.email) ?? null, exp: v?.exp ?? null, ...(sealed ? { sealed: seal(JSON.stringify(v)), data: null } : { data: v, sealed: null }) });
    const unpack = (r) => {
      if (!r) return undefined;
      try { return sealed ? JSON.parse(open(r.sealed)) : r.data; } catch { console.error("db: can't open", name, r.id); return undefined; }
    };
    const live = () => `or=(exp.is.null,exp.gt.${Date.now()})`;
    const t = {
      async get(id) { return unpack((await rest("GET", `${name}?id=eq.${q(id)}&${live()}`))[0]); },
      /** Every live row, oldest first; `where` is extra PostgREST filters, e.g. `email=eq.x` or `data->>aiKey=eq.y`. */
      async all(where = "") { return (await t.rows(where)).map(([, v]) => v); },
      async rows(where = "") { return (await rest("GET", `${name}?${live()}&order=at,id${where ? `&${where}` : ""}`)).map((r) => [r.id, unpack(r)]).filter(([, v]) => v !== undefined); },
      async put(id, v) { await rest("POST", `${name}?on_conflict=id`, { ...pack(id, v), v: ver() }, "resolution=merge-duplicates,return=minimal"); return v; },
      /** Insert only if the id is free; true if this call made it. */
      async add(id, v) { return !!(await rest("POST", `${name}?on_conflict=id`, { ...pack(id, v), v: ver() }, "resolution=ignore-duplicates,return=representation"))?.length; },
      async del(id) { return !!(await rest("DELETE", `${name}?id=eq.${q(id)}`))?.length; },
      async delWhere(where) { return (await rest("DELETE", `${name}?${where}`))?.length ?? 0; },
      /** Delete and return (single use: only one caller gets it). */
      async take(id) { return unpack((await rest("DELETE", `${name}?id=eq.${q(id)}&${live()}`))?.[0]); },
      /** Read-modify-write without lost updates: fn(current) → next (undefined: leave it). Retries if another write got in between. */
      async update(id, fn) {
        for (let n = 0; n < 20; n++) {
          const row = (await rest("GET", `${name}?id=eq.${q(id)}`))[0];
          const cur = row && (!row.exp || row.exp > Date.now()) ? unpack(row) : undefined;
          const next = await fn(cur && structuredClone(cur));
          if (next === undefined) return cur;
          const body = { ...pack(id, next), v: ver() };
          const done = row ? await rest("PATCH", `${name}?id=eq.${q(id)}&v=eq.${row.v}`, body) : await rest("POST", name, body);
          if (done?.length) return next;
          await new Promise((ok) => setTimeout(ok, 20 + Math.random() * 80 * (n + 1)));
        }
        throw new Error(`db: ${name} ${id} kept changing`);
      },
      purge() { return rest("DELETE", `${name}?exp=lt.${Date.now()}`, null, "return=minimal").catch((e) => console.error("purge", name, e.message)); },
    };
    return t;
  }

  // Locks for background work that only one instance should do at a time (timers, sweeps, auto-update).
  const me = process.env.FLY_MACHINE_ID || randomBytes(6).toString("hex"); // stable across restarts, so a deploy mid-pass doesn't leave its lock held for the full term
  const locks = table("cloud_locks");
  /** Hold `name` for `ms` unless another instance holds it. true if this instance has it now. */
  async function claim(name, ms) {
    const now = Date.now(), v = { by: me, exp: now + ms };
    if ((await rest("PATCH", `cloud_locks?id=eq.${q(name)}&or=(exp.lt.${now},data->>by.eq.${me})`, { data: v, exp: v.exp, v: ver() }))?.length) return true;
    return locks.add(name, v);
  }
  const release = (name) => rest("PATCH", `cloud_locks?id=eq.${q(name)}&data->>by=eq.${me}`, { exp: 0 }, "return=minimal").catch(() => {});

  /** Supabase Realtime: call onRow(record) for each insert/update on `tableName`, from any instance. Reconnects. */
  function subscribe(tableName, onRow) {
    const ws_url = `${url.replace(/^http/, "ws")}/realtime/v1/websocket?apikey=${q(serviceKey)}&vsn=1.0.0`;
    let ref = 0;
    const connect = () => {
      const ws = new WebSocket(ws_url);
      const say = (topic, event, payload) => ws.readyState === 1 && ws.send(JSON.stringify({ topic, event, payload, ref: String(++ref) }));
      let beat;
      ws.onopen = () => {
        say(`realtime:${tableName}`, "phx_join", { config: { postgres_changes: [{ event: "*", schema: "public", table: tableName }] }, access_token: serviceKey });
        beat = setInterval(() => say("phoenix", "heartbeat", {}), 25e3);
      };
      ws.onmessage = (m) => {
        const f = JSON.parse(m.data);
        if (f.event === "postgres_changes" && f.payload?.data?.record) onRow(f.payload.data.record);
        else if (f.event === "phx_reply" && f.payload?.status === "error") console.error("realtime", tableName, JSON.stringify(f.payload.response).slice(0, 200));
        else if (f.event === "system" && f.payload?.status === "error") console.error("realtime", tableName, f.payload.message);
      };
      ws.onclose = () => { clearInterval(beat); setTimeout(connect, 3000); };
      ws.onerror = () => {};
    };
    connect();
  }

  return { table, claim, release, subscribe, me };
}
