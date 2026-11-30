// Spec 34: the one-off move from the volume's JSON files into Supabase. Runs at boot, once ever: the first instance to
// claim the "imported-files" lock does it. The files stay on the volume as a fallback; nothing reads them afterwards.
import { existsSync, readFileSync } from "node:fs";

export async function importFiles({ db, DATA, open, tables: t }) {
  const has = (f) => existsSync(`${DATA}/${f}`), read = (f) => readFileSync(`${DATA}/${f}`, "utf8");
  if (!["instances.json", "users.json", "accounts.json", "oauth.json"].some(has)) return; // a fresh install: nothing to bring
  const locks = db.table("cloud_locks");
  if (!(await locks.add("imported-files", { by: db.me, at: new Date().toISOString() }))) return;
  try {
    const sealed = (f) => (has(f) ? JSON.parse(open(read(f))) : {});
    const n = {};
    const put = async (name, table, entries) => { for (const [k, v] of entries) await table.put(k, v); n[name] = entries.length; };
    await put("instances", t.insts, (has("instances.json") ? JSON.parse(read("instances.json")) : []).map((i) => [i.id, i]));
    await put("users", t.users, Object.entries(sealed("users.json")));
    await put("cloudflare", t.cfs, Object.entries(sealed("cloudflare.json")));
    await put("resend", t.resends, Object.entries(sealed("resend.json")));
    await put("accounts", t.accts, Object.entries(sealed("accounts.json")));
    const fb = has("feedback.jsonl") ? read("feedback.jsonl").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
    await put("feedback", t.feedbacks, fb.map((r) => (r.reply ? [`${r.reply}.reply.${Date.parse(r.at)}`, r] : [r.id, { ...r, email: r.owner }])));
    const o = sealed("oauth.json"), T = (name, sealedRows) => db.table(`cloud_mcp_${name}`, { sealed: sealedRows });
    await put("mcp clients", T("clients", false), Object.entries(o.clients ?? {}));
    for (const k of ["access", "refresh", "sites", "users"]) await put(`mcp ${k}`, T(k, true), Object.entries(o[k] ?? {}));
    if (o.jwk) await T("keys", true).put("jwk", o.jwk);
    console.log("imported the volume's files into Supabase:", JSON.stringify(n));
  } catch (e) {
    await locks.del("imported-files"); // the next boot tries again (puts are upserts, so nothing doubles)
    throw e;
  }
}
