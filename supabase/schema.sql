-- The cloud app's store (spec 34). Run once in the Supabase SQL editor (or `supabase db query`); safe to re-run.
-- Service key only: RLS is on with no policies, so the anon and user keys see nothing.
do $$
declare t text;
begin
  foreach t in array array[
    'cloud_instances', 'cloud_users', 'cloud_cloudflare', 'cloud_resend', 'cloud_accounts', 'cloud_feedback',
    'cloud_flows', 'cloud_switches', 'cloud_states', 'cloud_revs', 'cloud_locks',
    'cloud_mcp_clients', 'cloud_mcp_access', 'cloud_mcp_refresh', 'cloud_mcp_sites', 'cloud_mcp_users',
    'cloud_mcp_codes', 'cloud_mcp_sent', 'cloud_mcp_bar', 'cloud_mcp_keys', 'cloud_mcp_grants', 'cloud_telegram', 'cloud_approvals'
  ] loop
    execute format('create table if not exists public.%I (id text primary key, email text, data jsonb, sealed text, v int not null default 0, exp bigint, at timestamptz not null default now())', t);
    execute format('alter table public.%I enable row level security', t);
    execute format('create index if not exists %I on public.%I (email)', t || '_email', t);
  end loop;
end $$;
-- The minute wake pass reads only the Sprites that are due (src/server.mjs, every("wake")).
create index if not exists cloud_instances_wake on public.cloud_instances ((data->>'wakeAt')) where data->>'wakeAt' is not null;
-- "Shared with you" (spec 40 M3): the sites where someone is a teammate, by data->'team' @> [{"email":…}].
create index if not exists cloud_instances_team on public.cloud_instances using gin ((data->'team') jsonb_path_ops);
-- Dashboard push: every instance listens to cloud_revs (one row per user, bumped on each change) over Realtime.
do $$ begin
  alter publication supabase_realtime add table public.cloud_revs;
exception when duplicate_object then null; end $$;
