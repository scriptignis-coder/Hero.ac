-- HWID ban database (v4.33). Run once in Supabase → SQL editor.
create table if not exists hwid_bans (
  id uuid primary key default gen_random_uuid(),
  license_id uuid not null,
  idents text[] not null,
  reason text,
  player_discord text,
  player_name text,
  created_by text,
  created_at timestamptz not null default now(),
  active boolean not null default true
);

-- fast lookup of a license's active bans
create index if not exists hwid_bans_license_active on hwid_bans (license_id) where active;
-- overlap search support
create index if not exists hwid_bans_idents on hwid_bans using gin (idents);
