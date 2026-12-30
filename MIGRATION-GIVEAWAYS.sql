-- HeRo Shield v47 - giveaways shared by the Discord bot and the website.
-- Run once in Supabase → SQL Editor. The site and the bot reach these tables with the service key only.
create table if not exists giveaways (
  id               text primary key,          -- the Discord message id of the giveaway
  guild_id         text,
  channel_id       text,
  prize            text not null,
  winners          int  not null default 1,
  ends_at          timestamptz not null,
  ended            boolean not null default false,
  winner_ids       jsonb not null default '[]',
  banner           text,
  min_invites      int not null default 0,
  min_account_days int not null default 0,
  host             text,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);
create table if not exists giveaway_entries (
  giveaway_id text not null references giveaways(id) on delete cascade,
  discord_id  text not null,
  source      text not null default 'site',     -- 'site' or 'discord'
  name        text,
  avatar      text,
  created_at  timestamptz not null default now(),
  primary key (giveaway_id, discord_id)
);
create index if not exists giveaways_ends_idx on giveaways (ended, ends_at desc);
alter table giveaways enable row level security;
alter table giveaway_entries enable row level security;

-- refresh the API so it sees the new tables right away
notify pgrst, 'reload schema';
