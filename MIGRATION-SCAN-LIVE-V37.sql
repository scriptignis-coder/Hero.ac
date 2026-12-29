-- HeRo Shield v37 - live scan progress + scan summary
-- Run once in Supabase > SQL Editor. Safe to run again.
-- Without it the site keeps working as before; the live bar and the names/avatars in the
-- scan list only appear once these columns exist.

alter table public.scan_pins add column if not exists started_at  timestamptz;
alter table public.scan_pins add column if not exists beat_at     timestamptz;
alter table public.scan_pins add column if not exists starts      integer default 0;
alter table public.scan_pins add column if not exists progress    integer;
alter table public.scan_pins add column if not exists step        text;
alter table public.scan_pins add column if not exists summary     jsonb;
alter table public.scan_pins add column if not exists finished_at timestamptz;

-- fill the summary of scans already done, so old rows show names and counts too
update public.scan_pins p set summary = jsonb_build_object(
  'det',  coalesce(jsonb_array_length(p.report->'Detections'), 0),
  'high', (select count(*) from jsonb_array_elements(coalesce(p.report->'Detections','[]'::jsonb)) d where (d->>'Severity') in ('2','High')),
  'warn', coalesce(jsonb_array_length(p.report->'Warnings'), 0),
  'dur',  round(coalesce((p.report->>'DurationSeconds')::numeric, 0)),
  'discord', p.report->>'DiscordId',
  'steam', p.report->'SteamAccounts'->>0,
  'os', p.report->'System'->>'Os',
  'version', p.report->>'ScannerVersion'
)
where p.used = true and p.report is not null and p.summary is null
  and jsonb_typeof(coalesce(p.report->'Detections','[]'::jsonb)) = 'array'
  and jsonb_typeof(coalesce(p.report->'Warnings','[]'::jsonb)) = 'array';
