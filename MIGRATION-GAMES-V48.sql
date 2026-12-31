-- HeRo Shield v48 - new games for scan PINs: Rob Run, CS2, Rust, Wardogs, Rematch, Free Fire.
-- Run once in Supabase -> SQL editor. Without it, PINs for the new games come out as FiveM.
alter table public.scan_pins drop constraint if exists scan_pins_game_check;
alter table public.scan_pins add constraint scan_pins_game_check
  check (game in ('fivem','redm','minecraft','roblox','robrun','cs2','rust','wardogs','rematch','freefire'));
