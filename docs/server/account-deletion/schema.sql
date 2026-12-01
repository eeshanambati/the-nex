-- sprint F2: account deletion request. Example SQL for the Supabase project, kept in the repository for review.
-- NOT APPLIED. See docs/server/account-deletion/README.md.
--
-- One row per deletion request: who (user id only, no email) and when, plus when it was completed.
-- Only the Edge Function (service role) writes it; the app and signed-in users cannot read or change it.

create table if not exists public.account_deletion_requests (
  id           bigint generated always as identity primary key,
  user_id      uuid        not null,
  requested_at timestamptz not null default now(),
  completed_at timestamptz
);

alter table public.account_deletion_requests enable row level security;
-- No policies on purpose: anon and authenticated roles get no access; the service role bypasses RLS.
revoke all on public.account_deletion_requests from anon, authenticated;

-- Optional, after checking the real column names of the device_sync migration: make the synced rows go
-- with the account. Example only (adjust "user_id" to the actual owner column):
-- alter table public.devices
--   drop constraint if exists devices_user_id_fkey,
--   add constraint devices_user_id_fkey foreign key (user_id) references auth.users (id) on delete cascade;
-- alter table public.device_commands
--   drop constraint if exists device_commands_user_id_fkey,
--   add constraint device_commands_user_id_fkey foreign key (user_id) references auth.users (id) on delete cascade;
