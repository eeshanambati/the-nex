-- sprint F16: EXAMPLE table for the Online file check (reputation lookup). NOT APPLIED anywhere.
-- Review before running. Only the Edge Function (service role) reads it; nobody else can.

create table if not exists public.reputation_hashes (
  sha256   text primary key check (sha256 ~ '^[0-9a-f]{64}$'),
  verdict  text not null check (verdict in ('known_bad', 'known_good')),
  source   text not null,                 -- where the entry came from (see docs/DATA_SOURCES.md)
  added_at timestamptz not null default now()
);

-- Row level security on with no policies: the anon and authenticated roles cannot read or write.
alter table public.reputation_hashes enable row level security;

-- Deliberately no table of lookups: the server never records which hashes were asked about.
