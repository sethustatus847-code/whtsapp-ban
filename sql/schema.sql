create extension if not exists pgcrypto;
create table if not exists public.access_keys (
 id uuid primary key default gen_random_uuid(), key_hash text not null unique,
 label text, created_at timestamptz not null default now(), created_by text,
 expires_at timestamptz, revoked_at timestamptz, used_at timestamptz,
 bound_ip_hash text, session_hash text
);
create table if not exists public.reports (
 id uuid primary key default gen_random_uuid(),
 access_key_id uuid not null references public.access_keys(id) on delete restrict,
 target_number text not null, reporter_name text not null,
 reporter_number text not null, recipient_email text not null,
 incident_summary text not null, created_at timestamptz not null default now()
);
create index if not exists reports_access_key_created_idx on public.reports(access_key_id,created_at desc);
alter table public.access_keys enable row level security;
alter table public.reports enable row level security;
revoke all on public.access_keys from anon, authenticated;
revoke all on public.reports from anon, authenticated;
comment on table public.access_keys is 'Only SHA-256 hashes of access keys are stored.';
comment on table public.reports is 'User-entered report drafts; no evidence files are stored.';
