-- Waraku Hub key system. Tables live in a private schema the public API cannot see.
create schema if not exists waraku;
revoke all on schema waraku from public, anon, authenticated;

create table waraku.keys (
  id bigint generated always as identity primary key,
  key text not null unique,
  type text not null default 'free' check (type in ('free','premium','lifetime')),
  hwid text,
  note text,
  created_at bigint not null,
  duration_ms bigint,
  activated_at bigint,
  expires_at bigint,
  revoked boolean not null default false,
  last_used_at bigint,
  uses integer not null default 0,
  ip_hash text
);
create index keys_hwid_idx on waraku.keys(hwid);
create index keys_expires_idx on waraku.keys(expires_at);
create index keys_ip_idx on waraku.keys(ip_hash, created_at);

create table waraku.flows (
  id text primary key,
  hwid text not null,
  ip_hash text not null,
  stage integer not null default 0,
  cp_token text,
  cp_started_at bigint,
  created_at bigint not null,
  key text
);
create index flows_created_idx on waraku.flows(created_at);

create table waraku.blacklist (
  hwid text primary key,
  reason text,
  created_at bigint not null
);

create table waraku.events (
  id bigint generated always as identity primary key,
  type text not null,
  created_at bigint not null
);
create index events_idx on waraku.events(type, created_at);

-- Server secret (sha256 hash only). The website sends the secret with every call.
-- Set it with:  insert into waraku.settings values ('secret_sha256', '<sha256 hex of WARAKU_DB_SECRET>');
create table waraku.settings (name text primary key, value text not null);

alter table waraku.keys enable row level security;
alter table waraku.flows enable row level security;
alter table waraku.blacklist enable row level security;
alter table waraku.events enable row level security;
alter table waraku.settings enable row level security;
