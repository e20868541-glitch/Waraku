-- Whitelisted query gateway for the Waraku Hub server.
-- Only these named statements can run, and only with the server secret.
-- Keep in sync with SQLITE_STATEMENTS in server/db.js (a test checks the names).
create or replace function public.waraku_q(p_secret text, p_name text, p_args jsonb default '[]'::jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  a jsonb := coalesce(p_args, '[]'::jsonb);
  r jsonb := '[]'::jsonb;
begin
  if p_secret is null or not exists (
    select 1 from waraku.settings
    where name = 'secret_sha256'
      and value = encode(pg_catalog.sha256(convert_to(p_secret, 'UTF8')), 'hex')
  ) then
    raise exception 'forbidden' using errcode = '42501';
  end if;

  case p_name
  -- keys
  when 'key_insert' then
    insert into waraku.keys (key, type, hwid, note, created_at, duration_ms, activated_at, expires_at, ip_hash)
    values (a->>0, a->>1, a->>2, a->>3, (a->>4)::bigint, (a->>5)::bigint, (a->>6)::bigint, (a->>7)::bigint, a->>8);
  when 'key_get' then
    select coalesce(jsonb_agg(to_jsonb(k)), '[]') into r from waraku.keys k where k.key = a->>0;
  when 'key_active_free' then
    select coalesce(jsonb_agg(to_jsonb(k)), '[]') into r from (
      select * from waraku.keys where hwid = a->>0 and type = 'free' and not revoked and expires_at > (a->>1)::bigint
      order by expires_at desc limit 1) k;
  when 'key_count_ip' then
    select jsonb_build_array(jsonb_build_object('n', count(*))) into r from waraku.keys
      where ip_hash = a->>0 and type = 'free' and created_at > (a->>1)::bigint;
  when 'key_bind' then
    update waraku.keys set hwid = a->>0, activated_at = (a->>1)::bigint, expires_at = (a->>2)::bigint where id = (a->>3)::bigint;
  when 'key_touch' then
    update waraku.keys set last_used_at = (a->>0)::bigint, uses = uses + 1 where id = (a->>1)::bigint;
  when 'key_revoke' then
    with u as (update waraku.keys set revoked = (a->>0)::boolean where key = a->>1 returning key)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'key_reset_hwid' then
    with u as (update waraku.keys set hwid = null where key = a->>0 returning key)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'key_delete' then
    with u as (delete from waraku.keys where key = a->>0 returning key)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'keys_list' then
    select coalesce(jsonb_agg(to_jsonb(k)), '[]') into r from (
      select * from waraku.keys
      where (a->>0 is null or key ilike a->>0 or hwid ilike a->>0 or note ilike a->>0)
        and (a->>1 is null or type = a->>1)
        and (a->>2 is null
             or (a->>2 = 'active' and not revoked and (expires_at is null or expires_at > (a->>3)::bigint))
             or (a->>2 = 'expired' and expires_at is not null and expires_at <= (a->>3)::bigint)
             or (a->>2 = 'revoked' and revoked))
      order by created_at desc limit (a->>4)::int offset (a->>5)::int) k;
  when 'keys_count' then
    select jsonb_build_array(jsonb_build_object('n', count(*))) into r from waraku.keys
      where (a->>0 is null or key ilike a->>0 or hwid ilike a->>0 or note ilike a->>0)
        and (a->>1 is null or type = a->>1)
        and (a->>2 is null
             or (a->>2 = 'active' and not revoked and (expires_at is null or expires_at > (a->>3)::bigint))
             or (a->>2 = 'expired' and expires_at is not null and expires_at <= (a->>3)::bigint)
             or (a->>2 = 'revoked' and revoked));
  when 'purge_keys' then
    delete from waraku.keys where type = 'free' and expires_at < (a->>0)::bigint;
  -- blacklist
  when 'bl_get' then
    select coalesce(jsonb_agg(to_jsonb(b)), '[]') into r from waraku.blacklist b where b.hwid = a->>0;
  when 'bl_add' then
    insert into waraku.blacklist (hwid, reason, created_at) values (a->>0, a->>1, (a->>2)::bigint)
    on conflict (hwid) do update set reason = excluded.reason, created_at = excluded.created_at;
  when 'bl_delete' then
    with u as (delete from waraku.blacklist where hwid = a->>0 returning hwid)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'bl_list' then
    select coalesce(jsonb_agg(to_jsonb(b) order by b.created_at desc), '[]') into r from waraku.blacklist b;
  -- events / stats
  when 'event_add' then
    insert into waraku.events (type, created_at) values (a->>0, (a->>1)::bigint);
  when 'purge_events' then
    delete from waraku.events where created_at < (a->>0)::bigint;
  when 'stats' then
    select jsonb_build_array(jsonb_build_object(
      'active', (select count(*) from waraku.keys where not revoked and (expires_at > (a->>0)::bigint or (expires_at is null and hwid is not null))),
      'total', (select count(*) from waraku.keys),
      'premium', (select count(*) from waraku.keys where type <> 'free'),
      'blacklisted', (select count(*) from waraku.blacklist),
      'issued', (select count(*) from waraku.events where type = 'key_issued' and created_at > (a->>1)::bigint),
      'validations', (select count(*) from waraku.events where type = 'validate_ok' and created_at > (a->>1)::bigint),
      'started', (select count(*) from waraku.events where type = 'flow_start' and created_at > (a->>1)::bigint),
      'captcha', (select count(*) from waraku.events where type = 'captcha_pass' and created_at > (a->>1)::bigint),
      'checkpoint', (select count(*) from waraku.events where type = 'checkpoint_pass' and created_at > (a->>1)::bigint)
    )) into r;
  when 'hourly' then
    select coalesce(jsonb_agg(jsonb_build_object('h', h, 'n', n)), '[]') into r from (
      select ((a->>0)::bigint - created_at) / 3600000 as h, count(*) as n from waraku.events
      where type = 'key_issued' and created_at > (a->>1)::bigint group by 1) s;
  -- flows
  when 'flow_get' then
    select coalesce(jsonb_agg(to_jsonb(f)), '[]') into r from waraku.flows f where f.id = a->>0;
  when 'flow_insert' then
    insert into waraku.flows (id, hwid, ip_hash, stage, created_at) values (a->>0, a->>1, a->>2, 0, (a->>3)::bigint);
  when 'flow_advance' then
    update waraku.flows set stage = (a->>0)::int, cp_token = a->>1, cp_started_at = null where id = a->>2;
  when 'flow_start_cp' then
    update waraku.flows set cp_started_at = (a->>0)::bigint where id = a->>1;
  when 'flow_finish' then
    update waraku.flows set stage = (a->>0)::int, key = a->>1, cp_token = null where id = a->>2;
  when 'flow_purge' then
    delete from waraku.flows where created_at < (a->>0)::bigint;
  else
    raise exception 'unknown query %', p_name using errcode = '22023';
  end case;
  return r;
end;
$$;

revoke all on function public.waraku_q(text, text, jsonb) from public, authenticated;
grant execute on function public.waraku_q(text, text, jsonb) to anon;
