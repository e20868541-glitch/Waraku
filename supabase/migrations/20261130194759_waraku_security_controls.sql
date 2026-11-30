-- Security state stays in the private Waraku schema and uses the existing gateway.
alter table waraku.loads add column key_id bigint;

create table waraku.admin_sessions (id text primary key, expires_at bigint not null);
create index admin_sessions_expires_idx on waraku.admin_sessions(expires_at);
create table waraku.admin_login_limits (ip_hash text primary key, expires_at bigint not null, attempts integer not null);
create index admin_login_limits_expires_idx on waraku.admin_login_limits(expires_at);
create table waraku.checkpoint_proofs (id text primary key, created_at bigint not null);
create index checkpoint_proofs_created_idx on waraku.checkpoint_proofs(created_at);

alter table waraku.admin_sessions enable row level security;
alter table waraku.admin_login_limits enable row level security;
alter table waraku.checkpoint_proofs enable row level security;
revoke all on waraku.admin_sessions, waraku.admin_login_limits, waraku.checkpoint_proofs from public, anon, authenticated;

create or replace function public.waraku_q(p_secret text, p_name text, p_args jsonb default '[]'::jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  a jsonb := coalesce(p_args, '[]'::jsonb);
  r jsonb := '[]'::jsonb;
  locked_flow waraku.flows;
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
  when 'key_use' then
    with u as (update waraku.keys k set hwid = coalesce(k.hwid, a->>0), activated_at = coalesce(k.activated_at, (a->>1)::bigint),
      expires_at = case when k.activated_at is null and k.hwid is null and k.duration_ms is not null
                        then (a->>1)::bigint + k.duration_ms else k.expires_at end,
      last_used_at = (a->>1)::bigint, uses = k.uses + 1
    where k.key = a->>2 and not k.revoked and (k.hwid is null or k.hwid = a->>0)
      and (k.expires_at is null or k.expires_at > (a->>1)::bigint)
      and not exists (select 1 from waraku.blacklist b where b.hwid = a->>0)
    returning k.*) select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'key_revoke_by_id' then
    with u as (update waraku.keys set revoked = (a->>0)::boolean where id = (a->>1)::bigint returning id)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'key_reset_hwid_by_id' then
    with u as (update waraku.keys set hwid = null where id = (a->>0)::bigint returning id)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'key_delete_by_id' then
    with u as (delete from waraku.keys where id = (a->>0)::bigint returning id)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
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
      where (a->>0 is null or key ilike a->>0 or hwid ilike a->>0 or note ilike a->>0 or ('#' || id) like a->>0)
        and (a->>1 is null or type = a->>1)
        and (a->>2 is null
             or (a->>2 = 'active' and not revoked and (expires_at is null or expires_at > (a->>3)::bigint))
             or (a->>2 = 'expired' and expires_at is not null and expires_at <= (a->>3)::bigint)
             or (a->>2 = 'revoked' and revoked))
      order by created_at desc limit (a->>4)::int offset (a->>5)::int) k;
  when 'keys_count' then
    select jsonb_build_array(jsonb_build_object('n', count(*))) into r from waraku.keys
      where (a->>0 is null or key ilike a->>0 or hwid ilike a->>0 or note ilike a->>0 or ('#' || id) like a->>0)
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
      'checkpoint', (select count(*) from waraku.events where type = 'checkpoint_pass' and created_at > (a->>1)::bigint),
      'loads', (select count(*) from waraku.loads where ok and created_at > (a->>1)::bigint),
      'games', (select count(*) from waraku.games)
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
  when 'flow_captcha' then
    with u as (update waraku.flows set stage = 1, cp_token = a->>0
      where id = a->>1 and stage = 0 and key is null returning id)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'flow_begin_checkpoint' then
    with u as (update waraku.flows set cp_started_at = coalesce(cp_started_at, (a->>0)::bigint)
      where id = a->>1 and stage = (a->>2)::int and cp_token is not distinct from (a->>3) and key is null returning cp_token)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'flow_complete_checkpoint' then
    select * into locked_flow from waraku.flows where id = a->>0 for update;
    if not found or locked_flow.key is not null or locked_flow.stage is distinct from (a->>1)::int
       or locked_flow.cp_token is distinct from (a->>2) or locked_flow.cp_started_at is distinct from (a->>3)::bigint
       or locked_flow.created_at < (a->>10)::bigint then
      return jsonb_build_array(jsonb_build_object('status', 'stale'));
    end if;
    if locked_flow.stage = (a->>4)::int then
      -- Lock the quota bucket, not the whole license table, until this RPC commits.
      perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('waraku:free:' || locked_flow.ip_hash, 0));
      if exists (select 1 from waraku.blacklist where hwid = locked_flow.hwid) then
        return jsonb_build_array(jsonb_build_object('status', 'blacklisted'));
      end if;
      if (select count(*) from waraku.keys where ip_hash = locked_flow.ip_hash and type = 'free'
          and created_at > (a->>7)::bigint - 86400000) >= (a->>9)::int then
        return jsonb_build_array(jsonb_build_object('status', 'quota'));
      end if;
    end if;
    if (a->>11) is not null then
      insert into waraku.checkpoint_proofs (id, created_at) values (a->>11, (a->>7)::bigint) on conflict do nothing;
      if not found then return jsonb_build_array(jsonb_build_object('status', 'bypass')); end if;
    end if;
    if locked_flow.stage = (a->>4)::int then
      insert into waraku.keys (key, type, hwid, created_at, duration_ms, activated_at, expires_at, ip_hash)
        values (a->>6, 'free', locked_flow.hwid, (a->>7)::bigint, (a->>8)::bigint, (a->>7)::bigint,
                (a->>7)::bigint + (a->>8)::bigint, locked_flow.ip_hash);
      insert into waraku.events (type, created_at) values ('key_issued', (a->>7)::bigint);
    end if;
    update waraku.flows set stage = locked_flow.stage + 1, key = a->>6, cp_token = a->>5, cp_started_at = null where id = locked_flow.id;
    insert into waraku.events (type, created_at) values ('checkpoint_pass', (a->>7)::bigint);
    r := jsonb_build_array(jsonb_build_object('status', 'ok'));
  when 'flow_purge' then
    delete from waraku.flows f where f.created_at < (a->>0)::bigint and (f.key is null or not exists (
      select 1 from waraku.keys k where k.key = f.key and not k.revoked
        and k.expires_at > coalesce((a->>1)::bigint, (a->>0)::bigint + 1800000)));
  when 'purge_proofs' then
    delete from waraku.checkpoint_proofs where created_at < (a->>0)::bigint;
  when 'admin_session_insert' then
    insert into waraku.admin_sessions (id, expires_at) values (a->>0, (a->>1)::bigint);
  when 'admin_session_get' then
    select coalesce(jsonb_agg(jsonb_build_object('id', id)), '[]') into r
      from waraku.admin_sessions where id = a->>0 and expires_at > (a->>1)::bigint;
  when 'admin_session_delete' then
    delete from waraku.admin_sessions where id = a->>0;
  when 'admin_session_purge' then
    delete from waraku.admin_sessions where expires_at <= (a->>0)::bigint;
  when 'admin_login_attempt' then
    with u as (insert into waraku.admin_login_limits as l (ip_hash, expires_at, attempts)
      values (a->>0, (a->>1)::bigint, 1) on conflict (ip_hash) do update set
        attempts = case when l.expires_at <= (a->>2)::bigint then 1 else least(11, l.attempts + 1) end,
        expires_at = case when l.expires_at <= (a->>2)::bigint then excluded.expires_at else l.expires_at end
      returning attempts, expires_at) select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'admin_login_purge' then
    delete from waraku.admin_login_limits where expires_at <= (a->>0)::bigint;
  -- games & scripts
  when 'games_public' then
    select coalesce(jsonb_agg(to_jsonb(g)), '[]') into r from (
      select id, name, status, features, sort from waraku.games where status <> 'hidden' order by sort, lower(name)) g;
  when 'games_admin' then
    select coalesce(jsonb_agg(to_jsonb(g)), '[]') into r from (
      select id, name, place_ids, status, features, sort, version, updated_at, length(script) as script_size
      from waraku.games order by sort, lower(name)) g;
  when 'game_get' then
    select coalesce(jsonb_agg(to_jsonb(g)), '[]') into r from waraku.games g where g.id = (a->>0)::bigint;
  when 'game_insert' then
    with u as (insert into waraku.games (name, place_ids, status, features, script, sort, updated_at)
               values (a->>0, a->>1, a->>2, a->>3, a->>4, (a->>5)::int, (a->>6)::bigint) returning id)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'game_update' then
    with u as (update waraku.games set name = a->>1, place_ids = a->>2, status = a->>3, features = a->>4,
               sort = (a->>5)::int, updated_at = (a->>6)::bigint, script = coalesce(a->>7, script),
               version = version + ((a->>7) is not null)::int where id = (a->>0)::bigint returning id)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'game_set_script' then
    with u as (update waraku.games set script = a->>1, version = version + 1, updated_at = (a->>2)::bigint
               where id = (a->>0)::bigint returning id, version)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'game_delete' then
    with u as (delete from waraku.games where id = (a->>0)::bigint returning id)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  when 'game_for_place' then
    select coalesce(jsonb_agg(to_jsonb(g)), '[]') into r from (
      select id, name, status, version, script from waraku.games
      where status <> 'hidden'
        and (place_ids = '*' or (',' || replace(place_ids, ' ', '') || ',') like ('%,' || (a->>0) || ',%'))
      order by (place_ids = '*'), sort limit 1) g;
  -- changelog
  when 'changelog_list' then
    select coalesce(jsonb_agg(to_jsonb(c)), '[]') into r from (
      select id, version, date, changes from waraku.changelog order by date desc, created_at desc limit 50) c;
  when 'changelog_insert' then
    insert into waraku.changelog (version, date, changes, created_at) values (a->>0, a->>1, a->>2, (a->>3)::bigint);
  when 'changelog_delete' then
    with u as (delete from waraku.changelog where id = (a->>0)::bigint returning id)
    select coalesce(jsonb_agg(to_jsonb(u)), '[]') into r from u;
  -- site settings
  when 'settings_all' then
    select coalesce(jsonb_agg(jsonb_build_object('name', name, 'value', value)), '[]') into r from waraku.site_settings;
  when 'setting_set' then
    insert into waraku.site_settings (name, value, updated_at) values (a->>0, a->>1, (a->>2)::bigint)
    on conflict (name) do update set value = excluded.value, updated_at = excluded.updated_at;
  -- script load log
  when 'load_add' then
    insert into waraku.loads (fp, game_id, place_id, ok, reason, ip_hash, created_at, key_id)
    values (a->>2, (a->>3)::bigint, a->>4, (a->>5)::boolean, a->>6, a->>7, (a->>8)::bigint, (a->>9)::bigint);
  when 'loads_list' then
    select coalesce(jsonb_agg(to_jsonb(l)), '[]') into r from (
      select l.id, l.fp, l.game_id, g.name as game_name, l.place_id, l.ok, l.reason, l.created_at,
             coalesce(l.key_id, k.id) as key_id
      from waraku.loads l left join waraku.games g on g.id = l.game_id
      left join waraku.keys k on k.key = l.key
      where (a->>0 is null or l.fp ilike a->>0)
      order by l.created_at desc limit (a->>1)::int) l;
  when 'purge_loads' then
    delete from waraku.loads where created_at < (a->>0)::bigint;
  else
    raise exception 'unknown query %', p_name using errcode = '22023';
  end case;
  return r;
end;
$$;

revoke all on function public.waraku_q(text, text, jsonb) from public, authenticated;
grant execute on function public.waraku_q(text, text, jsonb) to anon;
