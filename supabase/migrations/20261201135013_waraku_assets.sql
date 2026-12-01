create table waraku.assets (
  game_id bigint not null references waraku.games(id) on delete cascade,
  slug text not null check (slug ~ '^[a-z0-9][a-z0-9_-]{0,62}\.(png|jpe?g|webp)$'),
  mime text not null check (mime in ('image/png','image/jpeg','image/webp')),
  bytes bytea not null check (octet_length(bytes) between 1 and 1048576),
  sha256 text generated always as (encode(pg_catalog.sha256(bytes), 'hex')) stored,
  enabled boolean not null default true,
  updated_at bigint not null,
  primary key (game_id, slug)
);
alter table waraku.assets enable row level security;
revoke all on table waraku.assets from public, anon, authenticated;

create function public.waraku_asset_q(p_secret text, p_name text, p_args jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  a jsonb := p_args;
  result jsonb;
begin
  if p_secret is null or not exists (
    select 1 from waraku.settings
    where name = 'secret_sha256'
      and value = encode(pg_catalog.sha256(convert_to(p_secret, 'UTF8')), 'hex')
  ) then
    raise exception 'forbidden' using errcode = '42501';
  end if;

  case p_name
  when 'asset_list' then
    select jsonb_agg(to_jsonb(asset_rows) order by asset_rows.game_id, asset_rows.slug) into result from (
      select g.name as game_name, f.game_id, f.slug, f.mime, octet_length(f.bytes) as size,
             f.sha256, f.enabled, f.updated_at
      from waraku.assets f join waraku.games g on g.id = f.game_id
    ) asset_rows;
  when 'asset_put' then
    with saved as (
      insert into waraku.assets(game_id, slug, mime, bytes, updated_at)
      select id, a->>1, a->>2, decode(a->>3, 'base64'), (a->>6)::bigint
      from waraku.games where id = (a->>0)::bigint
      on conflict (game_id, slug) do update
        set mime = excluded.mime, bytes = excluded.bytes, updated_at = excluded.updated_at
      returning game_id, slug, sha256, enabled
    )
    select jsonb_agg(to_jsonb(saved)) into result from saved;
  when 'asset_enabled' then
    with changed as (
      update waraku.assets set enabled = (a->>2)::boolean, updated_at = (a->>3)::bigint
      where game_id = (a->>0)::bigint and slug = a->>1 returning slug
    )
    select jsonb_agg(to_jsonb(changed)) into result from changed;
  when 'asset_admin_read' then
    select jsonb_agg(jsonb_build_object('mime', mime, 'data', encode(bytes, 'base64'))) into result
    from waraku.assets where game_id = (a->>0)::bigint and slug = a->>1;
  when 'asset_read' then
    select jsonb_agg(jsonb_build_object('mime', f.mime, 'data', encode(f.bytes, 'base64'))) into result
    from waraku.assets f
    join (
      select id, status from waraku.games
      where status != 'hidden'
        and (place_ids = '*' or a->>0 = any(string_to_array(replace(place_ids, ' ', ''), ',')))
      order by (place_ids = '*'), sort limit 1
    ) g on g.id = f.game_id and g.status = 'working'
    where f.slug = a->>1 and f.enabled
      and exists (select 1 from waraku.keys k where k.key = a->>2 and k.hwid = a->>3
        and not k.revoked and k.activated_at is not null and (k.expires_at is null or k.expires_at > (a->>4)::bigint))
      and not exists (select 1 from waraku.blacklist b where b.hwid = a->>3);
  else
    raise exception 'unknown asset operation' using errcode = '22023';
  end case;
  return coalesce(result, '[]'::jsonb);
end;
$$;

revoke all on function public.waraku_asset_q(text, text, jsonb) from public, anon, authenticated;
grant execute on function public.waraku_asset_q(text, text, jsonb) to anon, authenticated;
notify pgrst, 'reload schema';
