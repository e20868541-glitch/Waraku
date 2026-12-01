create function public.waraku_runtime_q(p_secret text, p_name text, p_args jsonb)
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
  if p_name is distinct from 'runtime_access' then
    raise exception 'unknown runtime operation' using errcode = '22023';
  end if;

  with selected_game as (
    select id, version, status from waraku.games
    where status != 'hidden'
      and (place_ids = '*' or a->>0 = any(string_to_array(replace(place_ids, ' ', ''), ',')))
    order by (place_ids = '*'), sort limit 1
  ), authorized as (
    select g.id as game_id, k.expires_at
    from selected_game g cross join waraku.keys k
    where g.id = (a->>1)::bigint and g.version = (a->>2)::integer and g.status = 'working'
      and k.id = (a->>3)::bigint and k.hwid = a->>4
      and not k.revoked and k.activated_at is not null
      and (k.expires_at is null or k.expires_at > (a->>5)::bigint)
      and not exists (select 1 from waraku.blacklist b where b.hwid = a->>4)
  )
  select jsonb_agg(jsonb_build_object(
    'expires_at', k.expires_at, 'mime', f.mime, 'data', encode(f.bytes, 'base64')
  )) into result
  from authorized k
  left join waraku.assets f on f.game_id = k.game_id and f.slug = a->>6 and f.enabled
  where a->>6 is null or f.slug is not null;

  return coalesce(result, '[]'::jsonb);
end;
$$;

revoke all on function public.waraku_runtime_q(text, text, jsonb) from public, anon, authenticated;
grant execute on function public.waraku_runtime_q(text, text, jsonb) to anon, authenticated;
notify pgrst, 'reload schema';
