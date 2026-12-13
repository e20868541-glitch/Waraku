create table waraku.http_rate_windows (
  id text primary key,
  expires_at bigint not null,
  hits integer not null check (hits > 0)
);
create index http_rate_windows_expires_idx on waraku.http_rate_windows (expires_at);
alter table waraku.http_rate_windows enable row level security;
revoke all on waraku.http_rate_windows from public, anon, authenticated;

-- The gateway authenticates the backend before touching private counters.
create function public.waraku_rate_q(p_secret text, p_name text, p_args jsonb)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  counters jsonb := p_args->0;
  window_end bigint;
  entry jsonb;
  bucket_id text;
  ceiling integer;
  bucket_hits integer;
  results jsonb := '[]'::jsonb;
begin
  if p_secret is null or not exists (
    select 1 from waraku.settings
    where name = 'secret_sha256'
      and value = pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_secret, 'UTF8')), 'hex')
  ) then
    raise exception 'forbidden' using errcode = '42501';
  end if;

  if p_name is distinct from 'http_budget' or jsonb_typeof(counters) is distinct from 'array' then
    raise exception 'invalid budget request' using errcode = '22023';
  end if;
  window_end := (p_args->>1)::bigint;
  if window_end is null or window_end <= 0 or mod(window_end, 60000) <> 0
      or jsonb_array_length(counters) not between 1 and 2 then
    raise exception 'invalid budget window' using errcode = '22023';
  end if;

  -- Bounded cleanup, without waiting on counters being accessed concurrently.
  if random() < 0.02 then
    delete from waraku.http_rate_windows
    where id in (
      select id from waraku.http_rate_windows
      where expires_at < window_end - 60000
      order by expires_at, id limit 512 for update skip locked
    );
  end if;

  for entry in select value from jsonb_array_elements(counters) order by value->>'id' loop
    bucket_id := entry->>'id';
    ceiling := (entry->>'limit')::integer;
    if bucket_id is null or bucket_id !~ '^[A-Za-z0-9_-]{43}$'
        or ceiling is null or ceiling not between 1 and 1000 then
      raise exception 'invalid budget counter' using errcode = '22023';
    end if;

    insert into waraku.http_rate_windows as b (id, expires_at, hits)
    values (bucket_id, window_end, 1)
    on conflict (id) do update set
      hits = case when excluded.expires_at > b.expires_at then 1 else least(ceiling + 2, b.hits + 1) end,
      expires_at = greatest(b.expires_at, excluded.expires_at)
    returning hits into bucket_hits;

    results := results || jsonb_build_array(jsonb_build_object('id', bucket_id, 'hits', bucket_hits));
  end loop;

  return results;
end;
$$;

revoke all on function public.waraku_rate_q(text, text, jsonb) from public, anon, authenticated;
grant execute on function public.waraku_rate_q(text, text, jsonb) to anon, authenticated;
notify pgrst, 'reload schema';
