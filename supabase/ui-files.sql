-- Run once after the assets gateway migration. Provision each file as gzip
-- of the original UTF-8 bytes. Pin its uncompressed SHA-256 in server/lib/ui-files.js.
-- SQLite development uses the same gzip bytes encoded as base64 in ui_files.data.
create table waraku.ui_files (
  name text primary key check (name in ('ZeninUi','LucideIcons')),
  packed bytea not null check(octet_length(packed) between 1 and 1048576)
);
alter table waraku.ui_files enable row level security;
revoke all on waraku.ui_files from public, anon, authenticated;
do $migration$
declare
  definition text := pg_get_functiondef('public.waraku_asset_q(text,text,jsonb)'::regprocedure);
  marker text := 'when ''asset_list'' then';
begin
  if position(marker in definition)=0 then raise exception 'Unexpected gateway'; end if;
  execute replace(definition,marker,$branch$when 'asset_ui_files' then
    select jsonb_agg(jsonb_build_object('name',name,'data',encode(packed,'base64'))) into result
    from waraku.ui_files;
  when 'asset_list' then$branch$);
end
$migration$;
