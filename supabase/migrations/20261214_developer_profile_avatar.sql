-- DABIVO developer account avatar
begin;

alter table public.developer_applications
  add column if not exists avatar_url text;

create or replace function public.get_public_developer_avatar(p_developer_id uuid)
returns text
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select da.avatar_url
  from public.developer_applications da
  join public.profiles p on p.id = da.user_id and p.role = 'developer'
  where da.user_id = p_developer_id
    and da.status in ('approved', 'published', 'مقبول')
    and exists (
      select 1 from public.apps a
      where a.developer_id = da.user_id and a.status = 'published'
    )
  order by da.created_at desc
  limit 1;
$$;

create or replace function public.update_developer_avatar(p_avatar_url text)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_url text := nullif(trim(p_avatar_url), '');
begin
  if v_user_id is null then
    raise exception 'يجب تسجيل الدخول أولًا';
  end if;

  if v_url is null then
    raise exception 'رابط الصورة غير صالح';
  end if;

  if length(v_url) > 2000 or v_url !~ '^https://'
  then
    raise exception 'رابط الصورة غير صالح';
  end if;

  if not exists (
    select 1 from public.profiles
    where id = v_user_id and role = 'developer'
  ) then
    raise exception 'هذه الميزة متاحة لحسابات المطورين المعتمدة فقط';
  end if;

  update public.developer_applications
  set avatar_url = v_url
  where user_id = v_user_id
    and status in ('approved', 'published', 'مقبول');

  if not found then
    raise exception 'لم يتم العثور على صفحة مطور معتمدة لهذا الحساب';
  end if;

  return true;
end;
$$;

revoke all on function public.get_public_developer_avatar(uuid) from public;
revoke all on function public.update_developer_avatar(text) from public;

grant execute on function public.get_public_developer_avatar(uuid) to anon, authenticated;
grant execute on function public.update_developer_avatar(text) to authenticated;

commit;
