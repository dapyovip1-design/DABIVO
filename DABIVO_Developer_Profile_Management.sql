-- DABIVO: developer profile editing and self-service developer account deletion
-- Run once in Supabase SQL Editor as project owner.
-- This removes database records for the developer's apps and versions, but does NOT
-- delete Google Drive binaries or app-images objects; those need a separate storage cleanup function.

begin;

alter table public.developer_applications
  add column if not exists developer_name text,
  add column if not exists email text,
  add column if not exists bio text,
  add column if not exists status text default 'pending';

create or replace function public.update_developer_profile(
  p_developer_name text,
  p_email text,
  p_bio text
)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
begin
  if v_user_id is null then
    raise exception 'يجب تسجيل الدخول أولاً';
  end if;

  if not exists (
    select 1 from public.profiles p
    where p.id = v_user_id and p.role = 'developer'
  ) then
    raise exception 'هذا الحساب ليس حساب مطور معتمداً';
  end if;

  if nullif(trim(p_developer_name), '') is null
     or nullif(trim(p_email), '') is null
     or nullif(trim(p_bio), '') is null then
    raise exception 'يجب إدخال الاسم والبريد الإلكتروني والنبذة';
  end if;

  update public.developer_applications
  set developer_name = trim(p_developer_name),
      email = trim(p_email),
      bio = trim(p_bio)
  where user_id = v_user_id
    and status in ('approved', 'published', 'مقبول');

  if not found then
    raise exception 'لم يتم العثور على طلب مطور معتمد لهذا الحساب';
  end if;
end;
$$;

revoke all on function public.update_developer_profile(text, text, text) from public;
grant execute on function public.update_developer_profile(text, text, text) to authenticated;

create or replace function public.delete_developer_account()
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
begin
  if v_user_id is null then
    raise exception 'يجب تسجيل الدخول أولاً';
  end if;

  if not exists (
    select 1 from public.profiles p
    where p.id = v_user_id and p.role = 'developer'
  ) then
    raise exception 'هذا الحساب ليس حساب مطور معتمداً';
  end if;

  -- Remove scanner jobs first, if they exist for this developer's app versions.
  delete from public.scan_jobs sj
  using public.app_versions av, public.apps a
  where sj.version_id = av.id
    and av.app_id = a.id
    and a.developer_id = v_user_id;

  -- Remove every version and every app owned by this developer.
  delete from public.app_versions av
  using public.apps a
  where av.app_id = a.id
    and a.developer_id = v_user_id;

  delete from public.apps
  where developer_id = v_user_id;

  -- Remove the developer application/profile record, but keep the normal login account.
  delete from public.developer_applications
  where user_id = v_user_id;

  update public.profiles
  set role = 'user'
  where id = v_user_id;
end;
$$;

revoke all on function public.delete_developer_account() from public;
grant execute on function public.delete_developer_account() to authenticated;

commit;
