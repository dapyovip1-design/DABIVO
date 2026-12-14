-- DABIVO: secure read-only review feed for administrators
begin;

create or replace function public.admin_get_recent_app_reviews()
returns table (
  id uuid,
  app_id uuid,
  rating smallint,
  comment text,
  created_at timestamptz,
  developer_reply text,
  reviewer_name text
)
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
begin
  if auth.uid() is null or not exists (
    select 1
    from public.profiles p
    where p.id = auth.uid()
      and p.role = 'admin'
  ) then
    raise exception 'غير مصرح: هذه البيانات متاحة للإدارة فقط'
      using errcode = '42501';
  end if;

  return query
  select r.id,
         r.app_id,
         r.rating,
         r.comment,
         r.created_at,
         r.developer_reply,
         coalesce(nullif(trim(p.display_name), ''), 'مستخدم DABIVO')::text
  from public.app_reviews r
  left join public.profiles p on p.id = r.user_id
  order by r.created_at desc
  limit 100;
end;
$$;

revoke all on function public.admin_get_recent_app_reviews() from public, anon;
grant execute on function public.admin_get_recent_app_reviews() to authenticated;

commit;
