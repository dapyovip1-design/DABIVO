-- DABIVO developer app feedback: downloads, ratings, replies and moderation
begin;

alter table public.app_reviews
  add column if not exists developer_reply text,
  add column if not exists developer_replied_at timestamptz;

create index if not exists downloads_app_id_idx
  on public.downloads(app_id);

drop function if exists public.get_public_app_reviews(uuid);

create function public.get_public_app_reviews(p_app_id uuid)
returns table (
  id uuid,
  user_id uuid,
  reviewer_name text,
  rating smallint,
  comment text,
  created_at timestamptz,
  developer_reply text,
  developer_replied_at timestamptz
)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select r.id,
         r.user_id,
         coalesce(nullif(trim(p.display_name), ''), 'مستخدم DABIVO'),
         r.rating,
         r.comment,
         r.created_at,
         r.developer_reply,
         r.developer_replied_at
  from public.app_reviews r
  join public.apps a on a.id = r.app_id and a.status = 'published'
  left join public.profiles p on p.id = r.user_id
  where r.app_id = p_app_id
  order by r.created_at desc
  limit 200;
$$;

create or replace function public.get_developer_app_feedback(p_app_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$$
declare
  v_user_id uuid := auth.uid();
  v_result jsonb;
begin
  if v_user_id is null then
    raise exception 'يجب تسجيل الدخول أولًا';
  end if;

  if not exists (
    select 1 from public.profiles
    where id = v_user_id and role = 'developer'
  ) then
    raise exception 'هذه البيانات متاحة للمطور صاحب التطبيق فقط';
  end if;

  select jsonb_build_object(
    'app_id', a.id,
    'app_name', a.name,
    'downloads_count', (
      select count(*)::bigint
      from public.downloads d
      where d.app_id = a.id
    ),
    'reviews_count', (
      select count(*)::bigint
      from public.app_reviews r
      where r.app_id = a.id
    ),
    'average_rating', (
      select coalesce(round(avg(r.rating)::numeric, 2), 0)
      from public.app_reviews r
      where r.app_id = a.id
    ),
    'reviews', coalesce((
      select jsonb_agg(
        jsonb_build_object(
          'id', r.id,
          'reviewer_name', coalesce(nullif(trim(p.display_name), ''), 'مستخدم DABIVO'),
          'rating', r.rating,
          'comment', r.comment,
          'created_at', r.created_at,
          'developer_reply', r.developer_reply,
          'developer_replied_at', r.developer_replied_at
        ) order by r.created_at desc
      )
      from public.app_reviews r
      left join public.profiles p on p.id = r.user_id
      where r.app_id = a.id
    ), '[]'::jsonb)
  )
  into v_result
  from public.apps a
  where a.id = p_app_id
    and a.developer_id = v_user_id;

  if v_result is null then
    raise exception 'التطبيق غير موجود أو لا يتبع حسابك';
  end if;

  return v_result;
end;
$$;

create or replace function public.reply_to_app_review(
  p_review_id uuid,
  p_reply text
)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$$
declare
  v_user_id uuid := auth.uid();
  v_reply text := trim(coalesce(p_reply, ''));
begin
  if v_user_id is null then
    raise exception 'يجب تسجيل الدخول أولًا';
  end if;
  if char_length(v_reply) < 1 or char_length(v_reply) > 1000 then
    raise exception 'اكتب ردًا من 1 إلى 1000 حرف';
  end if;
  if not exists (
    select 1
    from public.app_reviews r
    join public.apps a on a.id = r.app_id
    join public.profiles p on p.id = a.developer_id and p.role = 'developer'
    where r.id = p_review_id and a.developer_id = v_user_id
  ) then
    raise exception 'لا يمكنك الرد على هذا التعليق';
  end if;

  update public.app_reviews
  set developer_reply = v_reply,
      developer_replied_at = now()
  where id = p_review_id;

  return true;
end;
$$;

create or replace function public.delete_app_review_comment_by_developer(
  p_review_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
begin
  if v_user_id is null then
    raise exception 'يجب تسجيل الدخول أولًا';
  end if;
  if not exists (
    select 1
    from public.app_reviews r
    join public.apps a on a.id = r.app_id
    join public.profiles p on p.id = a.developer_id and p.role = 'developer'
    where r.id = p_review_id and a.developer_id = v_user_id
      and char_length(coalesce(r.comment, '')) > 0
  ) then
    raise exception 'لا يمكنك حذف هذا التعليق';
  end if;

  update public.app_reviews
  set comment = '',
      developer_reply = null,
      developer_replied_at = null,
      updated_at = now()
  where id = p_review_id;

  return true;
end;
$$;

revoke all on function public.get_public_app_reviews(uuid) from public;
grant execute on function public.get_public_app_reviews(uuid) to anon, authenticated;

revoke all on function public.get_developer_app_feedback(uuid) from public;
revoke all on function public.reply_to_app_review(uuid, text) from public;
revoke all on function public.delete_app_review_comment_by_developer(uuid) from public;

grant execute on function public.get_developer_app_feedback(uuid) to authenticated;
grant execute on function public.reply_to_app_review(uuid, text) to authenticated;
grant execute on function public.delete_app_review_comment_by_developer(uuid) to authenticated;

commit;
