-- DABIVO public developer pages and persistent app reviews
begin;

create table if not exists public.app_reviews (
  id uuid primary key default gen_random_uuid(),
  app_id uuid not null references public.apps(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  rating smallint not null check (rating between 1 and 5),
  comment text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint app_reviews_one_per_user unique (app_id, user_id),
  constraint app_reviews_comment_length check (char_length(comment) <= 1000)
);

-- Existing installations may already have app_reviews without the comment column.
alter table public.app_reviews
  add column if not exists comment text not null default '';
alter table public.app_reviews
  add column if not exists updated_at timestamptz not null default now();

create index if not exists app_reviews_app_created_idx
  on public.app_reviews(app_id, created_at desc);

alter table public.app_reviews enable row level security;
revoke all on table public.app_reviews from anon, authenticated;

create or replace function public.get_public_developer_profile(p_developer_id uuid)
returns table (
  developer_id uuid,
  developer_name text,
  bio text,
  apps_count bigint
)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select da.user_id,
         da.developer_name,
         coalesce(da.bio, ''),
         count(a.id)::bigint
  from public.developer_applications da
  join public.profiles p on p.id = da.user_id and p.role = 'developer'
  join public.apps a on a.developer_id = da.user_id and a.status = 'published'
  where da.user_id = p_developer_id
    and da.status in ('approved', 'published', 'مقبول')
    and nullif(trim(da.developer_name), '') is not null
  group by da.user_id, da.developer_name, da.bio
  limit 1;
$$;

create or replace function public.get_public_app_reviews(p_app_id uuid)
returns table (
  id uuid,
  user_id uuid,
  reviewer_name text,
  rating smallint,
  comment text,
  created_at timestamptz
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
         r.created_at
  from public.app_reviews r
  join public.apps a on a.id = r.app_id and a.status = 'published'
  left join public.profiles p on p.id = r.user_id
  where r.app_id = p_app_id
  order by r.created_at desc
  limit 200;
$$;

create or replace function public.submit_public_app_review(
  p_app_id uuid,
  p_rating integer,
  p_comment text default ''
)
returns uuid
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_comment text := coalesce(trim(p_comment), '');
  v_review_id uuid;
begin
  if v_user_id is null then
    raise exception 'يجب تسجيل الدخول لإضافة تقييم أو تعليق';
  end if;
  if p_rating is null or p_rating < 1 or p_rating > 5 then
    raise exception 'اختر تقييمًا من نجمة إلى 5 نجوم';
  end if;
  if char_length(v_comment) > 1000 then
    raise exception 'التعليق يجب ألا يتجاوز 1000 حرف';
  end if;
  if not exists (
    select 1 from public.apps
    where id = p_app_id and status = 'published'
  ) then
    raise exception 'التطبيق غير منشور أو غير متاح للتقييم';
  end if;

  insert into public.app_reviews(app_id, user_id, rating, comment, updated_at)
  values (p_app_id, v_user_id, p_rating, v_comment, now())
  on conflict (app_id, user_id)
  do update set rating = excluded.rating,
                comment = excluded.comment,
                updated_at = now()
  returning id into v_review_id;

  return v_review_id;
end;
$$;

revoke all on function public.get_public_developer_profile(uuid) from public;
revoke all on function public.get_public_app_reviews(uuid) from public;
revoke all on function public.submit_public_app_review(uuid, integer, text) from public;

grant execute on function public.get_public_developer_profile(uuid) to anon, authenticated;
grant execute on function public.get_public_app_reviews(uuid) to anon, authenticated;
grant execute on function public.submit_public_app_review(uuid, integer, text) to authenticated;

commit;
