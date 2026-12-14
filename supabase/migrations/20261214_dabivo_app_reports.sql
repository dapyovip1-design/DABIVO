-- DABIVO: user app reports and admin moderation workflow
begin;
create table if not exists public.app_reports (
 id uuid primary key default gen_random_uuid(),
 app_id uuid not null references public.apps(id) on delete cascade,
 reporter_id uuid references public.profiles(id) on delete set null,
 reason text not null check (reason in ('malware','misleading','copyright','inappropriate','broken','other')),
 details text not null default '' check (char_length(details)<=1000),
 status text not null default 'pending' check (status in ('pending','reviewing','resolved','dismissed')),
 admin_note text not null default '' check (char_length(admin_note)<=1000),
 created_at timestamptz not null default now(),updated_at timestamptz not null default now()
);
create index if not exists app_reports_created_at_idx on public.app_reports(created_at desc);
create index if not exists app_reports_status_idx on public.app_reports(status);
alter table public.app_reports enable row level security;
revoke all on table public.app_reports from anon,authenticated;
create or replace function public.submit_app_report(p_app_id uuid,p_reason text,p_details text default '')
returns uuid language plpgsql security definer set search_path=public,pg_temp as $$
declare v_id uuid;
begin
 if auth.uid() is null then raise exception 'يجب تسجيل الدخول لإرسال بلاغ' using errcode='42501'; end if;
 if p_reason not in ('malware','misleading','copyright','inappropriate','broken','other') then raise exception 'سبب البلاغ غير صالح'; end if;
 if char_length(coalesce(p_details,''))>1000 then raise exception 'التفاصيل أطول من الحد المسموح'; end if;
 if not exists(select 1 from public.apps where id=p_app_id and status='published') then raise exception 'التطبيق غير متاح للإبلاغ'; end if;
 if exists(select 1 from public.app_reports where app_id=p_app_id and reporter_id=auth.uid() and status in ('pending','reviewing')) then raise exception 'لديك بلاغ مفتوح بالفعل على هذا التطبيق'; end if;
 insert into public.app_reports(app_id,reporter_id,reason,details) values(p_app_id,auth.uid(),p_reason,btrim(coalesce(p_details,''))) returning id into v_id;
 return v_id;
end; $$;
create or replace function public.admin_get_recent_app_reports()
returns table(id uuid,app_id uuid,app_name text,reporter_name text,reason text,reason_label text,details text,status text,admin_note text,created_at timestamptz)
language plpgsql stable security definer set search_path=public,pg_temp as $$
begin
 if auth.uid() is null or not exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin') then raise exception 'غير مصرح: هذه البيانات للإدارة فقط' using errcode='42501'; end if;
 return query select r.id,r.app_id,a.name::text,coalesce(nullif(btrim(p.display_name),''),'مستخدم DABIVO')::text,r.reason,
 (case r.reason when 'malware' then 'برمجيات ضارة أو تهديد أمني' when 'misleading' then 'معلومات مضللة أو وصف غير صحيح' when 'copyright' then 'انتهاك حقوق الملكية' when 'inappropriate' then 'محتوى غير مناسب' when 'broken' then 'التطبيق لا يعمل أو رابط معطّل' else 'سبب آخر' end)::text,
 r.details,r.status,r.admin_note,r.created_at
 from public.app_reports r join public.apps a on a.id=r.app_id left join public.profiles p on p.id=r.reporter_id order by r.created_at desc limit 200;
end; $$;
create or replace function public.admin_update_app_report(p_report_id uuid,p_status text,p_admin_note text default '')
returns boolean language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if auth.uid() is null or not exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='admin') then raise exception 'غير مصرح: هذه العملية للإدارة فقط' using errcode='42501'; end if;
 if p_status not in ('reviewing','resolved','dismissed') then raise exception 'حالة البلاغ غير صالحة'; end if;
 if char_length(coalesce(p_admin_note,''))>1000 then raise exception 'ملاحظة الإدارة أطول من الحد المسموح'; end if;
 update public.app_reports set status=p_status,admin_note=btrim(coalesce(p_admin_note,'')),updated_at=now() where id=p_report_id;
 if not found then raise exception 'البلاغ غير موجود'; end if; return true;
end; $$;
revoke all on function public.submit_app_report(uuid,text,text) from public,anon;
grant execute on function public.submit_app_report(uuid,text,text) to authenticated;
revoke all on function public.admin_get_recent_app_reports() from public,anon;
grant execute on function public.admin_get_recent_app_reports() to authenticated;
revoke all on function public.admin_update_app_report(uuid,text,text) from public,anon;
grant execute on function public.admin_update_app_report(uuid,text,text) to authenticated;
commit;