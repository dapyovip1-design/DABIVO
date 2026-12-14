-- DABIVO: private in-app updates for users who submitted app reports
begin;

alter table public.app_reports
  add column if not exists reporter_message text not null default '',
  add column if not exists reporter_notified_at timestamptz;

create or replace function public.admin_update_app_report(
 p_report_id uuid,p_status text,p_admin_note text default ''
)
returns boolean
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare v_message text;
begin
 if auth.uid() is null or not exists(
   select 1 from public.profiles p where p.id=auth.uid() and p.role='admin'
 ) then
   raise exception 'غير مصرح: هذه العملية للإدارة فقط' using errcode='42501';
 end if;
 if p_status not in ('reviewing','resolved','dismissed') then
   raise exception 'حالة البلاغ غير صالحة';
 end if;
 if char_length(coalesce(p_admin_note,''))>1000 then
   raise exception 'ملاحظة الإدارة أطول من الحد المسموح';
 end if;

 v_message := case p_status
   when 'reviewing' then 'بدأ فريق DABIVO فحص بلاغك. شكرًا لمساعدتنا في تحسين المنصة.'
   when 'resolved' then 'تمت مراجعة بلاغك واتخاذ الإجراء المناسب. شكرًا لمساعدتنا في الحفاظ على DABIVO.'
   when 'dismissed' then 'تمت مراجعة بلاغك، ولم نجد مخالفة تستدعي اتخاذ إجراء في الوقت الحالي. شكرًا لاهتمامك.'
 end;

 update public.app_reports
 set status=p_status,
     admin_note=btrim(coalesce(p_admin_note,'')),
     reporter_message=v_message,
     reporter_notified_at=now(),
     updated_at=now()
 where id=p_report_id;
 if not found then raise exception 'البلاغ غير موجود'; end if;
 return true;
end;
$$;

create or replace function public.get_my_app_report_updates(p_app_id uuid)
returns table(
 id uuid,
 status text,
 status_label text,
 message text,
 created_at timestamptz
)
language plpgsql
stable
security definer
set search_path=public,pg_temp
as $$
begin
 if auth.uid() is null then
   raise exception 'يجب تسجيل الدخول' using errcode='42501';
 end if;
 return query
 select r.id,r.status,
   (case r.status
     when 'pending' then 'تم استلام البلاغ'
     when 'reviewing' then 'قيد الفحص'
     when 'resolved' then 'تم اتخاذ إجراء'
     when 'dismissed' then 'لم يتم اتخاذ إجراء'
     else 'تحديث البلاغ'
   end)::text,
   r.reporter_message,
   coalesce(r.reporter_notified_at,r.created_at)
 from public.app_reports r
 where r.app_id=p_app_id and r.reporter_id=auth.uid()
 order by r.updated_at desc
 limit 50;
end;
$$;

revoke all on function public.admin_update_app_report(uuid,text,text) from public,anon;
grant execute on function public.admin_update_app_report(uuid,text,text) to authenticated;
revoke all on function public.get_my_app_report_updates(uuid) from public,anon;
grant execute on function public.get_my_app_report_updates(uuid) to authenticated;

commit;
