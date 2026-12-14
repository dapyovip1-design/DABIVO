-- DABIVO: repair report status updates and refresh the PostgREST schema cache
begin;

alter table public.app_reports
  add column if not exists reporter_message text not null default '',
  add column if not exists reporter_notified_at timestamptz;

create or replace function public.admin_update_app_report(
  p_report_id uuid,
  p_status text,
  p_admin_note text default ''
)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_message text;
  v_updated integer;
begin
  if auth.uid() is null or not exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin'
  ) then
    raise exception 'غير مصرح: هذه العملية للإدارة فقط'
      using errcode = '42501';
  end if;

  if p_status not in ('reviewing', 'resolved', 'dismissed') then
    raise exception 'حالة البلاغ غير صالحة';
  end if;

  if char_length(coalesce(p_admin_note, '')) > 1000 then
    raise exception 'ملاحظة الإدارة أطول من الحد المسموح';
  end if;

  v_message := case p_status
    when 'reviewing' then 'بدأ فريق DABIVO فحص بلاغك. شكرًا لمساعدتنا في تحسين المنصة.'
    when 'resolved' then 'تمت مراجعة بلاغك واتخاذ الإجراء المناسب. شكرًا لمساعدتنا في الحفاظ على DABIVO.'
    when 'dismissed' then 'تمت مراجعة بلاغك، ولم نجد مخالفة تستدعي اتخاذ إجراء في الوقت الحالي. شكرًا لاهتمامك.'
  end;

  update public.app_reports
  set status = p_status,
      admin_note = btrim(coalesce(p_admin_note, '')),
      reporter_message = v_message,
      reporter_notified_at = now(),
      updated_at = now()
  where id = p_report_id;

  get diagnostics v_updated = row_count;
  if v_updated = 0 then
    raise exception 'البلاغ غير موجود أو تم حذفه';
  end if;

  return true;
end;
$$;

revoke all on function public.admin_update_app_report(uuid, text, text) from public, anon;
grant execute on function public.admin_update_app_report(uuid, text, text) to authenticated;

notify pgrst, 'reload schema';
commit;
