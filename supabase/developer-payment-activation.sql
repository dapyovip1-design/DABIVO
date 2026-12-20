-- DABIVO manual developer activation payments
-- Run once in Supabase SQL Editor.
create table if not exists public.developer_payment_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  developer_name text not null check (char_length(developer_name) between 1 and 70),
  email text not null,
  bio text not null check (char_length(bio) between 1 and 1200),
  payment_method text not null check (payment_method in ('vodafone_cash','instapay','binance')),
  amount_egp numeric(10,2) not null default 500 check (amount_egp = 500),
  transaction_reference text,
  proof_path text not null,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  review_note text,
  created_at timestamptz not null default now()
);

create index if not exists developer_payment_requests_user_created
  on public.developer_payment_requests(user_id, created_at desc);
create index if not exists developer_payment_requests_pending
  on public.developer_payment_requests(status, created_at desc);
create unique index if not exists developer_payment_one_pending_per_user
  on public.developer_payment_requests(user_id) where status = 'pending';

alter table public.developer_payment_requests enable row level security;

drop policy if exists "users submit own developer payment request" on public.developer_payment_requests;
create policy "users submit own developer payment request"
  on public.developer_payment_requests for insert to authenticated
  with check (auth.uid() = user_id and status = 'pending' and amount_egp = 500);

drop policy if exists "users view own developer payment requests" on public.developer_payment_requests;
create policy "users view own developer payment requests"
  on public.developer_payment_requests for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "admins view developer payment requests" on public.developer_payment_requests;
create policy "admins view developer payment requests"
  on public.developer_payment_requests for select to authenticated
  using (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'));

-- Private bucket for payment screenshots. The user can upload/read only within their own UUID folder.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('developer-payment-proofs','developer-payment-proofs',false,5242880,array['image/png','image/jpeg','image/webp'])
on conflict (id) do update set public=false, file_size_limit=5242880, allowed_mime_types=array['image/png','image/jpeg','image/webp'];

drop policy if exists "upload own developer payment proof" on storage.objects;
create policy "upload own developer payment proof"
  on storage.objects for insert to authenticated
  with check (bucket_id = 'developer-payment-proofs' and (storage.foldername(name))[1] = auth.uid()::text);

drop policy if exists "read own or admin developer payment proof" on storage.objects;
create policy "read own or admin developer payment proof"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'developer-payment-proofs'
    and (
      (storage.foldername(name))[1] = auth.uid()::text
      or exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin')
    )
  );

create or replace function public.admin_review_developer_payment(p_request_id uuid, p_decision text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  req public.developer_payment_requests%rowtype;
begin
  if not exists (select 1 from public.profiles where id = auth.uid() and role = 'admin') then
    raise exception 'admin_only';
  end if;
  if p_decision not in ('approved','rejected') then
    raise exception 'invalid_decision';
  end if;

  select * into req
  from public.developer_payment_requests
  where id = p_request_id
  for update;

  if not found then raise exception 'request_not_found'; end if;
  if req.status <> 'pending' then raise exception 'request_already_reviewed'; end if;

  update public.developer_payment_requests
  set status = p_decision, reviewed_by = auth.uid(), reviewed_at = now()
  where id = req.id;

  if p_decision = 'approved' then
    update public.profiles set role = 'developer' where id = req.user_id;
    if not found then raise exception 'profile_not_found'; end if;

    update public.developer_applications
    set developer_name = req.developer_name,
        email = req.email,
        bio = req.bio,
        status = 'approved'
    where user_id = req.user_id;

    if not found then
      insert into public.developer_applications(user_id,developer_name,email,bio,status)
      values(req.user_id,req.developer_name,req.email,req.bio,'approved');
    end if;
  end if;

  return jsonb_build_object('success',true,'status',p_decision,'user_id',req.user_id);
end;
$$;

revoke all on function public.admin_review_developer_payment(uuid,text) from public;
grant execute on function public.admin_review_developer_payment(uuid,text) to authenticated;
