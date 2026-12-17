create table if not exists public.tbpay_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('admin', 'merchant')),
  merchant_id text
);

create table if not exists public.tbpay_records (
  collection_name text not null check (collection_name in (
    'merchants', 'deposits', 'payouts', 'activity_logs',
    'cash_flow', 'ledger_entries', 'admin_config'
  )),
  doc_id text not null,
  data jsonb not null default '{}'::jsonb,
  merchant_id text generated always as (
    case
      when collection_name = 'merchants' then doc_id
      when collection_name = 'admin_config' then null
      else nullif(data ->> 'merchantId', '')
    end
  ) stored,
  updated_at timestamptz not null default now(),
  primary key (collection_name, doc_id)
);

create index if not exists tbpay_records_merchant_collection_idx
  on public.tbpay_records (merchant_id, collection_name);

create or replace function public.tbpay_is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.tbpay_profiles
    where user_id = auth.uid() and role = 'admin'
  );
$$;

create or replace function public.tbpay_current_merchant_id()
returns text
language sql
stable
security definer
set search_path = public
as $$
  select merchant_id
  from public.tbpay_profiles
  where user_id = auth.uid() and role = 'merchant'
  limit 1;
$$;

alter table public.tbpay_profiles enable row level security;
alter table public.tbpay_records enable row level security;

drop policy if exists "profile owner or admin can read profiles" on public.tbpay_profiles;
create policy "profile owner or admin can read profiles"
  on public.tbpay_profiles for select to authenticated
  using (user_id = auth.uid() or public.tbpay_is_admin());

drop policy if exists "admin reads all records, merchant reads own records" on public.tbpay_records;
create policy "admin reads all records, merchant reads own records"
  on public.tbpay_records for select to authenticated
  using (
    public.tbpay_is_admin()
    or merchant_id = public.tbpay_current_merchant_id()
  );

drop policy if exists "admin inserts safe records" on public.tbpay_records;
create policy "admin inserts safe records"
  on public.tbpay_records for insert to authenticated
  with check (
    public.tbpay_is_admin()
    and (
      collection_name <> 'merchants'
      or not (data ?| array[
        'password', 'paymentPassword', 'googleAuthKey',
        'payInApiKey', 'payoutApiKey', 'apiKey', 'secretKey', 'accessToken'
      ])
    )
    and (
      collection_name <> 'admin_config'
      or data - array['merchantId', 'displayName', 'endpoint'] = '{}'::jsonb
    )
  );

drop policy if exists "merchant inserts own pending requests and audit rows" on public.tbpay_records;
create policy "merchant inserts own pending requests and audit rows"
  on public.tbpay_records for insert to authenticated
  with check (
    merchant_id = public.tbpay_current_merchant_id()
    and (
      (collection_name = 'deposits'
        and data ->> 'status' = 'Pending'
        and jsonb_typeof(data -> 'amount') = 'number'
        and (data ->> 'amount')::numeric > 0
        and data - array[
          'orderNo', 'merchantId', 'channel', 'amount', 'fee', 'utr',
          'status', 'qrNonce', 'expiresAt', 'createdAt', 'source',
          'netAmount', 'utrSubmitted', 'time', 'customUpi', 'approvedAt'
        ] = '{}'::jsonb)
      or
      (collection_name = 'payouts'
        and data ->> 'status' = 'Pending'
        and jsonb_typeof(data -> 'amount') = 'number'
        and (data ->> 'amount')::numeric >= 100
        and data - array[
          'orderNo', 'merchantId', 'rail', 'beneficiary', 'beneficiaryName',
          'account', 'accountNumber', 'ifsc', 'bankName', 'usdtAddress',
          'walletAddress', 'network', 'usdtAmount', 'usdtRate', 'amount',
          'fee', 'utr', 'status', 'createdAt', 'time', 'payoutType'
        ] = '{}'::jsonb)
      or
      (collection_name = 'activity_logs'
        and data ->> 'actorUid' = auth.uid()::text
        and data ->> 'actorId' = auth.uid()::text
        and data ->> 'actor' = 'Merchant')
      or
      (collection_name = 'cash_flow'
        and data ->> 'actorUid' = auth.uid()::text
        and (data ->> 'net')::numeric = 0
        and data ->> 'before' = data ->> 'after')
    )
  );

create or replace function public.tbpay_guard_record_update()
returns trigger
language plpgsql
security invoker
set search_path = public
as $$
begin
  new.updated_at := now();
  if public.tbpay_is_admin() then
    if new.collection_name = 'merchants'
      and new.data ?| array[
        'password', 'paymentPassword', 'googleAuthKey',
        'payInApiKey', 'payoutApiKey', 'apiKey', 'secretKey', 'accessToken'
      ] then
      raise exception 'Merchant records cannot contain credentials or API secrets';
    end if;
    if new.collection_name = 'admin_config'
      and new.data - array['merchantId', 'displayName', 'endpoint'] <> '{}'::jsonb then
      raise exception 'Only non-secret gateway metadata may be stored';
    end if;
    return new;
  end if;

  if old.collection_name = 'merchants'
    and old.doc_id = public.tbpay_current_merchant_id()
    and (new.data - 'savedBankAccounts') = (old.data - 'savedBankAccounts')
    and jsonb_typeof(new.data -> 'savedBankAccounts') = 'array' then
    return new;
  end if;

  if old.collection_name = 'deposits'
    and old.merchant_id = public.tbpay_current_merchant_id()
    and old.data ->> 'status' = 'Pending'
    and new.merchant_id = old.merchant_id
    and (new.data - array['utr', 'utrSubmitted', 'status'])
      = (old.data - array['utr', 'utrSubmitted', 'status'])
    and new.data ->> 'status' in ('Pending', 'Expired')
    and (
      not (new.data ? 'utr')
      or (new.data ->> 'utr') ~ '^[0-9]{12}$'
    ) then
    return new;
  end if;

  raise exception 'Update is not allowed for this record';
end;
$$;

drop trigger if exists tbpay_guard_record_update on public.tbpay_records;
create trigger tbpay_guard_record_update
  before update on public.tbpay_records
  for each row execute function public.tbpay_guard_record_update();

drop policy if exists "admin or merchant updates allowed records" on public.tbpay_records;
create policy "admin or merchant updates allowed records"
  on public.tbpay_records for update to authenticated
  using (
    public.tbpay_is_admin()
    or (
      merchant_id = public.tbpay_current_merchant_id()
      and (
        collection_name = 'merchants'
        or (collection_name = 'deposits' and data ->> 'status' = 'Pending')
      )
    )
  )
  with check (
    public.tbpay_is_admin()
    or (
      merchant_id = public.tbpay_current_merchant_id()
      and (
        collection_name = 'merchants'
        or (collection_name = 'deposits' and data ->> 'status' in ('Pending', 'Expired'))
      )
    )
  );

drop policy if exists "only admin deletes records" on public.tbpay_records;
create policy "only admin deletes records"
  on public.tbpay_records for delete to authenticated
  using (public.tbpay_is_admin());

create or replace function public.tbpay_commit_records(p_writes jsonb)
returns void
language plpgsql
security invoker
set search_path = public
as $$
declare
  item jsonb;
  item_collection text;
  item_id text;
  item_data jsonb;
  item_merge boolean;
  item_has_expected boolean;
  item_expected jsonb;
  affected integer;
begin
  if jsonb_typeof(p_writes) <> 'array' or jsonb_array_length(p_writes) > 400 then
    raise exception 'Invalid or oversized write batch';
  end if;

  for item in select value from jsonb_array_elements(p_writes)
  loop
    item_collection := item ->> 'collection';
    item_id := item ->> 'id';
    item_data := coalesce(item -> 'data', '{}'::jsonb);
    item_merge := coalesce((item ->> 'merge')::boolean, false);
    item_has_expected := coalesce((item ->> 'has_expected')::boolean, false);
    item_expected := item -> 'expected_data';

    if item_collection not in (
      'merchants', 'deposits', 'payouts', 'activity_logs',
      'cash_flow', 'ledger_entries', 'admin_config'
    ) or item_id is null or item_id = '' then
      raise exception 'Invalid record in write batch';
    end if;

    if item_has_expected then
      if item_expected is null or item_expected = 'null'::jsonb then
        insert into public.tbpay_records(collection_name, doc_id, data)
        values (item_collection, item_id, item_data)
        on conflict (collection_name, doc_id) do nothing;
        get diagnostics affected = row_count;
      else
        update public.tbpay_records
        set data = case when item_merge then data || item_data else item_data end
        where collection_name = item_collection
          and doc_id = item_id
          and data = item_expected;
        get diagnostics affected = row_count;
      end if;
      if affected <> 1 then
        raise exception 'Record changed during transaction; retry the operation'
          using errcode = '40001';
      end if;
    elsif item_merge then
      update public.tbpay_records
      set data = data || item_data
      where collection_name = item_collection and doc_id = item_id;
      get diagnostics affected = row_count;
      if affected = 0 then
        insert into public.tbpay_records(collection_name, doc_id, data)
        values (item_collection, item_id, item_data)
        on conflict (collection_name, doc_id) do nothing;
        get diagnostics affected = row_count;
        if affected <> 1 then
          raise exception 'Record could not be created';
        end if;
      end if;
    else
      insert into public.tbpay_records(collection_name, doc_id, data)
      values (item_collection, item_id, item_data)
      on conflict (collection_name, doc_id) do update set data = excluded.data;
    end if;
  end loop;
end;
$$;

grant select on public.tbpay_profiles to authenticated;
grant select, insert, update, delete on public.tbpay_records to authenticated;
grant execute on function public.tbpay_is_admin() to authenticated;
grant execute on function public.tbpay_current_merchant_id() to authenticated;
grant execute on function public.tbpay_commit_records(jsonb) to authenticated;
