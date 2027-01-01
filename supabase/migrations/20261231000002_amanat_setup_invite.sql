-- أمانة السر للكنائس — روابط إعداد لمرة واحدة ودوال ذرّية
-- المؤسس وأمين السر يختار كلٌّ رمزه بنفسه داخل صفحة الإعداد، فيُجزَّأ
-- PBKDF2 على الخادم ولا يمر واضحًا بالمحادثة ولا يصل إلى مرسِل الرابط.
-- يُحفظ تجزئة رابط الإعداد فقط (SHA-256). الرابط ينتهي بعد أول استعمال
-- ناجح أو 24 ساعة. المؤسس وحده ينشئ الكنائس (من داخل التطبيق)،
-- وحساب المؤسس الأول برابط إعداد من scripts/create-setup-link.mjs.

create table if not exists public.amanat_setup_tokens (
  token_hash text primary key check (token_hash ~ '^[0-9a-f]{64}$'),
  account_id text not null,                  -- رقم التعريف الذي سيُنشأ
  display_name text not null,
  role text not null check (role in ('founder', 'secretary')),
  church_id text references public.amanat_churches (id) on delete cascade,
  created_by text references public.amanat_accounts (id),
  expires_at timestamptz not null,
  used_at timestamptz,                       -- يُملأ عند أول استعمال فيموت الرابط
  created_at timestamptz not null default now(),
  check ((role = 'founder' and church_id is null)
      or (role = 'secretary' and church_id is not null))
);

alter table public.amanat_setup_tokens enable row level security;
revoke all on public.amanat_setup_tokens from anon, authenticated;

-- إتمام الإعداد ذرّيًا: إبطال الرابط وإنشاء الحساب في عملية واحدة.
create or replace function public.amanat_complete_setup(
  p_token_hash text, p_pin_hash text)
returns table (id text, display_name text, role text, church_id text)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_token public.amanat_setup_tokens%rowtype;
begin
  if p_pin_hash !~ '^pbkdf2\$[0-9]+\$[0-9a-f]+\$[0-9a-f]{64}$' then
    return;
  end if;

  select * into v_token
    from public.amanat_setup_tokens
   where token_hash = p_token_hash
   for update;

  if not found or v_token.used_at is not null or v_token.expires_at <= now() then
    return;
  end if;

  -- حساب موجود أصلًا بهذا الرقم، أو مؤسس موجود أصلًا: لا كتابة فوقه
  -- ولا استهلاك للرابط
  if exists (select 1 from public.amanat_accounts a where a.id = v_token.account_id) then
    return;
  end if;
  if v_token.role = 'founder'
     and exists (select 1 from public.amanat_accounts a where a.role = 'founder') then
    return;
  end if;
  if v_token.role = 'secretary' and not exists (
    select 1 from public.amanat_churches c
     where c.id = v_token.church_id and c.secretary_code = v_token.account_id
  ) then
    return;
  end if;

  insert into public.amanat_accounts (id, display_name, role, church_id, pin_hash)
  values (v_token.account_id, v_token.display_name, v_token.role,
          v_token.church_id, p_pin_hash);

  update public.amanat_setup_tokens
     set used_at = now()
   where token_hash = p_token_hash;

  return query select v_token.account_id, v_token.display_name,
                      v_token.role, v_token.church_id;
end;
$$;

revoke all on function public.amanat_complete_setup(text, text)
  from public, anon, authenticated;
grant execute on function public.amanat_complete_setup(text, text) to service_role;

-- إنشاء كنيسة ذرّيًا (المؤسس وحده، يتحقق الوسيط قبل النداء): الكنيسة
-- وصف بياناتها الفارغ ورابط إعداد أمين سرها معًا، ورفض تكرار رقم
-- التعريف أو الرابط أو استعمال رقم المؤسس نفسه.
create or replace function public.amanat_create_church(
  p_church_name text, p_country text, p_city text,
  p_recipient_name text, p_secretary_code text, p_link_slug text,
  p_setup_token_hash text, p_setup_expires_at timestamptz, p_created_by text)
returns table (id text, church_name text, country text, city text,
               recipient_name text, secretary_code text, link_slug text,
               is_active boolean, created_at timestamptz, updated_at timestamptz)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id text;
begin
  if p_setup_token_hash !~ '^[0-9a-f]{64}$'
     or coalesce(trim(p_church_name), '') = ''
     or coalesce(trim(p_recipient_name), '') = ''
     or coalesce(trim(p_secretary_code), '') = ''
     or p_link_slug !~ '^[a-z0-9]([a-z0-9-]{1,38}[a-z0-9])?$' then
    return;
  end if;
  if not exists (select 1 from public.amanat_accounts a
                  where a.id = p_created_by and a.role = 'founder' and a.is_active) then
    return;
  end if;
  if p_secretary_code = p_created_by
     or exists (select 1 from public.amanat_accounts a where a.id = p_secretary_code)
     or exists (select 1 from public.amanat_setup_tokens t
                 where t.account_id = p_secretary_code and t.used_at is null
                   and t.expires_at > now())
     or exists (select 1 from public.amanat_churches c
                 where c.secretary_code = p_secretary_code or c.link_slug = p_link_slug) then
    return;
  end if;

  v_id := 'ch-' || substr(md5(random()::text || clock_timestamp()::text), 1, 16);

  insert into public.amanat_churches
    (id, church_name, country, city, recipient_name, secretary_code, link_slug)
  values
    (v_id, trim(p_church_name), coalesce(p_country, ''), coalesce(p_city, ''),
     trim(p_recipient_name), trim(p_secretary_code), p_link_slug);

  insert into public.amanat_church_data (church_id, data, revision)
  values (v_id, jsonb_build_object(
    'settings', jsonb_build_object(
      'churchName', trim(p_church_name),
      'country', coalesce(p_country, ''), 'city', coalesce(p_city, ''),
      '_u', null),
    'members', '[]'::jsonb, 'services', '[]'::jsonb, 'minutes', '[]'::jsonb,
    'letters', '[]'::jsonb, 'events', '[]'::jsonb, 'weekly', '[]'::jsonb,
    'studies', '[]'::jsonb, 'readingPlan', '[]'::jsonb, 'verses', '[]'::jsonb,
    'prayers', '[]'::jsonb, 'notifications', '[]'::jsonb,
    'deleted', jsonb_build_object(
      'members', '[]'::jsonb, 'services', '[]'::jsonb, 'minutes', '[]'::jsonb,
      'letters', '[]'::jsonb, 'events', '[]'::jsonb, 'weekly', '[]'::jsonb,
      'studies', '[]'::jsonb, 'readingPlan', '[]'::jsonb, 'verses', '[]'::jsonb,
      'prayers', '[]'::jsonb, 'notifications', '[]'::jsonb),
    'pushRequests', '[]'::jsonb, '_rev', 0), 1);

  insert into public.amanat_setup_tokens
    (token_hash, account_id, display_name, role, church_id, created_by, expires_at)
  values
    (p_setup_token_hash, trim(p_secretary_code), trim(p_recipient_name),
     'secretary', v_id, p_created_by, p_setup_expires_at);

  return query
    select c.id, c.church_name, c.country, c.city, c.recipient_name,
           c.secretary_code, c.link_slug, c.is_active, c.created_at, c.updated_at
      from public.amanat_churches c where c.id = v_id;
end;
$$;

revoke all on function public.amanat_create_church(
  text, text, text, text, text, text, text, timestamptz, text)
  from public, anon, authenticated;
grant execute on function public.amanat_create_church(
  text, text, text, text, text, text, text, timestamptz, text) to service_role;

-- حذف كنيسة ذرّيًا: بياناتها وحساب أمين سرها وجلساته وروابط إعداده
-- تذهب معها (cascade)، ولا يبقى منها شيء.
create or replace function public.amanat_delete_church(p_church_id text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_deleted integer;
begin
  delete from public.amanat_churches where id = p_church_id;
  get diagnostics v_deleted = row_count;
  return v_deleted > 0;
end;
$$;

revoke all on function public.amanat_delete_church(text)
  from public, anon, authenticated;
grant execute on function public.amanat_delete_church(text) to service_role;

-- استعادة كاملة ذرّية من نسخة المؤسس الاحتياطية المشفّرة (بعد فكّها
-- على جهازه وتأكيده الصريح في الواجهة): تستبدل الحسابات والكنائس
-- والبيانات بما في الملف، وتمسح كل الجلسات وروابط الإعداد، فيلزم
-- الدخول من جديد بعدها. تجزئات الرموز PBKDF2 كما في الملف، لا واضح.
-- أي خلل في الشكل يُلغي العملية كلها بلا تغيير جزئي.
create or replace function public.amanat_restore(p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_founder jsonb := p_payload -> 'registry' -> 'founder';
  v_church jsonb;
  v_row jsonb;
  v_report jsonb := '[]'::jsonb;
begin
  if v_founder is null
     or coalesce(v_founder ->> 'code', '') = ''
     or coalesce(v_founder ->> 'pinHash', '')
        !~ '^pbkdf2\$[0-9]+\$[0-9a-f]+\$[0-9a-f]{64}$'
     or jsonb_typeof(p_payload -> 'registry' -> 'churches') <> 'array'
     or jsonb_typeof(p_payload -> 'churches') <> 'array' then
    return null;
  end if;

  delete from public.amanat_sessions;
  delete from public.amanat_setup_tokens;
  delete from public.amanat_church_data;
  delete from public.amanat_accounts;
  delete from public.amanat_churches;

  insert into public.amanat_accounts (id, display_name, role, church_id, pin_hash)
  values (v_founder ->> 'code',
          coalesce(nullif(v_founder ->> 'name', ''), 'صموئيل سمعان'),
          'founder', null, v_founder ->> 'pinHash');
  v_report := v_report || jsonb_build_object(
    'rowId', 'amanat-churches-registry', 'ok', true);

  for v_church in
    select * from jsonb_array_elements(p_payload -> 'registry' -> 'churches')
  loop
    insert into public.amanat_churches
      (id, church_name, country, city, recipient_name, secretary_code,
       link_slug, is_active)
    values
      (v_church ->> 'id', v_church ->> 'churchName',
       coalesce(v_church ->> 'country', ''), coalesce(v_church ->> 'city', ''),
       v_church ->> 'recipientName', v_church ->> 'code',
       v_church ->> 'linkSlug',
       coalesce((v_church ->> 'active')::boolean, true));

    if coalesce(v_church ->> 'secretaryPinHash', '')
         ~ '^pbkdf2\$[0-9]+\$[0-9a-f]+\$[0-9a-f]{64}$' then
      insert into public.amanat_accounts
        (id, display_name, role, church_id, pin_hash)
      values (v_church ->> 'code', v_church ->> 'recipientName',
              'secretary', v_church ->> 'id', v_church ->> 'secretaryPinHash');
    end if;
    -- كنيسة بلا تجزئة أمين سر (إعداد معلّق): تُستعاد بياناتها، ويلزم
    -- رابط إعداد جديد لأمين سرها من المؤسس قبل دخوله.
  end loop;

  for v_row in select * from jsonb_array_elements(p_payload -> 'churches')
  loop
    insert into public.amanat_church_data (church_id, data, revision)
    values (v_row ->> 'churchId', v_row -> 'data', 1)
    on conflict (church_id) do update
      set data = excluded.data, revision = public.amanat_church_data.revision + 1,
          updated_at = now();
    v_report := v_report || jsonb_build_object(
      'rowId', coalesce(v_row ->> 'rowId', 'amanat-church-' || (v_row ->> 'churchId')),
      'ok', true);
  end loop;

  return v_report;
end;
$$;

revoke all on function public.amanat_restore(jsonb)
  from public, anon, authenticated;
grant execute on function public.amanat_restore(jsonb) to service_role;
