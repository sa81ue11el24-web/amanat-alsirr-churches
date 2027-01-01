-- أمانة السر للكنائس — تشديد حماية: قفل دخول ذرّي، وإعادة إصدار رابط
-- إعداد أمين السر مع إلغاء الروابط القديمة والجلسات والرمز القديم.
-- يُشغَّل بعد 20261231000001 إلى 20261231000003، وقبل نشر نسخة
-- amanat-gateway الجديدة. آمن لإعادة التشغيل (create or replace).

-- 1) حجز محاولة دخول ذرّيًا: قفل صف الحساب (for update) ثم عدّ المحاولة
--    وتحديد القفل في العملية نفسها، قبل التحقق البطيء من الرمز في
--    الوسيط. المحاولات المتوازية تتسلسل على الصف فلا تتجاوز الحد أبدًا.
create or replace function public.amanat_claim_login_attempt(
  p_account_id text, p_max_attempts integer, p_lock_minutes integer)
returns table (allowed boolean, failed_attempts integer, locked_until timestamptz)
language plpgsql security definer set search_path = public
as $$
declare
  v public.amanat_accounts%rowtype;
  v_attempts integer;
  v_locked timestamptz;
begin
  select * into v from public.amanat_accounts
   where id = p_account_id for update;
  if not found or not v.is_active then
    return query select false, coalesce(v.failed_attempts, 0), v.locked_until;
    return;
  end if;
  if v.locked_until is not null and v.locked_until > now() then
    return query select false, v.failed_attempts, v.locked_until;
    return;
  end if;
  v_attempts := case when v.locked_until is not null then 1
                     else v.failed_attempts + 1 end;
  v_locked := case when v_attempts >= greatest(p_max_attempts, 1)
                   then now() + make_interval(mins => greatest(p_lock_minutes, 1))
                   else null end;
  update public.amanat_accounts
     set failed_attempts = v_attempts, locked_until = v_locked
   where id = p_account_id;
  return query select true, v_attempts, v_locked;
end $$;
revoke all on function public.amanat_claim_login_attempt(text, integer, integer)
  from public, anon, authenticated;
grant execute on function public.amanat_claim_login_attempt(text, integer, integer)
  to service_role;

-- 2) إتمام الإعداد يقتل أي رابط إعداد آخر غير مستعمل لنفس الحساب وكل
--    جلساته السابقة، فلا يبقى إلا الرمز الجديد والجلسة التي تُنشأ بعده.
create or replace function public.amanat_complete_setup(
  p_token_hash text, p_pin_hash text)
returns table (id text, display_name text, role text, church_id text)
language plpgsql security definer set search_path = public
as $$
declare
  v_token public.amanat_setup_tokens%rowtype;
begin
  if p_pin_hash !~ '^pbkdf2\$[0-9]+\$[0-9a-f]+\$[0-9a-f]{64}$' then
    return;
  end if;
  select * into v_token from public.amanat_setup_tokens
   where token_hash = p_token_hash for update;
  if not found or v_token.used_at is not null or v_token.expires_at <= now() then
    return;
  end if;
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
  delete from public.amanat_setup_tokens
   where account_id = v_token.account_id and used_at is null;
  delete from public.amanat_sessions where account_id = v_token.account_id;
  return query select v_token.account_id, v_token.display_name,
                      v_token.role, v_token.church_id;
end;
$$;
revoke all on function public.amanat_complete_setup(text, text)
  from public, anon, authenticated;
grant execute on function public.amanat_complete_setup(text, text) to service_role;

-- 3) إعادة إصدار رابط إعداد أمين سر كنيسة ذرّيًا (المؤسس وحده عبر
--    الوسيط): روابط الإعداد القديمة غير المستعملة تموت، وجلسات أمين
--    السر تُلغى، وحسابه ورمزه القديم يُحذفان، ثم يُزرع الرابط الجديد
--    وحده فيختار أمين السر رمزًا جديدًا بنفسه. بيانات الكنيسة لا تُمسّ.
create or replace function public.amanat_reset_secretary_setup(
  p_church_id text, p_token_hash text, p_expires_at timestamptz,
  p_created_by text)
returns table (id text, church_name text, country text, city text,
               recipient_name text, secretary_code text, link_slug text,
               is_active boolean, created_at timestamptz, updated_at timestamptz)
language plpgsql security definer set search_path = public
as $$
declare
  v_church public.amanat_churches%rowtype;
begin
  if p_token_hash !~ '^[0-9a-f]{64}$' then return; end if;
  if not exists (select 1 from public.amanat_accounts a
                  where a.id = p_created_by and a.role = 'founder' and a.is_active) then
    return;
  end if;
  select * into v_church from public.amanat_churches
   where amanat_churches.id = p_church_id for update;
  if not found then return; end if;
  delete from public.amanat_sessions
   where account_id = v_church.secretary_code;
  delete from public.amanat_setup_tokens
   where account_id = v_church.secretary_code and used_at is null;
  -- فكّ مرجع آخر محرّر حتى لا يمنع حذف الحساب (البيانات نفسها باقية)
  update public.amanat_church_data set updated_by = null
   where church_id = p_church_id and updated_by = v_church.secretary_code;
  delete from public.amanat_accounts
   where amanat_accounts.id = v_church.secretary_code
     and role = 'secretary' and church_id = p_church_id;
  insert into public.amanat_setup_tokens
    (token_hash, account_id, display_name, role, church_id, created_by, expires_at)
  values
    (p_token_hash, v_church.secretary_code, v_church.recipient_name,
     'secretary', p_church_id, p_created_by, p_expires_at);
  return query
    select c.id, c.church_name, c.country, c.city, c.recipient_name,
           c.secretary_code, c.link_slug, c.is_active, c.created_at, c.updated_at
      from public.amanat_churches c where c.id = p_church_id;
end;
$$;
revoke all on function public.amanat_reset_secretary_setup(text, text, timestamptz, text)
  from public, anon, authenticated;
grant execute on function public.amanat_reset_secretary_setup(text, text, timestamptz, text)
  to service_role;
