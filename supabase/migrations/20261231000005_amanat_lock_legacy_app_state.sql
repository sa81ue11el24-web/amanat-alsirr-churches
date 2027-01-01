-- أمانة السر للكنائس — قفل جدول app_state القديم المشترك.
--
-- متى يُشغَّل: بعد نقل بيانات أمانة السر إلى جداول amanat_* (الملف 0003)
-- والتأكد الكامل من النسخة المحمية، وبعد التأكد أن لا تطبيق آخر ما زال
-- يصل إلى app_state بمفتاح anon/authenticated أو بسياسة مفتوحة. الوسطاء
-- الخادميون بمفتاح service_role يتجاوزون RLS فيبقون يعملون؛ القفل يمنع
-- الوصول المباشر بالمفاتيح العامة إلى صفوف amanat-churches-registry
-- وamanat-church-% وغيرها. لا يحذف هذا الملف أي صف ولا يعدّل أي بيانات:
-- الأصل يبقى للمراجعة، وحذفه قرار لاحق منفصل.
-- آمن لإعادة التشغيل، ولا يفعل شيئًا إن لم يوجد الجدول أصلًا.

do $$
declare
  v_policy record;
begin
  if to_regclass('public.app_state') is null then
    raise notice 'لا جدول app_state: لا شيء لقفلِه.';
    return;
  end if;

  alter table public.app_state enable row level security;

  -- إسقاط كل سياسة تمنح anon أو authenticated أو public أي وصول
  for v_policy in
    select policyname from pg_policies
     where schemaname = 'public' and tablename = 'app_state'
       and roles && array['anon', 'authenticated', 'public']::name[]
  loop
    execute format('drop policy %I on public.app_state', v_policy.policyname);
  end loop;

  revoke all on public.app_state from public, anon, authenticated;
end $$;
