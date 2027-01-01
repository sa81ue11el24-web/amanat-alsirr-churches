-- أمانة السر للكنائس — جداول الوسيط المحمي amanat-gateway ومخزن APK الخاص
-- يُلصق هذا الملف مرة واحدة في SQL Editor بلوحة Supabase (انظر DEPLOY-AR.md).
-- المبدأ: لا أحد يصل إلى هذه الجداول مباشرة، لا anon ولا authenticated.
-- الوصول الوحيد عبر دالة amanat-gateway بمفتاح الخادم (service_role) بعد
-- التحقق من رقم التعريف والرمز والجلسة. بيانات كل كنيسة معزولة ومغلقة
-- حتى على المؤسس بعد تسليمها (الرفض في الوسيط، والجداول مقفلة هنا).

-- 1) الحسابات: المؤسس صموئيل سمعان وأمين سر لكل كنيسة.
--    رقم تعريف + تجزئة رمز PBKDF2 بملح. لا رمز واضح أبدًا.
create table if not exists public.amanat_accounts (
  id text primary key,                        -- رقم التعريف
  display_name text not null,
  role text not null check (role in ('founder', 'secretary')),
  church_id text,                             -- للمؤسس null، ولأمين السر كنيسته
  pin_hash text not null check (pin_hash ~ '^pbkdf2\$[0-9]+\$[0-9a-f]+\$[0-9a-f]{64}$'),
  is_active boolean not null default true,
  failed_attempts integer not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now(),
  check ((role = 'founder' and church_id is null)
      or (role = 'secretary' and church_id is not null))
);
-- مؤسس واحد فقط في التطبيق كله
create unique index if not exists amanat_one_founder_idx
  on public.amanat_accounts ((role)) where role = 'founder';
-- أمين سر واحد لكل كنيسة
create unique index if not exists amanat_one_secretary_per_church_idx
  on public.amanat_accounts (church_id) where role = 'secretary';

-- 2) الكنائس/الفعاليات: البيانات الوصفية التي يحددها المؤسس وحده
--    (اسم الكنيسة واسم أمين السر ورقم تعريفه ورابطها الخاص وحالتها).
create table if not exists public.amanat_churches (
  id text primary key,
  church_name text not null,
  country text not null default '',
  city text not null default '',
  recipient_name text not null,               -- اسم أمين السر (يحدّثه أمين السر نفسه)
  secretary_code text not null unique,        -- رقم تعريف أمين السر
  link_slug text not null unique
    check (link_slug ~ '^[a-z0-9]([a-z0-9-]{1,38}[a-z0-9])?$'),
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- ربط حساب أمين السر بكنيسته بعد إنشاء جدول الكنائس
do $$
begin
  if not exists (
    select 1 from pg_constraint where conname = 'amanat_accounts_church_fk'
  ) then
    alter table public.amanat_accounts
      add constraint amanat_accounts_church_fk
      foreign key (church_id) references public.amanat_churches (id)
      on delete cascade;
  end if;
end $$;

-- 3) بيانات كل كنيسة: صف مستقل تمامًا لكل كنيسة، بلا اعتماد أمين السر
--    ولا جلسة ولا رمز داخل البيانات، ورقم نسخة (revision) لمنع الكتابة
--    فوق تعديل من جهاز آخر دون علم.
create table if not exists public.amanat_church_data (
  church_id text primary key
    references public.amanat_churches (id) on delete cascade,
  data jsonb not null,
  revision bigint not null default 1,
  updated_at timestamptz not null default now(),
  updated_by text references public.amanat_accounts (id)
);

-- 4) الجلسات: تجزئة رمز الجلسة فقط. الخروج الصريح يحذف الصف فيُلغى فورًا.
create table if not exists public.amanat_sessions (
  token_hash text primary key check (token_hash ~ '^[0-9a-f]{64}$'),
  account_id text not null
    references public.amanat_accounts (id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists amanat_sessions_account_idx
  on public.amanat_sessions (account_id);

-- 5) النسخة المنشورة والحد الأدنى ومسار APK داخل المخزن الخاص.
--    رفع min_version_code يوقف النسخ الأقدم عن البيانات (426)،
--    فأحدث إصدار يحل محل ما قبله تمامًا.
create table if not exists public.amanat_app_version (
  id text primary key check (id = 'main'),
  version_code integer not null check (version_code > 0),
  version_name text not null,
  notes_ar text not null default '',
  min_version_code integer not null default 1 check (min_version_code > 0),
  apk_path text not null,
  updated_at timestamptz not null default now(),
  check (min_version_code <= version_code)
);

-- 6) قفل RLS تقييدي: تفعيل الحماية بلا أي سياسة سماح، وسحب الصلاحيات.
alter table public.amanat_accounts enable row level security;
alter table public.amanat_churches enable row level security;
alter table public.amanat_church_data enable row level security;
alter table public.amanat_sessions enable row level security;
alter table public.amanat_app_version enable row level security;

revoke all on public.amanat_accounts from anon, authenticated;
revoke all on public.amanat_churches from anon, authenticated;
revoke all on public.amanat_church_data from anon, authenticated;
revoke all on public.amanat_sessions from anon, authenticated;
revoke all on public.amanat_app_version from anon, authenticated;

-- 7) مخزن خاص لملفات APK: public = false، فلا رابط عام للملف أبدًا.
insert into storage.buckets (id, name, public)
values ('amanat-apk', 'amanat-apk', false)
on conflict (id) do update set public = false;
