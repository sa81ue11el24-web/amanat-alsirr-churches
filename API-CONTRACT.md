# عقد وسيط amanat-gateway

كل الطلبات `POST` بجسم JSON فيه `action` إلى
`https://ucswynbqdrugqgumtgrr.supabase.co/functions/v1/amanat-gateway`.
الجلسة `sessionToken` في الجسم لا في ترويسة. الردود الناجحة
`{ok:true, ...}` والأخطاء `{ok:false, error, messageAr}` مع حالة HTTP.
`clientVersionCode` يُرسل مع `pull`/`push`؛ الأقدم من `minVersionCode`
يُرفض 426 `forced_update`.

| action | من | الجسم | الرد |
|---|---|---|---|
| `version` | عام | — | `versionCode, versionName, notesAr, minVersionCode, stamp` بلا رابط ولا بيانات |
| `login` | عام | `accountId, pin, name?, churchSlug?` | `sessionToken, account{code,name,role,churchId}, church/meta` |
| `setup-info` | رابط إعداد | `setupToken` | `accountId, displayName, role, church/meta, expiresAt` |
| `setup-complete` | رابط إعداد | `setupToken, pin` | كـ`login` + `messageAr`؛ الرابط يموت |
| `logout` | مسجّل | `sessionToken` | `ok` والجلسة ملغاة خادميًا |
| `whoami` | مسجّل | `sessionToken` | `account, church/meta` |
| `pull` | أمين سر | `sessionToken, clientVersionCode` | `data, revision, meta` — المؤسس 403 |
| `push` | أمين سر | `sessionToken, clientVersionCode, data, baseRevision` | `revision, meta`؛ 409 عند التعارض |
| `churches-list` | مؤسس | `sessionToken` | `founder, churches[]` بيانات وصفية فقط |
| `church-create` | مؤسس | `sessionToken, churchName, country, city, recipientName, code, linkSlug` | `church, setupLink, churchLink, expiresAt` مرة واحدة |
| `church-update-meta` | مؤسس | `sessionToken, churchId, churchName, country, city, linkSlug` | `church` |
| `church-toggle` | مؤسس | `sessionToken, churchId, active` | `church, messageAr` |
| `church-delete` | مؤسس | `sessionToken, churchId` | `ok` — البيانات والحساب والجلسات تُحذف |
| `church-secretary-reset-setup` | مؤسس | `sessionToken, churchId` | رابط إعداد جديد لأمين السر مرة واحدة؛ الروابط القديمة والجلسات والرمز القديم تُلغى ذرّيًا |
| `change-name` | أمين سر | `sessionToken, name` | `ok, displayName` |
| `change-pin` | مسجّل | `sessionToken, currentPin, newPin` | `ok` والجلسات الأخرى تُلغى |
| `backup-export` | مؤسس | `sessionToken` | `exportedAt, data{registry, churches}` للتشفير على جهازه |
| `restore` | مؤسس | `sessionToken, data` | `report[]` وكل الجلسات تُلغى |
| `download-url` | مسجّل | `sessionToken` | `url` موقّع 300 ثانية + `versionCode/Name` |
| `push-test` | مسجّل | `sessionToken` | `configured, recipients, messageAr` بصدق |
| `push-deliver` | أمين سر | `sessionToken, requestId` | `recipients, duplicate`؛ المصدر يجب أن يوجد في البيانات |

بيانات الكنيسة `data`: مجموعات `members, services, minutes, letters,
events, weekly, studies, readingPlan, verses, prayers, notifications`
قوائم، و`deleted` شواهد حذف، و`settings` يفرض الخادم اسم الكنيسة
وبلدها ومدينتها من البيانات الوصفية، و`pushRequests` طلبات إشعار.
أي مفتاح اعتماد (`pin`, `password`, `secretary`, `session`, `code`…)
داخل البيانات يُرفض 400.

رقم تواصل المؤسس ليس في الكود العام أبدًا: يأتي من سر الخادم
`FOUNDER_PHONE` في حقل `contact` بعد الدخول فقط
(`login`/`setup-complete`/`whoami`/`pull`/`churches-list`).
قفل الدخول ذرّي: تُحجز المحاولة وتُعدّ على الخادم قبل فحص الرمز
(`amanat_claim_login_attempt`)، فالمحاولات المتوازية لا تتجاوز الحد.
إتمام رابط الإعداد يلغي أي رابط آخر غير مستعمل لنفس الحساب وجلساته.
