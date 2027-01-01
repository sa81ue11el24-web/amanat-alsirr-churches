// amanat-gateway — منطق الوسيط الخادمي لتطبيق «أمانة السر للكنائس»
// منطق صافٍ (pure) بلا اتصال مباشر بقاعدة البيانات: الاعتماديات تُحقن من
// index.ts، ولهذا يُختبر بمحاكاة كاملة.
// القواعد المطبقة هنا (قواعد جابر الثابتة 2026-12-31):
//  - دخول برقم تعريف + رمز، تحقق مقابل تجزئة PBKDF2 بملح، قفل محاولات.
//  - جلسة عشوائية محفوظة مجزّأة، تبقى حتى الخروج الصريح الذي يلغيها خادميًا.
//  - المؤسس صموئيل سمعان وحده يشارك التطبيق: ينشئ الكنيسة ويحدد اسمها
//    واسم أمين سرها ورقم تعريفه ورابطها الخاص، ويرى البيانات الوصفية فقط.
//  - بيانات كل كنيسة معزولة ومغلقة حتى على المؤسس بعد التسليم: أي محاولة
//    قراءة/كتابة من المؤسس لبيانات كنيسة تُرفض خادميًا 403.
//  - أمين السر يدخل بيانات كنيسته وحده، ولا يغيّر اسم الكنيسة (يُفرض من
//    البيانات الوصفية خادميًا) ولا يشارك التطبيق لغيره.
//  - إعداد/دعوات لمرة واحدة: المؤسس وأمين السر يختار كلٌّ رمزه بنفسه عبر
//    رابط خاص قصير العمر، تُحفظ تجزئته فقط ويموت بعد أول استعمال.
//  - تنزيل محمي بعد الدخول فقط: رابط موقّع مؤقت من مخزن خاص.
//  - version عام بلا رابط وبلا بيانات أشخاص؛ نسخة أقدم من minVersionCode
//    تُرفض 426 فأحدث إصدار يحل محل ما قبله تمامًا.
//  - نسخة احتياطية مشفّرة عند المؤسس (التشفير على جهازه) واستعادة مؤكدة.
//  - إشعارات: مفتاح OneSignal من Secrets الخادم فقط، وpush-test صادق.

export interface Account {
  id: string; // رقم التعريف
  displayName: string;
  role: string; // 'founder' | 'secretary'
  churchId: string | null; // للمؤسس null
  pinHash: string; // pbkdf2$<iterations>$<saltHex>$<hashHex>
  isActive: boolean;
  failedAttempts: number;
  lockedUntil: string | null;
}

export interface Church {
  id: string;
  churchName: string;
  country: string;
  city: string;
  recipientName: string; // اسم أمين السر الحالي (بيانات وصفية)
  secretaryCode: string;
  linkSlug: string;
  isActive: boolean;
  setupPending: boolean; // أمين السر لم يكمل إعداد رمزه بعد
  createdAt: string | null;
  updatedAt: string | null;
}

export interface SessionRow {
  tokenHash: string;
  accountId: string;
  expiresAt: string;
}

export interface ChurchDataRow {
  churchId: string;
  data: unknown;
  revision: number;
  updatedAt: string;
  updatedBy: string | null;
}

export interface VersionRow {
  versionCode: number;
  versionName: string;
  notesAr: string;
  minVersionCode: number;
  apkPath: string; // داخل المخزن الخاص — لا يُعاد للعميل أبدًا
}

export interface SetupTokenRow {
  tokenHash: string;
  accountId: string;
  displayName: string;
  role: string;
  churchId: string | null;
  expiresAt: string;
  usedAt: string | null;
}

export interface ExportPayload {
  registry: {
    founder: { name: string; code: string; pinHash: string } | null;
    churches: Array<Record<string, unknown>>;
  };
  churches: Array<{ churchId: string; rowId: string; data: unknown }>;
}

export interface GatewayDb {
  getAccount(id: string): Promise<Account | null>;
  // حجز محاولة دخول ذرّيًا قبل التحقق من الرمز: زيادة العدّاد وفحص القفل
  // في عملية واحدة على الخادم، فالمحاولات المتوازية لا تتجاوز الحد أبدًا.
  claimLoginAttempt(id: string, maxAttempts: number, lockMinutes: number):
    Promise<{ allowed: boolean; failedAttempts: number; lockedUntil: string | null }>;
  resetLoginState(id: string): Promise<void>;
  createSession(row: SessionRow): Promise<void>;
  getSession(tokenHash: string): Promise<SessionRow | null>;
  deleteSession(tokenHash: string): Promise<void>;
  deleteOtherSessions(accountId: string, keepTokenHash: string): Promise<void>;
  getChurch(id: string): Promise<Church | null>;
  listChurches(): Promise<Church[]>;
  // إنشاء ذرّي: كنيسة + صف بيانات فارغ + رابط إعداد أمين السر، مع رفض
  // تكرار رقم التعريف أو الرابط. يعيد الكنيسة أو null عند التعارض.
  createChurchWithInvite(fields: {
    churchName: string; country: string; city: string;
    recipientName: string; secretaryCode: string; linkSlug: string;
    setupTokenHash: string; setupExpiresAt: string; createdBy: string;
  }): Promise<Church | null>;
  updateChurchMeta(id: string, fields: {
    churchName: string; country: string; city: string; linkSlug: string;
  }): Promise<Church | null>;
  setChurchActive(id: string, active: boolean): Promise<Church | null>;
  // حذف ذرّي: الكنيسة وبياناتها وحساب أمين سرها وجلساته وروابط إعداده.
  deleteChurch(id: string): Promise<boolean>;
  getData(churchId: string): Promise<ChurchDataRow | null>;
  saveData(churchId: string, data: unknown, expectedRevision: number,
    accountId: string): Promise<ChurchDataRow | null>;
  getVersion(): Promise<VersionRow | null>;
  getSetupToken(tokenHash: string): Promise<SetupTokenRow | null>;
  completeSetup(tokenHash: string, pinHash: string): Promise<Account | null>;
  // إعادة إصدار رابط إعداد أمين سر كنيسة ذرّيًا (المؤسس وحده عبر الوسيط):
  // يميت روابط الإعداد القديمة غير المستعملة، ويلغي جلسات أمين السر
  // وحسابه ورمزه القديم، ثم يزرع الرابط الجديد وحده. يعيد الكنيسة أو null.
  resetSecretarySetup(churchId: string, tokenHash: string, expiresAt: string,
    createdBy: string): Promise<Church | null>;
  updateAccountName(id: string, displayName: string): Promise<boolean>;
  updateAccountPin(id: string, pinHash: string): Promise<boolean>;
  exportAll(): Promise<ExportPayload>;
  // استعادة ذرّية كاملة من نسخة المؤسس المشفّرة بعد فكّها على جهازه.
  restoreAll(payload: ExportPayload): Promise<Array<{ rowId: string; ok: boolean; error?: string }> | null>;
  // تعليم طلب إشعار مُرسلًا داخل بيانات الكنيسة (مراجعة متزامنة آمنة).
  markPushRequestSent(churchId: string, requestId: string,
    recipients: number | null): Promise<boolean>;
}

export interface GatewayStorage {
  createSignedUrl(path: string, expiresInSeconds: number): Promise<string | null>;
}

export interface GatewayEnv {
  allowedOrigin?: string;
  oneSignalAppId?: string;
  oneSignalRestApiKey?: string;
  setupBaseUrl?: string; // قاعدة رابط الإعداد (صفحة الرابط القديم)
  founderPhone?: string; // رقم تواصل المؤسس: سر خادمي، يُرسل بعد الدخول فقط
}

export interface GatewayDeps {
  db: GatewayDb;
  storage: GatewayStorage;
  env: GatewayEnv;
  fetchFn?: typeof fetch;
  now?: () => Date;
}

const SESSION_DAYS = 90;
const DOWNLOAD_TTL_SECONDS = 300;
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_MINUTES = 15;
const PBKDF2_ITERATIONS = 210000;
const PIN_MIN_LENGTH = 6;
const PIN_MAX_LENGTH = 64;
const COLLECTIONS = [
  "members", "services", "minutes", "letters", "events", "weekly",
  "studies", "readingPlan", "verses", "prayers", "notifications",
];
const FORBIDDEN_DATA_KEYS = new Set([
  "pin", "password", "passwd", "secret", "apikey", "api_key",
  "sessiontoken", "session_token", "pin_hash", "pinhash", "pinsalt",
  "pin_salt", "secretary", "session", "code",
]);

const MSG = {
  badLogin: "رقم التعريف أو الرمز غير صحيح.",
  locked: "توقّف الدخول مؤقتًا بسبب محاولات خاطئة كثيرة. حاول بعد ربع ساعة.",
  needLogin: "يلزم تسجيل الدخول أولًا.",
  sessionExpired: "انتهت الجلسة. سجّل الدخول من جديد.",
  forcedUpdate: "هذه النسخة قديمة ولم تعد تعمل. نزّل أحدث إصدار، فهو يستبدل النسخ قبله تمامًا.",
  conflict: "البيانات تغيّرت من جهاز آخر. حدّث ثم حاول من جديد.",
  plaintextForbidden: "ممنوع حفظ رمز أو كلمة سر بصورة واضحة داخل البيانات.",
  unknownAction: "طلب غير معروف.",
  badRequest: "طلب ناقص أو غير صحيح.",
  noVersion: "لا توجد نسخة منشورة بعد.",
  downloadUnavailable: "ملف التنزيل غير جاهز بعد. تواصل مع الأخ صموئيل سمعان.",
  founderOnly: "هذا الإجراء للمؤسس وحده.",
  founderNotAllowed: "بيانات الكنيسة مغلقة على المؤسس بعد تسليمها؛ الدخول لأمين سرها وحده.",
  secretaryOnly: "هذا الإجراء لأمين سر الكنيسة وحده.",
  churchInactive: "هذه الكنيسة موقوفة حاليًا. تواصل مع الأخ صموئيل سمعان.",
  churchNotFound: "هذه الكنيسة غير موجودة أو حُذفت. تواصل مع الأخ صموئيل سمعان.",
  churchConflict: "رقم تعريف أمين السر أو رابط الكنيسة مستعمل من قبل. اختر غيرهما.",
  badSlug: "رابط الكنيسة غير صالح: 3 إلى 40 حرفًا إنجليزيًا صغيرًا أو رقمًا أو شرطة، ويبدأ وينتهي بحرف أو رقم.",
  pushNotConfigured:
    "الإشعارات الفورية غير مضبوطة على الخادم بعد، فلم يُرسل أي إشعار. يلزم ضبط خدمة الإشعارات (OneSignal) في أسرار الخادم أولًا، ووصولها لأجهزة أخرى يحتاج قاعدة البيانات وخدمة الدفع معًا.",
  pushSent: "أُرسل إشعار الاختبار.",
  pushFailed: "تعذّر إرسال الإشعار من خدمة الإشعارات.",
  pushNoRecipients: "لا جهاز مفعّل للإشعارات الفورية ومرتبط بك بعد، فلم يصل الإشعار إلى أحد.",
  setupInvalid: "رابط الإعداد غير صالح أو انتهت مهلته أو استُعمل من قبل. اطلب رابطًا جديدًا من مرسِل الرابط.",
  setupWeakPin: "اختر رمزًا من 6 خانات على الأقل، ولا تجعله خانة واحدة مكررة ولا تسلسلًا معروفًا مثل 123456.",
  setupDone: "تم إنشاء حسابك وحفظ رمزك. الرابط الذي استعملته لم يعد يعمل.",
  badDataShape: "شكل البيانات غير صحيح، فلم يُحفظ شيء.",
  pinChanged: "تم تغيير الرمز بنجاح. احفظه جيدًا، فلا يقدر أحد إظهاره أو إعادة ضبطه لك.",
  currentPinWrong: "الرمز الحالي غير صحيح.",
  nameChanged: "تم تغيير الاسم. دخولك يبقى برقم تعريفك ورمزك فقط.",
  churchCreated: "أُنشئت الكنيسة. أرسل رسالة الدعوة إلى أمين سرها الآن، فرابط إعداده يظهر مرة واحدة وينتهي بعد 24 ساعة.",
  churchUpdated: "حُفظت البيانات الوصفية للكنيسة.",
  churchDeleted: "حُذفت الكنيسة وبياناتها وحساب أمين سرها من الخادم.",
  restoreBad: "بيانات الاستعادة غير صالحة، فلم يتغيّر شيء.",
  restoreDone: "تمت الاستعادة من النسخة الاحتياطية.",
};

// ---------- أدوات تشفير (WebCrypto — Deno وNode الحديث) ----------

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return bytesToHex(new Uint8Array(digest));
}
async function pbkdf2Hex(pin: string, saltHex: string, iterations: number): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations }, key, 256);
  return bytesToHex(new Uint8Array(bits));
}
function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
export async function verifyPin(pin: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = parseInt(parts[1], 10);
  if (!Number.isFinite(iterations) || iterations < 10000) return false;
  return timingSafeEqualHex(await pbkdf2Hex(pin, parts[2], iterations), parts[3]);
}
export async function hashPin(pin: string): Promise<string> {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const saltHex = bytesToHex(salt);
  return `pbkdf2$${PBKDF2_ITERATIONS}$${saltHex}$${await pbkdf2Hex(pin, saltHex, PBKDF2_ITERATIONS)}`;
}
export function isAcceptablePin(pin: string): boolean {
  if (pin.length < PIN_MIN_LENGTH || pin.length > PIN_MAX_LENGTH) return false;
  if (/^(.)\1+$/.test(pin)) return false;
  const weak = new Set(["123456", "12345678", "87654321", "123456789", "password", "qwertyui"]);
  return !weak.has(pin.toLowerCase());
}
const DUMMY_HASH =
  "pbkdf2$210000$00000000000000000000000000000000$" +
  "0000000000000000000000000000000000000000000000000000000000000000";

function containsForbiddenKey(value: unknown, depth: number): boolean {
  if (depth > 14 || value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) return value.some((v) => containsForbiddenKey(v, depth + 1));
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_DATA_KEYS.has(k.toLowerCase())) return true;
    if (containsForbiddenKey(v, depth + 1)) return true;
  }
  return false;
}

export function normalizeName(v: string): string {
  return String(v || "").trim()
    .replace(/[ً-ٰٟـ]/g, "")
    .replace(/[إأآ]/g, "ا").replace(/ى/g, "ي").replace(/ة/g, "ه")
    .replace(/\s+/g, " ");
}
export function validSlug(v: string): boolean {
  return /^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])?$/.test(v || "");
}
function cleanText(v: unknown, max: number): string {
  return typeof v === "string" ? v.trim().slice(0, max) : "";
}
// الأرقام العربية المشرقية والمغربية = إنجليزية، في رقم التعريف والرمز
// معًا، حتى لا يفشل دخول صحيح بسبب لوحة مفاتيح الجهاز.
function normalizeDigits(v: string): string {
  return v.replace(/[٠-٩۰-۹]/g, (d) => {
    const c = d.charCodeAt(0);
    return String(c >= 0x06f0 ? c - 0x06f0 : c - 0x0660);
  });
}
function churchMeta(c: Church): Record<string, unknown> {
  return {
    id: c.id, churchName: c.churchName, country: c.country, city: c.city,
    recipientName: c.recipientName, code: c.secretaryCode,
    linkSlug: c.linkSlug, active: c.isActive, setupPending: c.setupPending,
    createdAt: c.createdAt, updatedAt: c.updatedAt,
  };
}
function emptyChurchData(c: Church): Record<string, unknown> {
  const out: Record<string, unknown> = {
    settings: { churchName: c.churchName, country: c.country, city: c.city, _u: null },
    deleted: {}, pushRequests: [], _rev: 0,
  };
  for (const k of COLLECTIONS) {
    out[k] = [];
    (out.deleted as Record<string, unknown>)[k] = [];
  }
  return out;
}

// ---------- المعالج الرئيسي ----------

export function createHandler(deps: GatewayDeps) {
  const now = deps.now ?? (() => new Date());
  const fetchFn = deps.fetchFn ?? fetch;
  const allowedOrigin = deps.env.allowedOrigin ?? "https://sa81ue11el24-web.github.io";

  // التطبيق المثبّت (WebView من file://) يرسل Origin: null، وصفحة التنزيل ترسل نطاق GitHub.
  // الجلسة في جسم الطلب لا كوكيز، فالسماح بهذين لا يفتح البيانات، والغريب يُرفض.
  function corsHeaders(req: Request): Record<string, string> {
    const origin = req.headers.get("Origin") ?? "";
    return {
      "Access-Control-Allow-Origin": new Set([allowedOrigin, "null", "file://", "https://localhost", "capacitor://localhost"]).has(origin) ? origin : allowedOrigin,
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Vary": "Origin",
    };
  }
  function json(req: Request, status: number, body: Record<string, unknown>): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(req) },
    });
  }
  function fail(req: Request, status: number, code: string, messageAr: string): Response {
    return json(req, status, { ok: false, error: code, reason: code, messageAr, detail: messageAr });
  }

  // رقم التواصل لا يعيش في الكود العام أبدًا: من أسرار الخادم، ويصل
  // العميل بعد الدخول فقط (دخول/إتمام إعداد/whoami/pull/قائمة المؤسس).
  function contactInfo() {
    const phone = String(deps.env.founderPhone ?? "").trim();
    return /^\+[0-9]{7,15}$/.test(phone)
      ? { name: "صموئيل سمعان", phone } : null;
  }

  async function requireSession(req: Request, body: Record<string, unknown>):
    Promise<{ account: Account; tokenHash: string } | Response> {
    const token = typeof body.sessionToken === "string" ? body.sessionToken : "";
    if (!token) return fail(req, 401, "need_login", MSG.needLogin);
    const tokenHash = await sha256Hex(token);
    const session = await deps.db.getSession(tokenHash);
    if (!session) return fail(req, 401, "need_login", MSG.needLogin);
    if (new Date(session.expiresAt).getTime() <= now().getTime()) {
      await deps.db.deleteSession(tokenHash);
      return fail(req, 401, "session_expired", MSG.sessionExpired);
    }
    const account = await deps.db.getAccount(session.accountId);
    if (!account || !account.isActive) return fail(req, 401, "need_login", MSG.needLogin);
    return { account, tokenHash };
  }

  async function checkClientVersion(req: Request, body: Record<string, unknown>):
    Promise<Response | null> {
    const version = await deps.db.getVersion();
    const min = version?.minVersionCode ?? 1;
    const client = typeof body.clientVersionCode === "number" ? body.clientVersionCode : 0;
    if (client < min) {
      return json(req, 426, {
        ok: false, error: "forced_update", reason: "forced_update",
        messageAr: MSG.forcedUpdate, detail: MSG.forcedUpdate,
        minVersionCode: min, latestVersionCode: version?.versionCode ?? null,
      });
    }
    return null;
  }

  async function createSessionFor(account: Account) {
    const tokenBytes = new Uint8Array(32);
    crypto.getRandomValues(tokenBytes);
    const sessionToken = bytesToBase64Url(tokenBytes);
    const expiresAt = new Date(now().getTime() + SESSION_DAYS * 86400000).toISOString();
    await deps.db.createSession({
      tokenHash: await sha256Hex(sessionToken), accountId: account.id, expiresAt,
    });
    let church: Record<string, unknown> | null = null;
    if (account.role === "secretary" && account.churchId) {
      const c = await deps.db.getChurch(account.churchId);
      if (c) church = churchMeta(c);
    }
    return {
      sessionToken, expiresAt,
      account: {
        id: account.id, code: account.id, displayName: account.displayName,
        name: account.displayName, role: account.role, churchId: account.churchId,
      },
      church, meta: church, contact: contactInfo(),
    };
  }

  async function handleLogin(req: Request, body: Record<string, unknown>): Promise<Response> {
    const accountId = normalizeDigits(cleanText(body.accountId ?? body.code, 40));
    const pin = normalizeDigits(typeof body.pin === "string" ? body.pin : "");
    const slug = cleanText(body.churchSlug ?? body.slug, 40).toLowerCase();
    if (!accountId || !pin) return fail(req, 400, "bad_request", MSG.badRequest);
    const account = await deps.db.getAccount(accountId);
    if (account?.lockedUntil && new Date(account.lockedUntil).getTime() > now().getTime()) {
      return fail(req, 429, "locked", MSG.locked);
    }
    // قفل ذرّي: تُحجز المحاولة وتُعدّ على الخادم قبل التحقق البطيء من
    // الرمز، فلا تستطيع محاولات متوازية تجاوز حدّ القفل بقراءة قديمة.
    if (account && account.isActive && account.pinHash) {
      const claim = await deps.db.claimLoginAttempt(
        account.id, MAX_FAILED_ATTEMPTS, LOCK_MINUTES);
      if (!claim.allowed) return fail(req, 429, "locked", MSG.locked);
    }
    const pinOk = await verifyPin(pin, account?.pinHash ?? DUMMY_HASH);
    let identityOk = !!account && account.isActive && pinOk;
    if (identityOk && account!.role === "secretary") {
      if (slug) {
        const c = account!.churchId ? await deps.db.getChurch(account!.churchId) : null;
        if (!c || c.linkSlug !== slug) identityOk = false;
      }
    }
    if (!identityOk) {
      return fail(req, 401, "bad_login", MSG.badLogin);
    }
    if (account!.role === "secretary") {
      const c = account!.churchId ? await deps.db.getChurch(account!.churchId) : null;
      if (!c) return fail(req, 404, "church_not_found", MSG.churchNotFound);
      if (!c.isActive) return fail(req, 403, "church_inactive", MSG.churchInactive);
    }
    await deps.db.resetLoginState(account!.id);
    return json(req, 200, { ok: true, ...(await createSessionFor(account!)) });
  }

  async function validSetupToken(token: string): Promise<SetupTokenRow | null> {
    if (!token || token.length < 32 || token.length > 128) return null;
    const row = await deps.db.getSetupToken(await sha256Hex(token));
    if (!row || row.usedAt) return null;
    if (new Date(row.expiresAt).getTime() <= now().getTime()) return null;
    return row;
  }

  async function handleSetupInfo(req: Request, body: Record<string, unknown>): Promise<Response> {
    const row = await validSetupToken(typeof body.setupToken === "string" ? body.setupToken : "");
    if (!row) return fail(req, 410, "setup_invalid", MSG.setupInvalid);
    let church: Record<string, unknown> | null = null;
    if (row.churchId) {
      const c = await deps.db.getChurch(row.churchId);
      if (c) church = churchMeta(c);
    }
    return json(req, 200, {
      ok: true, accountId: row.accountId, code: row.accountId,
      displayName: row.displayName, role: row.role, church, meta: church,
      expiresAt: row.expiresAt,
    });
  }

  async function handleSetupComplete(req: Request, body: Record<string, unknown>): Promise<Response> {
    const row = await validSetupToken(typeof body.setupToken === "string" ? body.setupToken : "");
    if (!row) return fail(req, 410, "setup_invalid", MSG.setupInvalid);
    const pin = normalizeDigits(typeof body.pin === "string" ? body.pin : "");
    if (!isAcceptablePin(pin)) return fail(req, 400, "setup_weak_pin", MSG.setupWeakPin);
    const account = await deps.db.completeSetup(row.tokenHash, await hashPin(pin));
    if (!account) return fail(req, 410, "setup_invalid", MSG.setupInvalid);
    return json(req, 200, {
      ok: true, messageAr: MSG.setupDone, ...(await createSessionFor(account)),
    });
  }

  function requireFounder(req: Request, account: Account): Response | null {
    return account.role === "founder" ? null : fail(req, 403, "founder_only", MSG.founderOnly);
  }

  async function secretaryChurch(req: Request, account: Account):
    Promise<{ church: Church } | Response> {
    if (account.role === "founder") {
      return fail(req, 403, "founder_not_allowed", MSG.founderNotAllowed);
    }
    if (account.role !== "secretary" || !account.churchId) {
      return fail(req, 403, "secretary_only", MSG.secretaryOnly);
    }
    const church = await deps.db.getChurch(account.churchId);
    if (!church) return fail(req, 404, "church_not_found", MSG.churchNotFound);
    if (!church.isActive) return fail(req, 403, "church_inactive", MSG.churchInactive);
    return { church };
  }

  async function sendOneSignal(externalId: string, title: string, text: string):
    Promise<{ ok: boolean; configured: boolean; recipients: number | null; messageAr: string }> {
    const appId = deps.env.oneSignalAppId;
    const apiKey = deps.env.oneSignalRestApiKey;
    if (!appId || !apiKey) {
      return { ok: false, configured: false, recipients: null, messageAr: MSG.pushNotConfigured };
    }
    try {
      const res = await fetchFn("https://onesignal.com/api/v1/notifications", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Authorization": `Basic ${apiKey}` },
        body: JSON.stringify({
          app_id: appId,
          include_aliases: { external_id: [externalId] },
          target_channel: "push",
          headings: { ar: title, en: title },
          contents: { ar: text, en: text },
        }),
      });
      let data: Record<string, unknown> = {};
      try { data = await res.json() as Record<string, unknown>; } catch { /* بلا JSON */ }
      if (!res.ok) return { ok: false, configured: true, recipients: null, messageAr: MSG.pushFailed };
      const recipients = typeof data.recipients === "number" ? data.recipients : null;
      if (recipients === 0) {
        return { ok: false, configured: true, recipients: 0, messageAr: MSG.pushNoRecipients };
      }
      return { ok: true, configured: true, recipients, messageAr: MSG.pushSent };
    } catch {
      return { ok: false, configured: true, recipients: null, messageAr: MSG.pushFailed };
    }
  }

  function pushExternalId(account: Account): string {
    return account.role === "secretary"
      ? `amanat:${account.churchId}:${account.id}`
      : `amanat:founder:${account.id}`;
  }

  async function handle(req: Request): Promise<Response> {
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(req) });
    }
    if (req.method !== "POST") return fail(req, 405, "method_not_allowed", MSG.badRequest);
    let body: Record<string, unknown>;
    try {
      body = await req.json() as Record<string, unknown>;
    } catch {
      return fail(req, 400, "bad_request", MSG.badRequest);
    }
    const action = typeof body.action === "string" ? body.action : "";

    try {
      switch (action) {
        case "login":
          return await handleLogin(req, body);
        case "setup-info":
        case "setup-status":
          return await handleSetupInfo(req, body);
        case "setup-complete":
          return await handleSetupComplete(req, body);

        case "version": {
          const v = await deps.db.getVersion();
          if (!v) return fail(req, 404, "no_version", MSG.noVersion);
          return json(req, 200, {
            ok: true, versionCode: v.versionCode, versionName: v.versionName,
            notesAr: v.notesAr, minVersionCode: v.minVersionCode,
            stamp: "الإصدار ١ · نحو خدمة أفضل · فكرة Samuel Samaan",
          });
        }

        case "logout": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          await deps.db.deleteSession(auth.tokenHash);
          return json(req, 200, { ok: true });
        }

        case "whoami": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          let church: Record<string, unknown> | null = null;
          if (auth.account.role === "secretary" && auth.account.churchId) {
            const c = await deps.db.getChurch(auth.account.churchId);
            if (!c) return fail(req, 404, "church_not_found", MSG.churchNotFound);
            if (!c.isActive) return fail(req, 403, "church_inactive", MSG.churchInactive);
            church = churchMeta(c);
          }
          return json(req, 200, {
            ok: true,
            account: {
              id: auth.account.id, code: auth.account.id,
              displayName: auth.account.displayName, name: auth.account.displayName,
              role: auth.account.role, churchId: auth.account.churchId,
            },
            church, meta: church, contact: contactInfo(),
          });
        }

        // ----- المؤسس: مشاركة التطبيق والبيانات الوصفية فقط -----
        case "churches-list": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const denied = requireFounder(req, auth.account);
          if (denied) return denied;
          const churches = await deps.db.listChurches();
          return json(req, 200, {
            ok: true,
            founder: { name: auth.account.displayName, code: auth.account.id },
            churches: churches.map(churchMeta), contact: contactInfo(),
          });
        }

        case "church-create": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const denied = requireFounder(req, auth.account);
          if (denied) return denied;
          const churchName = cleanText(body.churchName, 80);
          const recipientName = cleanText(body.recipientName, 60);
          const secretaryCode = cleanText(body.code ?? body.secretaryCode, 40);
          const linkSlug = cleanText(body.linkSlug ?? body.slug, 40).toLowerCase();
          if (!churchName || !recipientName || !secretaryCode || !linkSlug) {
            return fail(req, 400, "bad_request", MSG.badRequest);
          }
          if (!validSlug(linkSlug)) return fail(req, 400, "bad_slug", MSG.badSlug);
          if (secretaryCode === auth.account.id) {
            return fail(req, 400, "church_conflict", MSG.churchConflict);
          }
          const tokenBytes = new Uint8Array(32);
          crypto.getRandomValues(tokenBytes);
          const setupToken = bytesToBase64Url(tokenBytes);
          const expiresAt = new Date(now().getTime() + 24 * 3600000).toISOString();
          const church = await deps.db.createChurchWithInvite({
            churchName, country: cleanText(body.country, 60),
            city: cleanText(body.city, 60), recipientName, secretaryCode, linkSlug,
            setupTokenHash: await sha256Hex(setupToken),
            setupExpiresAt: expiresAt, createdBy: auth.account.id,
          });
          if (!church) return fail(req, 409, "church_conflict", MSG.churchConflict);
          const base = deps.env.setupBaseUrl ??
            "https://sa81ue11el24-web.github.io/amanat-alsirr-churches/";
          const sep = base.includes("?") ? "&" : "?";
          const churchLink = `${base}${sep}church=${encodeURIComponent(linkSlug)}`;
          const setupLink = `${churchLink}#setup=${setupToken}`;
          return json(req, 200, {
            ok: true, messageAr: MSG.churchCreated, church: churchMeta(church),
            meta: churchMeta(church), setupToken, setupLink, churchLink, expiresAt,
          });
        }

        case "church-update-meta": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const denied = requireFounder(req, auth.account);
          if (denied) return denied;
          const id = cleanText(body.churchId ?? body.id, 80);
          const churchName = cleanText(body.churchName, 80);
          const linkSlug = cleanText(body.linkSlug ?? body.slug, 40).toLowerCase();
          if (!id || !churchName || !linkSlug) return fail(req, 400, "bad_request", MSG.badRequest);
          if (!validSlug(linkSlug)) return fail(req, 400, "bad_slug", MSG.badSlug);
          const church = await deps.db.updateChurchMeta(id, {
            churchName, country: cleanText(body.country, 60),
            city: cleanText(body.city, 60), linkSlug,
          });
          if (!church) return fail(req, 409, "church_conflict", MSG.churchConflict);
          return json(req, 200, {
            ok: true, messageAr: MSG.churchUpdated,
            church: churchMeta(church), meta: churchMeta(church),
          });
        }

        case "church-toggle": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const denied = requireFounder(req, auth.account);
          if (denied) return denied;
          const id = cleanText(body.churchId ?? body.id, 80);
          const current = id ? await deps.db.getChurch(id) : null;
          if (!current) return fail(req, 404, "church_not_found", MSG.churchNotFound);
          const active = typeof body.active === "boolean" ? body.active : !current.isActive;
          const church = await deps.db.setChurchActive(id, active);
          if (!church) return fail(req, 404, "church_not_found", MSG.churchNotFound);
          return json(req, 200, {
            ok: true, church: churchMeta(church), meta: churchMeta(church),
            messageAr: church.isActive ? "فُعّلت الكنيسة." : "أُوقفت الكنيسة، لن يقدر أمين سرها الدخول.",
          });
        }

        case "church-secretary-reset-setup": {
          // المؤسس يعيد إصدار رابط إعداد أمين السر (نسي رمزه أو لم يصله
          // الرابط): الروابط القديمة والجلسات والرمز القديم تموت ذرّيًا،
          // وأمين السر يختار رمزًا جديدًا بنفسه فلا يراه المؤسس أبدًا.
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const denied = requireFounder(req, auth.account);
          if (denied) return denied;
          const id = cleanText(body.churchId ?? body.id, 80);
          const current = id ? await deps.db.getChurch(id) : null;
          if (!current) return fail(req, 404, "church_not_found", MSG.churchNotFound);
          const tokenBytes = new Uint8Array(32);
          crypto.getRandomValues(tokenBytes);
          const setupToken = bytesToBase64Url(tokenBytes);
          const expiresAt = new Date(now().getTime() + 24 * 3600000).toISOString();
          const church = await deps.db.resetSecretarySetup(
            id, await sha256Hex(setupToken), expiresAt, auth.account.id);
          if (!church) return fail(req, 400, "bad_request", MSG.badRequest);
          const base = deps.env.setupBaseUrl ??
            "https://sa81ue11el24-web.github.io/amanat-alsirr-churches/";
          const sep = base.includes("?") ? "&" : "?";
          const churchLink = `${base}${sep}church=${encodeURIComponent(church.linkSlug)}`;
          const setupLink = `${churchLink}#setup=${setupToken}`;
          return json(req, 200, {
            ok: true, church: churchMeta(church), meta: churchMeta(church),
            setupToken, setupLink, churchLink, expiresAt,
            messageAr: "أُنشئ رابط إعداد جديد لأمين السر، وأُلغيت روابطه القديمة وجلساته ورمزه القديم. أرسل رسالة الدعوة إليه وحده، فيختار رمزه الجديد بنفسه.",
          });
        }

        case "church-delete": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const denied = requireFounder(req, auth.account);
          if (denied) return denied;
          const id = cleanText(body.churchId ?? body.id, 80);
          if (!id || !(await deps.db.deleteChurch(id))) {
            return fail(req, 404, "church_not_found", MSG.churchNotFound);
          }
          return json(req, 200, { ok: true, messageAr: MSG.churchDeleted });
        }

        // ----- بيانات الكنيسة: أمين سرها وحده، المؤسس مرفوض -----
        case "pull": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const scoped = await secretaryChurch(req, auth.account);
          if (scoped instanceof Response) return scoped;
          const outdated = await checkClientVersion(req, body);
          if (outdated) return outdated;
          const row = await deps.db.getData(scoped.church.id);
          return json(req, 200, {
            ok: true,
            data: row?.data ?? emptyChurchData(scoped.church),
            revision: row?.revision ?? 0,
            updatedAt: row?.updatedAt ?? null,
            church: churchMeta(scoped.church), meta: churchMeta(scoped.church),
            contact: contactInfo(),
          });
        }

        case "push": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const scoped = await secretaryChurch(req, auth.account);
          if (scoped instanceof Response) return scoped;
          const outdated = await checkClientVersion(req, body);
          if (outdated) return outdated;
          if (!("data" in body) || typeof body.baseRevision !== "number") {
            return fail(req, 400, "bad_request", MSG.badRequest);
          }
          const d = body.data as Record<string, unknown> | null;
          if (!d || typeof d !== "object" || Array.isArray(d) ||
              COLLECTIONS.some((k) => !Array.isArray(d[k])) ||
              !d.deleted || typeof d.deleted !== "object" || Array.isArray(d.deleted)) {
            return fail(req, 400, "bad_data_shape", MSG.badDataShape);
          }
          if (containsForbiddenKey(body.data, 0)) {
            return fail(req, 400, "plaintext_forbidden", MSG.plaintextForbidden);
          }
          // اسم الكنيسة حصريًا من المؤسس: يُفرض خادميًا مهما أرسل العميل
          const data = JSON.parse(JSON.stringify(d)) as Record<string, unknown>;
          data.settings = {
            churchName: scoped.church.churchName,
            country: scoped.church.country, city: scoped.church.city,
            _u: (d.settings as Record<string, unknown> | undefined)?._u ?? null,
          };
          if (!Array.isArray(data.pushRequests)) data.pushRequests = [];
          const saved = await deps.db.saveData(
            scoped.church.id, data, body.baseRevision, auth.account.id);
          if (!saved) return fail(req, 409, "conflict", MSG.conflict);
          return json(req, 200, {
            ok: true, revision: saved.revision, updatedAt: saved.updatedAt,
            church: churchMeta(scoped.church), meta: churchMeta(scoped.church),
          });
        }

        // ----- حسابي: الاسم والرمز (أمين السر والمؤسس كلٌّ لنفسه) -----
        case "change-name": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          if (auth.account.role !== "secretary") {
            return fail(req, 403, "secretary_only", MSG.secretaryOnly);
          }
          const name = cleanText(body.name ?? body.displayName, 60);
          if (!name) return fail(req, 400, "bad_request", MSG.badRequest);
          if (!(await deps.db.updateAccountName(auth.account.id, name))) {
            return fail(req, 500, "server_error", MSG.badRequest);
          }
          return json(req, 200, { ok: true, messageAr: MSG.nameChanged, displayName: name });
        }

        case "change-pin": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const currentPin = normalizeDigits(typeof body.currentPin === "string" ? body.currentPin : "");
          const newPin = normalizeDigits(typeof body.newPin === "string" ? body.newPin : "");
          if (!(await verifyPin(currentPin, auth.account.pinHash))) {
            return fail(req, 401, "bad_login", MSG.currentPinWrong);
          }
          if (!isAcceptablePin(newPin)) return fail(req, 400, "setup_weak_pin", MSG.setupWeakPin);
          if (!(await deps.db.updateAccountPin(auth.account.id, await hashPin(newPin)))) {
            return fail(req, 500, "server_error", MSG.badRequest);
          }
          await deps.db.deleteOtherSessions(auth.account.id, auth.tokenHash);
          return json(req, 200, { ok: true, messageAr: MSG.pinChanged });
        }

        // ----- نسخة احتياطية مشفّرة عند المؤسس + استعادة مؤكدة -----
        case "backup-export": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const denied = requireFounder(req, auth.account);
          if (denied) return denied;
          const payload = await deps.db.exportAll();
          return json(req, 200, {
            ok: true, exportedAt: now().toISOString(),
            data: payload, registry: payload.registry, churches: payload.churches,
          });
        }

        case "restore": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const denied = requireFounder(req, auth.account);
          if (denied) return denied;
          const payload = body.data as ExportPayload | undefined;
          const founder = payload?.registry?.founder;
          if (!payload || !founder || !founder.code ||
              !/^pbkdf2\$\d+\$[0-9a-f]+\$[0-9a-f]{64}$/.test(founder.pinHash || "") ||
              !Array.isArray(payload.registry.churches) || !Array.isArray(payload.churches) ||
              payload.registry.churches.some((c) =>
                !c.id || !c.churchName || !c.code || !validSlug(String(c.linkSlug || "")) ||
                (c.secretaryPinHash != null &&
                  !/^pbkdf2\$\d+\$[0-9a-f]+\$[0-9a-f]{64}$/.test(String(c.secretaryPinHash)))) ||
              payload.churches.some((c) => !c.churchId || !c.data ||
                containsForbiddenKey(c.data, 0))) {
            return fail(req, 400, "restore_bad", MSG.restoreBad);
          }
          const report = await deps.db.restoreAll(payload);
          if (!report) return fail(req, 400, "restore_bad", MSG.restoreBad);
          return json(req, 200, { ok: true, messageAr: MSG.restoreDone, report });
        }

        case "download-url": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const v = await deps.db.getVersion();
          if (!v || !v.apkPath) return fail(req, 404, "download_unavailable", MSG.downloadUnavailable);
          const url = await deps.storage.createSignedUrl(v.apkPath, DOWNLOAD_TTL_SECONDS);
          if (!url) return fail(req, 404, "download_unavailable", MSG.downloadUnavailable);
          return json(req, 200, {
            ok: true, url, expiresInSeconds: DOWNLOAD_TTL_SECONDS,
            versionCode: v.versionCode, versionName: v.versionName,
          });
        }

        case "push-test": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const sent = await sendOneSignal(
            pushExternalId(auth.account), "أمانة السر",
            "هذا إشعار اختبار: الإشعارات الفورية تعمل على هذا الجهاز.");
          if (!sent.ok) {
            return json(req, sent.configured ? 502 : 503, {
              ok: false, configured: sent.configured, recipients: sent.recipients,
              error: sent.configured ? "push_failed" : "push_not_configured",
              reason: sent.configured ? "push_failed" : "push_not_configured",
              messageAr: sent.messageAr, detail: sent.messageAr,
            });
          }
          return json(req, 200, {
            ok: true, configured: true, recipients: sent.recipients,
            messageAr: "أُرسل إشعار الاختبار" +
              (sent.recipients != null ? ` (المستلمون: ${sent.recipients})` : "") + ".",
          });
        }

        case "push-deliver": {
          const auth = await requireSession(req, body);
          if (auth instanceof Response) return auth;
          const scoped = await secretaryChurch(req, auth.account);
          if (scoped instanceof Response) return scoped;
          const requestId = cleanText(body.requestId, 120);
          if (!requestId) return fail(req, 400, "bad_request", MSG.badRequest);
          const row = await deps.db.getData(scoped.church.id);
          const data = (row?.data ?? {}) as Record<string, unknown>;
          const requests = Array.isArray(data.pushRequests)
            ? data.pushRequests as Array<Record<string, unknown>> : [];
          const request = requests.find((r) => r && r.id === requestId);
          if (!request) {
            return fail(req, 404, "request_not_found",
              "طلب الإشعار غير موجود على الخادم بعد، فالمزامنة لم تكتمل.");
          }
          if (request.status === "sent") {
            return json(req, 200, {
              ok: true, duplicate: true,
              recipients: typeof request.recipients === "number" ? request.recipients : null,
            });
          }
          // المصدر يجب أن يوجد فعلًا في بيانات الكنيسة (لا نص حر من العميل)
          if (request.kind === "notification") {
            const notifications = Array.isArray(data.notifications)
              ? data.notifications as Array<Record<string, unknown>> : [];
            if (!notifications.some((n) => n && n.id === request.sourceId)) {
              return fail(req, 404, "source_not_found",
                "مصدر الإشعار غير موجود في بيانات الكنيسة على الخادم.");
            }
          } else if (request.kind !== "test") {
            return fail(req, 400, "bad_request", MSG.badRequest);
          }
          const text = cleanText(request.text, 300) || "إشعار جديد من تطبيق أمانة السر";
          const sent = await sendOneSignal(pushExternalId(auth.account), "أمانة السر", text);
          if (!sent.ok) {
            return json(req, sent.configured ? 502 : 503, {
              ok: false, configured: sent.configured, recipients: sent.recipients,
              error: sent.configured ? "push_failed" : "push_not_configured",
              reason: sent.configured
                ? (sent.recipients === 0 ? "no-recipients" : "push_failed")
                : "push_not_configured",
              messageAr: sent.messageAr, detail: sent.messageAr,
            });
          }
          await deps.db.markPushRequestSent(scoped.church.id, requestId, sent.recipients);
          return json(req, 200, { ok: true, duplicate: false, recipients: sent.recipients });
        }

        default:
          return fail(req, 400, "unknown_action", MSG.unknownAction);
      }
    } catch {
      return fail(req, 500, "server_error", "حدث خطأ في الخادم. حاول من جديد.");
    }
  }

  return handle;
}
