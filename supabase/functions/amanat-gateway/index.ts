// amanat-gateway — نقطة تشغيل Supabase Edge Function
// تصل منطق handler.ts بقاعدة البيانات بمفتاح الخادم (service_role) الذي
// يبقى داخل الخادم ولا يصل إلى أي جهاز أو صفحة.
// تُنشر مع إيقاف التحقق الافتراضي من JWT ‏(--no-verify-jwt) لأن الدخول
// هنا برقم تعريف + رمز وجلسة خاصة بنا، لا بحسابات Supabase Auth.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  createHandler,
  type Account,
  type Church,
  type GatewayDb,
  type GatewayStorage,
} from "./handler.ts";

const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const supabase = createClient(supabaseUrl, serviceRoleKey, {
  auth: { persistSession: false },
});

function toAccount(r: Record<string, unknown>): Account {
  return {
    id: r.id as string,
    displayName: r.display_name as string,
    role: r.role as string,
    churchId: (r.church_id as string | null) ?? null,
    pinHash: r.pin_hash as string,
    isActive: r.is_active as boolean,
    failedAttempts: r.failed_attempts as number,
    lockedUntil: (r.locked_until as string | null) ?? null,
  };
}

async function toChurch(r: Record<string, unknown>): Promise<Church> {
  // setupPending: لا حساب أمين سر بعد (لم يكمل رابط إعداده)
  const { data: account } = await supabase
    .from("amanat_accounts")
    .select("id")
    .eq("church_id", r.id as string)
    .eq("role", "secretary")
    .maybeSingle();
  let recipientName = r.recipient_name as string;
  if (account) {
    const { data: full } = await supabase
      .from("amanat_accounts")
      .select("display_name")
      .eq("id", account.id)
      .maybeSingle();
    if (full?.display_name) recipientName = full.display_name;
  }
  return {
    id: r.id as string,
    churchName: r.church_name as string,
    country: (r.country as string) ?? "",
    city: (r.city as string) ?? "",
    recipientName,
    secretaryCode: r.secretary_code as string,
    linkSlug: r.link_slug as string,
    isActive: r.is_active as boolean,
    setupPending: !account,
    createdAt: (r.created_at as string | null) ?? null,
    updatedAt: (r.updated_at as string | null) ?? null,
  };
}

const CHURCH_COLS =
  "id, church_name, country, city, recipient_name, secretary_code, link_slug, is_active, created_at, updated_at";

const db: GatewayDb = {
  async getAccount(id) {
    const { data } = await supabase
      .from("amanat_accounts")
      .select("id, display_name, role, church_id, pin_hash, is_active, failed_attempts, locked_until")
      .eq("id", id)
      .maybeSingle();
    return data ? toAccount(data) : null;
  },

  async claimLoginAttempt(id, maxAttempts, lockMinutes) {
    // ذرّي في SQL: العدّ والقفل في UPDATE واحد، لا قراءة ثم كتابة
    const { data, error } = await supabase.rpc("amanat_claim_login_attempt", {
      p_account_id: id, p_max_attempts: maxAttempts, p_lock_minutes: lockMinutes,
    });
    if (error || !data || !data.length) {
      return { allowed: false, failedAttempts: maxAttempts, lockedUntil: null };
    }
    return {
      allowed: data[0].allowed === true,
      failedAttempts: data[0].failed_attempts,
      lockedUntil: data[0].locked_until,
    };
  },

  async resetLoginState(id) {
    await supabase
      .from("amanat_accounts")
      .update({ failed_attempts: 0, locked_until: null })
      .eq("id", id);
  },

  async createSession(row) {
    await supabase.from("amanat_sessions").insert({
      token_hash: row.tokenHash,
      account_id: row.accountId,
      expires_at: row.expiresAt,
    });
  },

  async getSession(tokenHash) {
    const { data } = await supabase
      .from("amanat_sessions")
      .select("token_hash, account_id, expires_at")
      .eq("token_hash", tokenHash)
      .maybeSingle();
    if (!data) return null;
    return { tokenHash: data.token_hash, accountId: data.account_id, expiresAt: data.expires_at };
  },

  async deleteSession(tokenHash) {
    await supabase.from("amanat_sessions").delete().eq("token_hash", tokenHash);
  },

  async deleteOtherSessions(accountId, keepTokenHash) {
    await supabase
      .from("amanat_sessions")
      .delete()
      .eq("account_id", accountId)
      .neq("token_hash", keepTokenHash);
  },

  async getChurch(id) {
    const { data } = await supabase
      .from("amanat_churches")
      .select(CHURCH_COLS)
      .eq("id", id)
      .maybeSingle();
    return data ? await toChurch(data) : null;
  },

  async listChurches() {
    const { data } = await supabase
      .from("amanat_churches")
      .select(CHURCH_COLS)
      .order("created_at");
    const out: Church[] = [];
    for (const row of data ?? []) out.push(await toChurch(row));
    return out;
  },

  async createChurchWithInvite(fields) {
    const { data, error } = await supabase.rpc("amanat_create_church", {
      p_church_name: fields.churchName,
      p_country: fields.country,
      p_city: fields.city,
      p_recipient_name: fields.recipientName,
      p_secretary_code: fields.secretaryCode,
      p_link_slug: fields.linkSlug,
      p_setup_token_hash: fields.setupTokenHash,
      p_setup_expires_at: fields.setupExpiresAt,
      p_created_by: fields.createdBy,
    });
    if (error || !data || !data.length) return null;
    return await toChurch(data[0]);
  },

  async updateChurchMeta(id, fields) {
    const { data } = await supabase
      .from("amanat_churches")
      .update({
        church_name: fields.churchName,
        country: fields.country,
        city: fields.city,
        link_slug: fields.linkSlug,
        updated_at: new Date().toISOString(),
      })
      .eq("id", id)
      .select(CHURCH_COLS)
      .maybeSingle();
    return data ? await toChurch(data) : null;
  },

  async setChurchActive(id, active) {
    const { data } = await supabase
      .from("amanat_churches")
      .update({ is_active: active, updated_at: new Date().toISOString() })
      .eq("id", id)
      .select(CHURCH_COLS)
      .maybeSingle();
    return data ? await toChurch(data) : null;
  },

  async deleteChurch(id) {
    const { data, error } = await supabase.rpc("amanat_delete_church", {
      p_church_id: id,
    });
    return !error && data === true;
  },

  async getData(churchId) {
    const { data } = await supabase
      .from("amanat_church_data")
      .select("church_id, data, revision, updated_at, updated_by")
      .eq("church_id", churchId)
      .maybeSingle();
    if (!data) return null;
    return {
      churchId: data.church_id,
      data: data.data,
      revision: data.revision,
      updatedAt: data.updated_at,
      updatedBy: data.updated_by,
    };
  },

  async saveData(churchId, data, expectedRevision, accountId) {
    if (expectedRevision === 0) {
      const { data: inserted, error } = await supabase
        .from("amanat_church_data")
        .insert({ church_id: churchId, data, revision: 1, updated_by: accountId })
        .select("church_id, data, revision, updated_at, updated_by")
        .maybeSingle();
      if (error || !inserted) return null;
      return {
        churchId: inserted.church_id, data: inserted.data,
        revision: inserted.revision, updatedAt: inserted.updated_at,
        updatedBy: inserted.updated_by,
      };
    }
    const { data: updated } = await supabase
      .from("amanat_church_data")
      .update({
        data,
        revision: expectedRevision + 1,
        updated_at: new Date().toISOString(),
        updated_by: accountId,
      })
      .eq("church_id", churchId)
      .eq("revision", expectedRevision)
      .select("church_id, data, revision, updated_at, updated_by")
      .maybeSingle();
    if (!updated) return null;
    return {
      churchId: updated.church_id, data: updated.data,
      revision: updated.revision, updatedAt: updated.updated_at,
      updatedBy: updated.updated_by,
    };
  },

  async getVersion() {
    const { data } = await supabase
      .from("amanat_app_version")
      .select("version_code, version_name, notes_ar, min_version_code, apk_path")
      .eq("id", "main")
      .maybeSingle();
    if (!data) return null;
    return {
      versionCode: data.version_code,
      versionName: data.version_name,
      notesAr: data.notes_ar,
      minVersionCode: data.min_version_code,
      apkPath: data.apk_path,
    };
  },

  async getSetupToken(tokenHash) {
    const { data } = await supabase
      .from("amanat_setup_tokens")
      .select("token_hash, account_id, display_name, role, church_id, expires_at, used_at")
      .eq("token_hash", tokenHash)
      .maybeSingle();
    if (!data) return null;
    return {
      tokenHash: data.token_hash, accountId: data.account_id,
      displayName: data.display_name, role: data.role,
      churchId: data.church_id, expiresAt: data.expires_at, usedAt: data.used_at,
    };
  },

  async completeSetup(tokenHash, pinHash) {
    const { data, error } = await supabase.rpc("amanat_complete_setup", {
      p_token_hash: tokenHash,
      p_pin_hash: pinHash,
    });
    if (error || !data || !data.length) return null;
    const row = data[0];
    return {
      id: row.id, displayName: row.display_name, role: row.role,
      churchId: row.church_id, pinHash: "", isActive: true,
      failedAttempts: 0, lockedUntil: null,
    };
  },

  async resetSecretarySetup(churchId, tokenHash, expiresAt, createdBy) {
    const { data, error } = await supabase.rpc("amanat_reset_secretary_setup", {
      p_church_id: churchId, p_token_hash: tokenHash,
      p_expires_at: expiresAt, p_created_by: createdBy,
    });
    if (error || !data || !data.length) return null;
    return await toChurch(data[0]);
  },

  async updateAccountName(id, displayName) {
    const { data } = await supabase
      .from("amanat_accounts")
      .update({ display_name: displayName })
      .eq("id", id)
      .select("id, church_id")
      .maybeSingle();
    if (!data) return false;
    if (data.church_id) {
      await supabase
        .from("amanat_churches")
        .update({ recipient_name: displayName, updated_at: new Date().toISOString() })
        .eq("id", data.church_id);
    }
    return true;
  },

  async updateAccountPin(id, pinHash) {
    const { data } = await supabase
      .from("amanat_accounts")
      .update({ pin_hash: pinHash, failed_attempts: 0, locked_until: null })
      .eq("id", id)
      .select("id")
      .maybeSingle();
    return !!data;
  },

  async exportAll() {
    const { data: founder } = await supabase
      .from("amanat_accounts")
      .select("id, display_name, pin_hash")
      .eq("role", "founder")
      .maybeSingle();
    const churches = await db.listChurches();
    const registryChurches: Array<Record<string, unknown>> = [];
    const churchRows: Array<{ churchId: string; rowId: string; data: unknown }> = [];
    for (const c of churches) {
      const { data: secretary } = await supabase
        .from("amanat_accounts")
        .select("pin_hash")
        .eq("church_id", c.id)
        .eq("role", "secretary")
        .maybeSingle();
      registryChurches.push({
        id: c.id, churchName: c.churchName, country: c.country, city: c.city,
        recipientName: c.recipientName, code: c.secretaryCode,
        linkSlug: c.linkSlug, active: c.isActive, setupPending: c.setupPending,
        secretaryPinHash: secretary?.pin_hash ?? null,
      });
      const row = await db.getData(c.id);
      churchRows.push({
        churchId: c.id,
        rowId: "amanat-church-" + c.id,
        data: row?.data ?? null,
      });
    }
    return {
      registry: {
        founder: founder
          ? { name: founder.display_name, code: founder.id, pinHash: founder.pin_hash }
          : null,
        churches: registryChurches,
      },
      churches: churchRows,
    };
  },

  async restoreAll(payload) {
    const { data, error } = await supabase.rpc("amanat_restore", {
      p_payload: payload,
    });
    if (error || !data) return null;
    return data as Array<{ rowId: string; ok: boolean; error?: string }>;
  },

  async markPushRequestSent(churchId, requestId, recipients) {
    for (let attempt = 0; attempt < 3; attempt++) {
      const row = await db.getData(churchId);
      if (!row) return false;
      const data = JSON.parse(JSON.stringify(row.data)) as Record<string, unknown>;
      const requests = Array.isArray(data.pushRequests)
        ? data.pushRequests as Array<Record<string, unknown>> : [];
      const request = requests.find((r) => r && r.id === requestId);
      if (!request) return false;
      if (request.status === "sent") return true;
      const at = new Date().toISOString();
      request.status = "sent";
      request.sentAt = at;
      request._u = at;
      request.claimedBy = null;
      request.claimedAt = null;
      request.lastError = null;
      request.nextAttemptAt = null;
      if (recipients != null) request.recipients = recipients;
      data.pushRequests = requests;
      const saved = await db.saveData(churchId, data, row.revision, row.updatedBy ?? "");
      if (saved) return true;
    }
    return false;
  },
};

const storage: GatewayStorage = {
  async createSignedUrl(path, expiresInSeconds) {
    const { data, error } = await supabase.storage
      .from("amanat-apk")
      .createSignedUrl(path, expiresInSeconds);
    if (error || !data) return null;
    return data.signedUrl;
  },
};

const handle = createHandler({
  db,
  storage,
  env: {
    allowedOrigin: Deno.env.get("ALLOWED_ORIGIN") ?? undefined,
    oneSignalAppId: Deno.env.get("ONESIGNAL_APP_ID") ?? undefined,
    oneSignalRestApiKey: Deno.env.get("ONESIGNAL_REST_API_KEY") ?? undefined,
    setupBaseUrl: Deno.env.get("SETUP_BASE_URL") ?? undefined,
    founderPhone: Deno.env.get("FOUNDER_PHONE") ?? undefined,
  },
});

Deno.serve(handle);
