'use strict';
/* منطق «أمانة السر» القابل للاختبار: جلسة، تنقّل، إصدارات، بحث شامل،
   عميل وسيط. يعمل في المتصفح (window.AmanatCore) وفي Node للاختبارات.
   لا أسرار هنا إطلاقًا. */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.AmanatCore = api;
})(typeof self !== 'undefined' ? self : this, function () {

  /* الجلسة: تبقى بعد الإغلاق وإعادة الفتح حتى تسجيل الخروج الصريح،
     والخروج يلغيها على الخادم أيضًا. رمز الجلسة وحده يُحفظ على الجهاز،
     لا رمز الدخول أبدًا. */
  const SESSION_KEY = 'amanat-secure-session-v1';
  function createSessionStore(storage) {
    return {
      load() {
        try {
          const raw = storage.getItem(SESSION_KEY);
          if (!raw) return null;
          const s = JSON.parse(raw);
          return (s && s.sessionToken && s.account && s.account.code) ? s : null;
        } catch (e) { return null; }
      },
      save(session) { storage.setItem(SESSION_KEY, JSON.stringify(session)); },
      clear() { storage.removeItem(SESSION_KEY); }
    };
  }

  /* التنقّل خطوة خطوة: الرجوع للشاشة السابقة بنفس مكان التمرير،
     وإن لم توجد سابقة فالرئيسية. */
  function createNavStack(homeScreen) {
    const stack = [{ screen: homeScreen || 'home', scrollY: 0 }];
    return {
      current() { return stack[stack.length - 1]; },
      depth() { return stack.length; },
      push(entry, scrollY) {
        stack[stack.length - 1].scrollY = scrollY || 0;
        stack.push(Object.assign({ scrollY: 0 }, entry));
        return stack[stack.length - 1];
      },
      back() {
        if (stack.length > 1) stack.pop();
        return stack[stack.length - 1];
      },
      reset(screen) {
        stack.length = 0;
        stack.push({ screen: screen || homeScreen || 'home', scrollY: 0 });
        return stack[0];
      },
      entries() { return stack.slice(); }
    };
  }

  function isNewerVersion(remote, local) {
    const r = parseInt(remote, 10), l = parseInt(local, 10);
    return Number.isFinite(r) && Number.isFinite(l) && r > l;
  }
  function isBelowMinVersionCode(appVersionCode, minVersionCode) {
    const a = parseInt(appVersionCode, 10), m = parseInt(minVersionCode, 10);
    return Number.isFinite(a) && Number.isFinite(m) && a < m;
  }
  function normalizeVersionInfo(info, appVersionCode) {
    info = info || {};
    return {
      currentVersionCode: appVersionCode,
      latestVersionCode: info.versionCode,
      latestVersionName: info.versionName || '',
      minVersionCode: info.minVersionCode,
      notesAr: info.notesAr || '',
      updateAvailable: isNewerVersion(info.versionCode, appVersionCode),
      forcedUpdate: isBelowMinVersionCode(appVersionCode, info.minVersionCode)
    };
  }

  /* بحث عربي متسامح مع الهمزات والتاء المربوطة، على شاشة مستقلة */
  function norm(s) {
    return String(s || '').toLowerCase()
      .replace(/[ً-ٰٟـ]/g, '').replace(/[إأآا]/g, 'ا').replace(/ى/g, 'ي')
      .replace(/ة/g, 'ه').replace(/ؤ/g, 'و').replace(/ئ/g, 'ي')
      .replace(/\s+/g, ' ').trim();
  }
  const SEARCH_COLLECTIONS = [
    ['members', 'الأعضاء', ['name', 'phone', 'email', 'address', 'category', 'memberServices', 'notes']],
    ['services', 'الخدمات', ['name', 'type', 'responsible', 'when', 'description']],
    ['minutes', 'محاضر الجلسات', ['title', 'attendees', 'decisions', 'text']],
    ['letters', 'الكتب والمراسلات', ['number', 'party', 'subject', 'text', 'notes']],
    ['events', 'المناسبات', ['title', 'place', 'description']],
    ['weekly', 'البرنامج الأسبوعي', ['day', 'title', 'responsible', 'place']],
    ['studies', 'الدراسات', ['title', 'reference', 'text']],
    ['verses', 'آيات محفوظة', ['text', 'reference']],
    ['prayers', 'طلبات الصلاة', ['name', 'request']],
    ['notifications', 'الإشعارات', ['title', 'text']]
  ];
  function searchAll(db, query) {
    const q = norm(query);
    const groups = [];
    if (!q || !db) return groups;
    for (const [col, label, fields] of SEARCH_COLLECTIONS) {
      const hits = (db[col] || []).filter((item) =>
        item && norm(fields.map((f) => item[f]).filter(Boolean).join(' ')).includes(q));
      if (hits.length) groups.push({ col, label, items: hits });
    }
    return groups;
  }
  function countResults(groups) {
    return (groups || []).reduce((n, g) => n + g.items.length, 0);
  }

  function validatePin(pin, confirmPin) {
    if (!pin || pin.length < 6) return 'الرمز قصير: اختر 6 خانات على الأقل';
    if (/^(.)\1+$/.test(pin)) return 'لا تجعل الرمز خانة واحدة مكررة';
    if (confirmPin != null && pin !== confirmPin) return 'الرمزان غير متطابقين، أعد كتابتهما';
    return '';
  }

  /* عميل الوسيط الخادمي amanat-gateway (العقد في API-CONTRACT.md):
     كل طلب POST بجسم JSON فيه action، والجلسة sessionToken في الجسم،
     وclientVersionCode مع pull/push. الأخطاء {error, messageAr}. */
  function createApiClient(opts) {
    const fetchFn = opts.fetchFn;
    const clientVersionCode = opts.appVersionCode;
    const base = String(opts.apiBase || '').replace(/\/+$/, '');
    async function call(action, body) {
      if (!base) {
        const e = new Error('لم يُربط الوسيط الخادمي بعد');
        e.code = 'not-configured';
        throw e;
      }
      let res;
      // مهلة قصوى حتى لا يعلّق التطبيق على تحميل لا ينتهي إن تأخر الخادم
      const ctrl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), 20000) : null;
      try {
        res = await fetchFn(base, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(Object.assign({ action }, body || {})),
          signal: ctrl ? ctrl.signal : undefined
        });
      } catch (err) {
        if (timer) clearTimeout(timer);
        const e = new Error('لا اتصال بالوسيط الآن');
        e.code = 'offline';
        e.network = true;
        throw e;
      }
      if (timer) clearTimeout(timer);
      let data = null;
      try { data = await res.json(); } catch (e) { /* رد بلا JSON */ }
      if (!res.ok || (data && data.ok === false)) {
        const e = new Error((data && (data.messageAr || data.detail)) ||
          ('خطأ من الوسيط (' + res.status + ')'));
        e.code = (data && (data.error || data.reason)) || 'server';
        e.status = res.status;
        e.data = data;
        throw e;
      }
      // رقم تواصل المؤسس يصل من الخادم بعد الدخول فقط، ولا يعيش في الكود
      if (opts.onContact && data && data.contact && data.contact.phone) {
        opts.onContact(String(data.contact.phone));
      }
      return data || {};
    }
    return {
      configured: !!base,
      call,
      login(accountId, pin, churchSlug) {
        return call('login', { accountId, pin, churchSlug: churchSlug || '' });
      },
      logout(sessionToken) { return call('logout', { sessionToken }); },
      whoami(sessionToken) { return call('whoami', { sessionToken }); },
      version() { return call('version', {}); },
      downloadUrl(sessionToken) { return call('download-url', { sessionToken }); },
      pushTest(sessionToken) { return call('push-test', { sessionToken }); },
      pushDeliver(sessionToken, requestId) {
        return call('push-deliver', { sessionToken, requestId });
      },
      pull(sessionToken) { return call('pull', { sessionToken, clientVersionCode }); },
      push(sessionToken, data, baseRevision) {
        return call('push', { sessionToken, clientVersionCode, data, baseRevision });
      },
      churchesList(sessionToken) { return call('churches-list', { sessionToken }); },
      churchCreate(sessionToken, fields) {
        return call('church-create', Object.assign({ sessionToken }, fields));
      },
      churchUpdateMeta(sessionToken, fields) {
        return call('church-update-meta', Object.assign({ sessionToken }, fields));
      },
      churchToggle(sessionToken, churchId, active) {
        return call('church-toggle', { sessionToken, churchId, active });
      },
      churchDelete(sessionToken, churchId) {
        return call('church-delete', { sessionToken, churchId });
      },
      churchSecretaryResetSetup(sessionToken, churchId) {
        return call('church-secretary-reset-setup', { sessionToken, churchId });
      },
      changeName(sessionToken, name) { return call('change-name', { sessionToken, name }); },
      changePin(sessionToken, currentPin, newPin) {
        return call('change-pin', { sessionToken, currentPin, newPin });
      },
      backupExport(sessionToken) { return call('backup-export', { sessionToken }); },
      restore(sessionToken, data) { return call('restore', { sessionToken, data }); },
      setupInfo(setupToken) { return call('setup-info', { setupToken }); },
      setupComplete(setupToken, pin) { return call('setup-complete', { setupToken, pin }); }
    };
  }

  return {
    SESSION_KEY, SEARCH_COLLECTIONS,
    createSessionStore, createNavStack,
    isNewerVersion, isBelowMinVersionCode, normalizeVersionInfo,
    norm, searchAll, countResults, validatePin, createApiClient
  };
});
