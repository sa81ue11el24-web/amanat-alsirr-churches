'use strict';
/* إعداد واحد واضح لربط التطبيق بالوسيط الخادمي amanat-gateway.
   لا تضع هنا أي كلمة سر أو مفتاح أو رمز: الأسرار تبقى على الخادم وحده.
   appVersionCode رقم الإصدار الداخلي (يُرسل clientVersionCode مع
   pull/push، والأقدم من minVersionCode يُرفض 426)، والبصمة الظاهرة
   ثابتة «الإصدار ١» حتى يخبر جابر بغير ذلك. عند بناء APK يختم البناء
   الرقم في النسخة المغلّفة ليطابق versionCode في الحزمة. */
window.AMANAT_CONFIG = {
  apiBase: 'https://dgbguujgomwswydljypd.supabase.co/functions/v1/amanat-gateway',
  appVersionCode: 2,
  appVersionName: 'الإصدار ٢',
  versionUrl: 'version.json',
  landingUrl: 'https://sa81ue11el24-web.github.io/amanat-alsirr-churches/'
};
