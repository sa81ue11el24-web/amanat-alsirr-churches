const KEY='amanat-alsirr-churches-v1';
const CTX_KEY='amanat-alsirr-churches-ctx';
const FOUNDER_KEY='amanat-alsirr-churches-founder';
const THEME_KEY='amanat-alsirr-churches-theme';
const FOUNDER_NAME='صموئيل سمعان';
let founderPhone=''; // رقم تواصل المؤسس: لا يعيش في الكود العام، يصل من الخادم بعد الدخول فقط ويُمسح عند الخروج
const APP_VERSION=2; // بصمة الإصدار الظاهرة «الإصدار ١» بقرار المستخدم في 2026-12-30 مع الحفاظ على آخر تحديث كاملًا
const APP_MARK='نحو خدمة أفضل · فكرة Samuel Samaan';
function versionStamp(){return 'الإصدار '+String(APP_VERSION).replace(/\d/g,d=>'٠١٢٣٤٥٦٧٨٩'[d])+' · '+APP_MARK}
function versionFooterHTML(){return `<footer class="versionFooter">${versionStamp()}<br>طلب التطبيق يتم من الأخ صموئيل سمعان</footer>`}

/* SECURITY-HELPERS-START
   النسخة المحمية: الرموز لا تعيش في العميل إطلاقًا. التحقق خادمي عبر
   amanat-gateway بتجزئة PBKDF2، والجلسة رمز عشوائي يلغيه الخروج
   الصريح على الخادم. أي اعتماد قديم في نسخة محلية سابقة يُحذف قبل
   أي حفظ أو مزامنة، فلا رمز واضح ولا مجزّأ في البيانات أبدًا. */
const CREDENTIAL_KEYS=['pin','pinHash','pinSalt','password','secretary','session','code'];
function stripCredentials(node,seen){
 if(!node||typeof node!=='object')return node;
 seen=seen||new Set();
 if(seen.has(node))return node;
 seen.add(node);
 if(Array.isArray(node)){node.forEach(x=>stripCredentials(x,seen));return node}
 CREDENTIAL_KEYS.forEach(k=>{if(k in node)delete node[k]});
 Object.keys(node).forEach(k=>stripCredentials(node[k],seen));
 return node;
}
function sanitizeForSync(data){
 const clone=JSON.parse(JSON.stringify(data||{}));
 return stripCredentials(clone);
}
function sanitizeForLocal(data){
 const clone=JSON.parse(JSON.stringify(data||{}));
 return stripCredentials(clone);
}
/* نسخة المؤسس الاحتياطية الكاملة: AES-GCM بمفتاح مشتق PBKDF2-SHA256
   من كلمة سر يختارها المؤسس عند التصدير ولا تُحفظ في أي مكان.
   التشفير وفكّه على جهاز المؤسس فقط؛ الوسيط يعيد البيانات للمؤسس
   المتحقق منه ولا يرى كلمة السر ولا الملف المشفّر. */
function bytesToBase64(bytes){
 let bin='';const chunk=0x8000;
 for(let i=0;i<bytes.length;i+=chunk)bin+=String.fromCharCode.apply(null,bytes.subarray(i,i+chunk));
 return btoa(bin);
}
function base64ToBytes(b64){
 const bin=atob(String(b64||''));
 const out=new Uint8Array(bin.length);
 for(let i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);
 return out;
}
const BACKUP_FORMAT='amanat-alsirr-encrypted-backup';
const BACKUP_PBKDF2_ITERATIONS=210000;
async function deriveBackupKey(password,salt,iterations){
 if(typeof crypto==='undefined'||!crypto.subtle)throw new Error('هذا المتصفح لا يدعم التشفير الآمن (WebCrypto). جرّب Chrome حديثًا.');
 const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(String(password)),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey(
  {name:'PBKDF2',salt:salt,iterations:iterations,hash:'SHA-256'},
  base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function encryptBackup(plaintext,password,meta){
 const salt=new Uint8Array(16);crypto.getRandomValues(salt);
 const iv=new Uint8Array(12);crypto.getRandomValues(iv);
 const key=await deriveBackupKey(password,salt,BACKUP_PBKDF2_ITERATIONS);
 const plain=new TextEncoder().encode(JSON.stringify(plaintext));
 const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:iv},key,plain);
 return {
  format:BACKUP_FORMAT,version:1,app:'amanat-alsirr-churches',
  versionStamp:(meta&&meta.versionStamp)||'',
  exportedAt:(meta&&meta.exportedAt)||new Date().toISOString(),
  kdf:{name:'PBKDF2',hash:'SHA-256',iterations:BACKUP_PBKDF2_ITERATIONS,salt:bytesToBase64(salt)},
  cipher:{name:'AES-GCM',iv:bytesToBase64(iv)},
  ciphertext:bytesToBase64(new Uint8Array(cipher))
 };
}
async function decryptBackup(envelope,password){
 if(!envelope||typeof envelope!=='object'||envelope.format!==BACKUP_FORMAT)
  throw new Error('هذا الملف ليس نسخة احتياطية مشفّرة من تطبيق أمانة السر.');
 if(!envelope.kdf||!envelope.cipher||!envelope.ciphertext)
  throw new Error('ملف النسخة الاحتياطية تالف أو ناقص.');
 const iterations=Number(envelope.kdf.iterations)||0;
 if(iterations<10000||iterations>2000000)throw new Error('ملف النسخة الاحتياطية تالف (معاملات اشتقاق غير صالحة).');
 let salt,iv,cipherBytes;
 try{
  salt=base64ToBytes(envelope.kdf.salt);
  iv=base64ToBytes(envelope.cipher.iv);
  cipherBytes=base64ToBytes(envelope.ciphertext);
 }catch(e){throw new Error('ملف النسخة الاحتياطية تالف.')}
 const key=await deriveBackupKey(password,salt,iterations);
 let plain;
 try{
  plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:iv},key,cipherBytes);
 }catch(e){
  throw new Error('كلمة سر النسخة الاحتياطية غير صحيحة، أو الملف تالف. لم يتغيّر شيء.');
 }
 let data;
 try{data=JSON.parse(new TextDecoder().decode(plain))}
 catch(e){throw new Error('ملف النسخة الاحتياطية تالف. لم يتغيّر شيء.')}
 if(!data||typeof data!=='object'||!data.registry||!Array.isArray(data.churches))
  throw new Error('محتوى النسخة الاحتياطية غير صالح. لم يتغيّر شيء.');
 return data;
}
/* SECURITY-HELPERS-END */

/* ---------- تحديث التطبيق إلى أحدث إصدار ----------
   فحص عند الفتح وزر في الإعدادات والرئيسية وبوابة الدخول: action
   version يعيد رقم النسخة والملاحظات والحد الأدنى فقط بلا بيانات
   أشخاص وبلا رابط. التنزيل بعد تسجيل الدخول فقط برابط موقّع مؤقت
   من مخزن خاص، بزر واحد، وأحدث إصدار يحل محل ما قبله (minVersionCode
   يوقف الأقدم عن البيانات 426). البصمة الظاهرة ثابتة «الإصدار ١». */
const APP_CONFIG=(typeof window!=='undefined'&&window.AMANAT_CONFIG)||{};
const APP_VERSION_CODE=Number(APP_CONFIG.appVersionCode)||1;
let appUpdateState={phase:'idle',message:'اضغط الزر للتحقق من وجود تحديث جديد.',remoteBuild:null,remoteStamp:'',checkedAt:null,justUpdated:false,notesAr:'',forced:false};
let appUpdatePromise=null;
function appUpdateButtonLabel(){
 if(appUpdateState.phase==='checking')return 'جارٍ التحقق…';
 if(appUpdateState.phase==='downloading')return 'جارٍ تجهيز التنزيل…';
 if(appUpdateState.phase==='available')return 'تنزيل أحدث إصدار';
 if(appUpdateState.phase==='error')return 'إعادة محاولة فحص التحديث';
 return 'التحقق من التحديث';
}
function appUpdatePanelHTML(){
 const busy=appUpdateState.phase==='checking'||appUpdateState.phase==='downloading';
 const checked=appUpdateState.checkedAt?`<span class="appUpdateChecked">آخر فحص: ${esc(appUpdateState.checkedAt)}</span>`:'';
 const notes=appUpdateState.phase==='available'&&appUpdateState.notesAr?`<span class="appUpdateStatus">${esc(appUpdateState.notesAr)}</span>`:'';
 return `<section class="appUpdatePanel" aria-label="تحديث التطبيق">
  <div class="appUpdateText"><b>تحديث التطبيق</b>
  <span>النسخة الحالية: ${versionStamp()}</span>
  <span class="appUpdateStatus appUpdate-${appUpdateState.phase}" role="status" aria-live="polite">${esc(appUpdateState.message)}</span>${notes}${checked}</div>
  <button class="primary appUpdateBtn" id="appUpdateBtn" ${busy?'disabled':''}>${appUpdateButtonLabel()}</button>
 </section>`;
}
function setAppUpdateState(patch){
 appUpdateState=Object.assign({},appUpdateState,patch);
 // تحديث لوحة الفحص فقط، بلا إعادة رسم الشاشة حتى لا تُمحى الرموز المكتوبة
 const panel=document.querySelector('.appUpdatePanel');
 if(panel){const tmp=document.createElement('div');tmp.innerHTML=appUpdatePanelHTML();panel.replaceWith(tmp.firstElementChild);bindAppUpdate();}
 else if(typeof render==='function'&&document.getElementById('app'))render(true);
}
function bindAppUpdate(){const btn=document.getElementById('appUpdateBtn');if(!btn)return;btn.onclick=()=>{if(appUpdateState.phase==='available')downloadLatestApp();else checkForAppUpdate(true)}}
function appUpdateCheckedTime(){try{return new Date().toLocaleTimeString('ar',{hour:'2-digit',minute:'2-digit'})}catch(e){return ''}}
async function checkForAppUpdate(manual){
 if(appUpdatePromise)return appUpdatePromise;
 appUpdatePromise=(async()=>{
  setAppUpdateState({phase:'checking',message:'جارٍ التحقق من آخر إصدار…'});
  try{
   const info=await apiClient.version();
   const norm=AmanatCore.normalizeVersionInfo(info,APP_VERSION_CODE);
   const checkedAt=appUpdateCheckedTime();
   if(norm.updateAvailable)setAppUpdateState({phase:'available',remoteBuild:norm.latestVersionCode,notesAr:norm.notesAr,forced:norm.forcedUpdate,checkedAt:checkedAt,message:(norm.forcedUpdate?'هذه النسخة قديمة ولم تعد تعمل على البيانات. ':'يوجد تحديث جديد. ')+'اضغط «تنزيل أحدث إصدار»'+(sessionToken?'':' بعد تسجيل الدخول')+'، فهو يستبدل النسخ قبله تمامًا ويثبت فوق القديم بلا فقدان بيانات.'});
   else setAppUpdateState({phase:'latest',remoteBuild:norm.latestVersionCode,notesAr:'',forced:false,checkedAt:checkedAt,message:'النسخة محدثة إلى آخر إصدار ✓'});
  }catch(e){
   setAppUpdateState({phase:'error',checkedAt:appUpdateCheckedTime(),message:'تعذّر التحقق من التحديث الآن. تحقق من الاتصال واضغط الزر للمحاولة مجددًا.'});
  }
 })().finally(()=>{appUpdatePromise=null});
 return appUpdatePromise;
}
async function downloadLatestApp(){
 if(!sessionToken){toast('سجّل الدخول أولًا، فالتنزيل محمي ولا يعمل إلا بعد تسجيل الدخول.','warn');return}
 setAppUpdateState({phase:'downloading',message:'جارٍ تجهيز رابط التنزيل المحمي…'});
 try{
  const res=await apiClient.downloadUrl(sessionToken);
  setAppUpdateState({phase:'available',message:'بدأ التنزيل. الرابط صالح لدقائق فقط، فإن انتهى اضغط الزر من جديد. ثبّت النسخة الجديدة فوق القديمة، وبياناتك محفوظة.'});
  location.href=res.url;
 }catch(e){
  setAppUpdateState({phase:'available',message:'تعذّر تجهيز التنزيل: '+((e&&e.message)?e.message:'حاول من جديد.')});
 }
}
function initAppUpdate(){checkForAppUpdate(false)}
/* المظهر: فاتح/غامق ولوحات ألوان، يُحفظ على الجهاز فقط */
const PALETTES={navy:'كحلي وذهبي',olive:'زيتوني',burgundy:'عنابي',teal:'فيروزي',plum:'بنفسجي',slate:'رمادي أزرق',blackgold:'أسود وذهبي',burgundywhite:'كرمة العهد · خمري غامق وأبيض'};
function loadTheme(){try{const t=JSON.parse(localStorage.getItem(THEME_KEY)||'null');if(t&&(t.mode==='light'||t.mode==='dark')&&PALETTES[t.palette])return t}catch(e){}return {mode:'light',palette:'navy'}}
let theme=loadTheme();
function applyTheme(){document.documentElement.dataset.theme=theme.mode;document.documentElement.dataset.palette=theme.palette;document.documentElement.style.colorScheme=theme.mode;try{const meta=document.querySelector('meta[name="theme-color"]');const brand=getComputedStyle(document.documentElement).getPropertyValue('--brand').trim();if(meta&&brand)meta.setAttribute('content',brand)}catch(e){}try{localStorage.setItem(THEME_KEY,JSON.stringify(theme))}catch(e){}}
function themeHTML(){return `<div class="card"><h3>المظهر والألوان</h3>
<p class="note">اختيارك يُحفظ على هذا الجهاز.</p>
<div class="row"><button class="small ${theme.mode==='light'?'themeSel':''}" id="themeLightBtn">☀ مظهر فاتح</button><button class="small ${theme.mode==='dark'?'themeSel':''}" id="themeDarkBtn">☾ مظهر غامق</button></div>
<h3>لوحة الألوان</h3><div class="paletteGrid">${Object.keys(PALETTES).map(k=>`<button class="paletteBtn pal-${k} ${theme.palette===k?'themeSel':''}" data-palette="${k}"><span class="palSwatch"></span>${PALETTES[k]}${theme.palette===k?' ✓':''}</button>`).join('')}</div></div>`}
function bindTheme(){
 const l=document.getElementById('themeLightBtn'),d=document.getElementById('themeDarkBtn');
 if(l)l.onclick=()=>{theme.mode='light';applyTheme();render(true);};
 if(d)d.onclick=()=>{theme.mode='dark';applyTheme();render(true);};
 document.querySelectorAll('button[data-palette]').forEach(b=>b.onclick=()=>{theme.palette=b.dataset.palette;applyTheme();render(true);});
}
applyTheme();
/* ---------- المزامنة عبر الوسيط الخادمي amanat-gateway فقط ----------
   لا قراءة ولا كتابة مباشرة لقاعدة البيانات ولا مفتاح anon في العميل
   إطلاقًا. الدخول برقم تعريف ورمز يتحقق منهما الخادم مقابل تجزئة
   PBKDF2 مع قفل محاولات، والجلسة رمز عشوائي محفوظ مجزّأ على الخادم
   وتبقى على الجهاز حتى تسجيل الخروج الصريح الذي يلغيها خادميًا.
   المؤسس صموئيل سمعان وحده يشارك التطبيق ويرى البيانات الوصفية فقط؛
   بيانات كل كنيسة معزولة ومغلقة حتى عليه بعد التسليم (رفض خادمي).
   أمين السر يدخل بيانات كنيسته وحده ولا يغيّر اسمها ولا يشارك لغيره. */
const apiClient=AmanatCore.createApiClient({
 fetchFn:(url,opts)=>fetch(url,opts),
 apiBase:APP_CONFIG.apiBase||'',
 appVersionCode:APP_VERSION_CODE,
 onContact:p=>{founderPhone=p}
});
const sessionStore=AmanatCore.createSessionStore(localStorage);
let sessionToken=null;
let sessionAccount=null; // {code,name,role,churchId}
let churchCtx=null;try{churchCtx=JSON.parse(localStorage.getItem(CTX_KEY)||'null')}catch(e){}
if(churchCtx&&typeof churchCtx==='object'){delete churchCtx.pin;delete churchCtx.pinHash;delete churchCtx.pinSalt}
let ROW_ID=churchCtx&&churchCtx.churchId?'amanat-church-'+churchCtx.churchId:null;
let dataRevision=0;
try{dataRevision=Number(localStorage.getItem(KEY+'-revision'))||0}catch(e){}
let registry=null; // {founder:{name,code},churches:[meta...]} للمؤسس فقط
let founderSession=false;
let pushAuthBlocked=false;
let setupInfo=null; // رابط إعداد لمرة واحدة {token,displayName,role,church}
let lastInvite=null; // دعوة أمين سر جديد تظهر مرة واحدة في الذاكرة فقط
let editingChurchId=null;
let backupStatus='';
let showShareAppForm=false;
function normalizeChurchSlug(v){return String(v||'').trim().toLowerCase().replace(/[^a-z0-9-]/g,'-').replace(/-+/g,'-').replace(/^-|-$/g,'').slice(0,40)}
function validChurchSlug(v){return /^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])?$/.test(v||'')}
function churchSlug(c){return normalizeChurchSlug(c&&(c.linkSlug||c.id))}
let linkChurchSlug='';try{linkChurchSlug=normalizeChurchSlug(new URLSearchParams(location.search).get('church'))}catch(e){}
let linkChurch=null;
let linkChurchState=linkChurchSlug?'specific':'none';
function appBasePath(){
 // داخل غلاف الأندرويد (file://) الروابط العامة هي صفحة الرابط القديم
 if(location.protocol==='file:')return APP_CONFIG.landingUrl||'https://sa81ue11el24-web.github.io/amanat-alsirr-churches/';
 const p=location.pathname;return p.endsWith('/')?p:p.slice(0,p.lastIndexOf('/')+1);
}
function appLink(){
 if(location.protocol==='file:')return APP_CONFIG.landingUrl||'https://sa81ue11el24-web.github.io/amanat-alsirr-churches/';
 return location.origin+appBasePath();
}
function churchLink(c){const slug=typeof c==='string'?normalizeChurchSlug(c):churchSlug(c);return appLink()+(slug?'?church='+encodeURIComponent(slug):'')}
function currentChurchLink(){
 if(linkChurch)return churchLink(linkChurch);
 if(churchCtx&&churchCtx.linkSlug)return churchLink(churchCtx.linkSlug);
 if(linkChurchSlug)return churchLink(linkChurchSlug);
 return appLink();
}
function normalizeName(v){return AmanatCore.norm(v)}
let dynamicManifestUrl='';
function applyChurchIdentity(c){
 const name=c&&c.churchName?c.churchName:'';
 document.title=name?'أمانة السر — '+name:'أمانة السر';
 let meta=document.querySelector('meta[name="apple-mobile-web-app-title"]');
 if(!meta){meta=document.createElement('meta');meta.name='apple-mobile-web-app-title';document.head.appendChild(meta)}
 meta.content=name||'أمانة السر';
 const link=document.querySelector('link[rel="manifest"]');if(!link||location.protocol==='file:')return;
 if(!name){link.href='manifest.webmanifest';return}
 const base=appBasePath();
 const manifest={name:'أمانة السر — '+name,short_name:name,lang:'ar',dir:'rtl',id:churchLink(c),start_url:churchLink(c),scope:location.origin+base,display:'standalone',background_color:'#0b2440',theme_color:'#0b2440',description:'نحو خدمة أفضل · فكرة Samuel Samaan — '+name,
 icons:[96,144,192,384,512].map(n=>({src:location.origin+base+'icons/icon-'+n+'.png',sizes:n+'x'+n,type:'image/png',purpose:'any'})).concat([{src:location.origin+base+'icons/maskable-512.png',sizes:'512x512',type:'image/png',purpose:'maskable'}])};
 try{const url=URL.createObjectURL(new Blob([JSON.stringify(manifest)],{type:'application/manifest+json'}));if(dynamicManifestUrl)URL.revokeObjectURL(dynamicManifestUrl);dynamicManifestUrl=url;link.href=url}catch(e){}
}
function resolveLinkChurch(){
 // لا حلّ لرابط الكنيسة قبل الدخول: اسم الكنيسة يظهر بعد دخول أمين
 // سرها من بياناته الوصفية، أو من سياق محلي سابق على جهازه نفسه.
 if(registry&&linkChurchSlug){
  const found=registry.churches.find(c=>churchSlug(c)===linkChurchSlug);
  if(found){linkChurch=found;linkChurchState='found';applyChurchIdentity(found);return linkChurch}
 }
 if(churchCtx&&linkChurchSlug&&normalizeChurchSlug(churchCtx.linkSlug)===linkChurchSlug&&churchCtx.churchName){
  linkChurch={id:churchCtx.churchId,linkSlug:churchCtx.linkSlug,churchName:churchCtx.churchName,city:churchCtx.city,country:churchCtx.country,recipientName:churchCtx.recipientName,active:true};
  linkChurchState='found';applyChurchIdentity(linkChurch);return linkChurch;
 }
 if(!linkChurchSlug){linkChurch=null;linkChurchState='none'}
 return linkChurch;
}
function nowISO(){return new Date().toISOString()}
function uid(){return Date.now().toString(36)+Math.random().toString(36).slice(2,10)}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function normalizeDigits(t){return String(t||'').replace(/[٠-٩۰-۹]/g,d=>{const c=d.charCodeAt(0);return String(c>=0x06F0?c-0x06F0:c-0x0660)})}
function gatewayReasonText(e){
 if(!e)return 'تعذّر الوصول إلى وسيط حماية البيانات.';
 if(e.network||e.code==='offline')return 'لا يوجد اتصال الآن.';
 if(e.code==='forced_update')return 'هذه النسخة قديمة ولم تعد تعمل على البيانات. نزّل أحدث إصدار من زر التحديث.';
 return e.message||'تعذّر إتمام الطلب عبر وسيط حماية البيانات.';
}
function saveSession(){
 if(sessionToken&&sessionAccount)sessionStore.save({sessionToken:sessionToken,account:sessionAccount});
}
function clearSessionLocal(){
 sessionToken=null;sessionAccount=null;founderSession=false;registry=null;
 sessionStore.clear();
}
async function serverLogout(){
 const token=sessionToken;founderPhone='';
 clearSessionLocal();
 if(token){try{await apiClient.logout(token)}catch(e){}}
}
function normalizeRegistry(r){
 const out=(r&&typeof r==='object')?JSON.parse(JSON.stringify(r)):{};
 if(!out.founder||typeof out.founder!=='object')out.founder=null;
 if(!Array.isArray(out.churches))out.churches=[];
 out.churches=out.churches.filter(c=>c&&c.id&&c.code).map(c=>
  Object.assign({country:'',city:'',churchName:'',recipientName:'',linkSlug:'',active:true,setupPending:false,createdAt:null},c));
 return stripCredentials(out);
}
async function loadRegistry(){
 if(!sessionToken||!founderSession)return {ok:false,reason:'no-founder-session'};
 try{
  const res=await apiClient.churchesList(sessionToken);
  registry=normalizeRegistry({founder:res.founder,churches:res.churches});
  resolveLinkChurch();
  return {ok:true,data:registry};
 }catch(e){return {ok:false,reason:e.code,error:e,detail:gatewayReasonText(e)}}
}

/* ---------- بيانات كل كنيسة (صف مستقل تمامًا) ---------- */
const MEMBER_CATEGORIES=['أعضاء عاديون','قياديون','خدام','أخوة معتمدون','حضور'];
const COLLECTIONS=['members','services','minutes','letters','events','weekly','studies','readingPlan','verses','prayers','notifications'];
function seed(){
 const out={settings:{churchName:'',country:'',city:'',_u:null},deleted:{},pushRequests:[],_rev:0};
 COLLECTIONS.forEach(k=>{out[k]=[];out.deleted[k]=[]});
 return out;
}
function normalize(d){
 const base=seed();const out=Object.assign(base,(d&&typeof d==='object')?JSON.parse(JSON.stringify(d)):{} );
 delete out.secretary;delete out.session;
 if(!out.settings||typeof out.settings!=='object')out.settings=base.settings;
 out.settings.churchName=out.settings.churchName||'';out.settings.country=out.settings.country||'';out.settings.city=out.settings.city||'';
 if(!out.deleted||typeof out.deleted!=='object')out.deleted={};
 COLLECTIONS.forEach(k=>{
  if(!Array.isArray(out[k]))out[k]=[];
  out[k]=out[k].filter(x=>x&&x.id);
  if(!Array.isArray(out.deleted[k]))out.deleted[k]=[];
 });
 out.pushRequests=normalizePushRequests(out.pushRequests);
 out.members=out.members.map(x=>Object.assign({category:'أعضاء عاديون',name:'',phone:'',email:'',address:'',birthDate:'',age:'',marital:'',children:'',health:'',studies:'',baptized:'',evangelical:'',memberServices:'',extra:'',notes:''},x));
 out.services=out.services.map(x=>Object.assign({name:'',type:'',responsible:'',when:'',description:'',memberIds:[]},x,{memberIds:Array.isArray(x.memberIds)?x.memberIds:[]}));
 if(typeof out._rev!=='number')out._rev=0;
 return stripCredentials(out);
}
function load(){try{const raw=localStorage.getItem(KEY);return raw?normalize(JSON.parse(raw)):null}catch(e){return null}}
let db=load()||seed();
let stack=[{screen:'home',scrollY:0}];
let installPrompt=null;
let authGate=null; // null | 'secretary' | 'founder' | 'setup'
let authError='';
let memberFilter={q:'',category:'الكل'};
let globalSearchQ='';
const busyActions=new Set();
window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();installPrompt=e;render(true)});
function persist(){
 // لا اعتماد ولا رمز في localStorage أبدًا؛ نسخة البيانات المحلية
 // المؤقتة فقط للعمل عند انقطاع الاتصال، والجلسة في مفتاحها الخاص.
 try{localStorage.setItem(KEY,JSON.stringify(sanitizeForLocal(db)))}catch(e){}
 try{localStorage.setItem(KEY+'-revision',String(dataRevision||0))}catch(e){}
}
persist(); // حذف أي اعتماد قديم من نسخة محلية سابقة فورًا
function churchName(){return (db.settings&&db.settings.churchName)||(linkChurch&&linkChurch.churchName)||(churchCtx&&churchCtx.churchName)||'أمانة السر'}
function churchPlace(){const st=(db.settings&&db.settings.churchName)?db.settings:(linkChurch||churchCtx||{});return [st.city,st.country].filter(Boolean).join('، ')}
function me(){
 // أمين السر المسجّل بجلسة خادمية؛ الجلسة تبقى حتى الخروج الصريح
 if(!sessionToken||!sessionAccount||sessionAccount.role!=='secretary')return null;
 return {name:sessionAccount.name,code:sessionAccount.code};
}
function applyChurchMeta(meta){
 if(!meta)return;
 linkChurch=meta;linkChurchSlug=churchSlug(meta);linkChurchState='found';
 churchCtx={churchId:meta.id,linkSlug:linkChurchSlug,churchName:meta.churchName,city:meta.city||'',country:meta.country||'',recipientName:meta.recipientName||''};
 try{localStorage.setItem(CTX_KEY,JSON.stringify(churchCtx))}catch(e){}
 if(location.protocol!=='file:'){try{history.replaceState(null,'',churchLink(meta))}catch(e){}}
 applyChurchIdentity(meta);
 ROW_ID='amanat-church-'+meta.id;
 db.settings={churchName:meta.churchName,country:meta.country||'',city:meta.city||'',_u:(db.settings&&db.settings._u)||nowISO()};
}
async function openChurch(meta,remoteData,revision){
 // البيانات من الوسيط بعد تحققه من أمين سر هذه الكنيسة وحده؛
 // المؤسس لا يفتح كنيسة أبدًا من الواجهة ولا عبر الوسيط.
 const sameChurch=churchCtx&&churchCtx.churchId===meta.id;
 const localDb=db;
 db=remoteData?normalize(remoteData):seed();
 if(sameChurch){
  const mergedFrom=db;
  db=localDb;
  mergeInto(mergedFrom); // دمج تعديل محلي غير متزامن من جهاز أمين السر نفسه
 }
 applyChurchMeta(meta);
 if(typeof revision==='number')dataRevision=revision;
 pushAuthBlocked=false;
 persist();
 return true;
}
function closeChurch(){
 if(!linkChurch&&churchCtx&&churchCtx.churchName)linkChurch={id:churchCtx.churchId,linkSlug:churchCtx.linkSlug,churchName:churchCtx.churchName,city:churchCtx.city,country:churchCtx.country,recipientName:churchCtx.recipientName,active:true};
 if(linkChurch){linkChurchSlug=churchSlug(linkChurch);linkChurchState='found';applyChurchIdentity(linkChurch)}
 churchCtx=null;ROW_ID=null;pushAuthBlocked=false;dataRevision=0;
 try{localStorage.removeItem(CTX_KEY)}catch(e){}
 db=seed();persist();
}
async function pullRemote(){
 if(!sessionToken||!me())return {ok:false,data:null,reason:'no-session'};
 try{
  const res=await apiClient.pull(sessionToken);
  return {ok:true,data:res.data?normalize(res.data):null,meta:res.meta||res.church||null,revision:res.revision};
 }catch(e){
  return {ok:false,data:null,reason:e.code,network:!!e.network,error:e,detail:gatewayReasonText(e)};
 }
}
function mergeTombstones(a,b){
 const map={};
 (a||[]).concat(b||[]).forEach(t=>{if(t&&t.id&&(!map[t.id]||new Date(t.at)>new Date(map[t.id].at)))map[t.id]=t});
 return Object.values(map);
}
function mergeInto(remote){
 if(!remote)return;
 const local=db;
 const out=normalize(remote);
 // اسم الكنيسة من بيانات المؤسس الوصفية وحدها، لا يُغيَّر من داخل الكنيسة
 const fixedName=(linkChurch&&linkChurch.churchName)||(churchCtx&&churchCtx.churchName)||out.settings.churchName;
 out.settings=Object.assign({},out.settings,{churchName:fixedName,country:((linkChurch?linkChurch.country:out.settings.country)||''),city:((linkChurch?linkChurch.city:out.settings.city)||'')});
 COLLECTIONS.forEach(k=>{
  const map={};
  (out[k]||[]).forEach(x=>map[x.id]=x);
  (local[k]||[]).forEach(x=>{const r=map[x.id];if(!r||new Date(x._u||0)>new Date(r._u||0))map[x.id]=x});
  out.deleted[k]=mergeTombstones(out.deleted[k],local.deleted[k]);
  out[k]=Object.values(map).filter(x=>{const t=out.deleted[k].find(d=>d.id===x.id);return !t||new Date(x._u||0)>new Date(t.at)});
 });
 out.pushRequests=mergePushRequests(out.pushRequests,local.pushRequests);
 out._rev=Math.max(out._rev||0,local._rev||0);
 db=normalize(out);persist();
}
let pushPending=false,dirty=false,retryDelay=3000;
const SESSION_END_CODES=['need_login','session_expired','church_inactive','church_not_found','founder_not_allowed'];
async function pushRemote(skipPull){
 if(!sessionToken||!me())return false;
 if(pushPending){dirty=true;return false}
 pushPending=true;
 try{
  if(!skipPull){
   const pulled=await pullRemote();
   if(!pulled.ok){
    if(SESSION_END_CODES.includes(pulled.reason))pushAuthBlocked=true;
    throw pulled.error||new Error(gatewayReasonText(pulled));
   }
   if(pulled.meta)applyChurchMeta(pulled.meta);
   if(pulled.data)mergeInto(pulled.data);
   if(typeof pulled.revision==='number')dataRevision=pulled.revision;
  }
  const data=sanitizeForSync(db);
  let res;
  try{
   res=await apiClient.push(sessionToken,data,dataRevision);
  }catch(e){
   if(e.code!=='conflict')throw e;
   // تعارض نسخة: اجلب الأحدث وادمج ثم أعد الكتابة مرة واحدة
   const pulled=await pullRemote();
   if(!pulled.ok)throw e;
   if(pulled.meta)applyChurchMeta(pulled.meta);
   if(pulled.data)mergeInto(pulled.data);
   if(typeof pulled.revision==='number')dataRevision=pulled.revision;
   res=await apiClient.push(sessionToken,sanitizeForSync(db),dataRevision);
  }
  if(res.meta)applyChurchMeta(res.meta);
  if(typeof res.revision==='number')dataRevision=res.revision;
  pushAuthBlocked=false;
  dirty=false;retryDelay=3000;persist();return true;
 }catch(e){
  dirty=true;
  if(e&&SESSION_END_CODES.includes(e.code))pushAuthBlocked=true;
  if(e&&e.code==='forced_update')checkForAppUpdate(false);
  return false;
 }
 finally{
  pushPending=false;
  if(dirty&&!pushAuthBlocked){const d=retryDelay;retryDelay=Math.min(retryDelay*2,30000);setTimeout(()=>{if(dirty)pushRemote()},d)}
 }
}
function save(skipPull){db._rev=(db._rev||0)+1;dirty=true;persist();return pushRemote(skipPull)}
let credentialChangeInProgress=false;
async function endSessionFromServer(message){
 await serverLogout();
 closeChurch();stack=[{screen:'home',scrollY:0}];authGate=null;render();
 toast(message,'warn');
}
async function syncFromRemote(){
 if(!me()||pushPending)return {ok:false};
 const pulled=await pullRemote();
 if(!pulled.ok){
  // إيقاف الكنيسة أو حذفها أو إلغاء الجلسة ينهي الدخول؛ انقطاع
  // الاتصال وحده يبقي الجلسة والبيانات المحلية حتى يعود.
  if(!pulled.network&&SESSION_END_CODES.includes(pulled.reason)&&!credentialChangeInProgress){
   await endSessionFromServer('انتهت جلستك لأن بيانات الكنيسة تغيّرت أو أُوقفت. تواصل مع الأخ صموئيل سمعان.');
  }
  if(pulled.reason==='forced_update')checkForAppUpdate(false);
  return pulled;
 }
 if(pulled.meta)applyChurchMeta(pulled.meta);
 if(pulled.data)mergeInto(pulled.data);
 if(typeof pulled.revision==='number')dataRevision=pulled.revision;
 persist();
 if(dirty&&!pushPending)pushRemote();
 const ae=document.activeElement;
 if(!(ae&&ae.tagName==='SELECT'))render(true);
 return pulled;
}
/* ---------- واجهة مساعدة ---------- */
function hideToast(){const t=document.getElementById('toast');if(t){clearTimeout(t._h);t.className='toast'}}
function toast(text,type){
 let t=document.getElementById('toast');
 if(!t){t=document.createElement('div');t.id='toast';t.setAttribute('role','status');t.setAttribute('aria-live','polite');document.body.appendChild(t)}
 t.textContent=text;t.className='toast show '+(type||'ok');
 clearTimeout(t._h);t._h=setTimeout(()=>{t.className='toast'},3500);
}
function setBusy(btn,busy,label){
 if(!btn)return;
 if(busy){if(!btn.dataset.label)btn.dataset.label=btn.textContent;btn.disabled=true;btn.textContent=label||'جارٍ الحفظ…'}
 else{btn.disabled=false;if(btn.dataset.label){btn.textContent=btn.dataset.label;delete btn.dataset.label}}
}
async function saveAndReport(btn,okText){
 setBusy(btn,true);
 const ok=await save(false);
 setBusy(btn,false);
 toast(ok?okText:'حُفظ على الجهاز، وستتم المزامنة عند عودة الاتصال.',ok?'ok':'warn');
 return ok;
}
async function guard(key,btn,fn,label){
 if(busyActions.has(key))return;
 busyActions.add(key);setBusy(btn,true,label);
 try{await fn()}finally{busyActions.delete(key);setBusy(btn,false)}
}
function nav(screen,params){
 hideToast();
 const cur=stack[stack.length-1];
 if(cur)cur.scrollY=window.scrollY||0;
 stack.push(Object.assign({screen:screen,scrollY:0},params||{}));
 render();window.scrollTo(0,0);
}
function back(){
 hideToast();
 if(stack.length>1)stack.pop();
 render();
 const cur=stack[stack.length-1];
 window.scrollTo(0,(cur&&cur.scrollY)||0);
}
function goTab(screen){hideToast();stack=[{screen:screen,scrollY:0}];syncFromRemote();render();window.scrollTo(0,0)}
function backBtn(){return stack.length>1?`<button class="back" id="backBtn">→ رجوع</button>`:''}
function backBtnBottom(){return stack.length>1?`<div class="backBottom"><button class="back" id="backBtnBottom">→ رجوع</button></div>`:''}
function logoHTML(size,cls){return `<img class="churchLogo ${cls||''}" src="icons/icon-512.png" width="${size}" height="${size}" alt="صليب">`}
function fmtDate(v){
 if(!v)return '—';
 const d=new Date(v);if(isNaN(d))return esc(v);
 try{return d.toLocaleDateString('ar',{dateStyle:'medium'})}catch(e){return esc(v)}
}
function fmtDateTime(v){
 if(!v)return '—';
 const d=new Date(v);if(isNaN(d))return esc(v);
 try{return d.toLocaleString('ar',{dateStyle:'medium',timeStyle:'short'})}catch(e){return esc(v)}
}
async function copyText(text,okMsg){
 try{
  if(navigator.clipboard&&navigator.clipboard.writeText)await navigator.clipboard.writeText(text);
  else{const ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.focus();ta.select();const ok=document.execCommand&&document.execCommand('copy');ta.remove();if(!ok)throw new Error('copy')}
  toast(okMsg);return true;
 }catch(e){toast('تعذّر النسخ التلقائي. انسخ البيانات يدويًا.','err');return false}
}
function memberName(id){const m=db.members.find(x=>x.id===id);return m?m.name:''}
function ageOf(m){
 if(m.age)return m.age;
 if(m.birthDate){const b=new Date(m.birthDate);if(!isNaN(b)){const n=new Date();let a=n.getFullYear()-b.getFullYear();if(n.getMonth()<b.getMonth()||(n.getMonth()===b.getMonth()&&n.getDate()<b.getDate()))a--;if(a>=0&&a<130)return String(a)}}
 return '';
}

/* ---------- آية اليوم (ترجمة فاندايك) ---------- */
const VERSES=[
 {text:'في البدء خلق الله السماوات والأرض',ref:'تكوين 1: 1'},
 {text:'الرب راعي فلا يعوزني شيء',ref:'مزمور 23: 1'},
 {text:'لأنه هكذا أحب الله العالم حتى بذل ابنه الوحيد، لكي لا يهلك كل من يؤمن به، بل تكون له الحياة الأبدية',ref:'يوحنا 3: 16'},
 {text:'أستطيع كل شيء في المسيح الذي يقويني',ref:'فيلبي 4: 13'},
 {text:'لا تخف لأني معك. لا تتلفت لأني إلهك. قد أيدتك وأعنتك وعضدتك بيمين بري',ref:'إشعياء 41: 10'},
 {text:'سلاما أترك لكم. سلامي أعطيكم. ليس كما يعطي العالم أعطيكم أنا. لا تضطرب قلوبكم ولا ترهب',ref:'يوحنا 14: 27'},
 {text:'تعالوا إلي يا جميع المتعبين والثقيلي الأحمال، وأنا أريحكم',ref:'متى 11: 28'},
 {text:'سراج لرجلي كلامك ونور لسبيلي',ref:'مزمور 119: 105'},
 {text:'الله لنا ملجأ وقوة. عونا في الضيقات وجد شديدا',ref:'مزمور 46: 1'},
 {text:'توكل على الرب بكل قلبك، وعلى فهمك لا تعتمد',ref:'أمثال 3: 5'},
 {text:'طوبى للأنقياء القلب، لأنهم يعاينون الله',ref:'متى 5: 8'},
 {text:'افرحوا في الرب كل حين، وأقول أيضا افرحوا',ref:'فيلبي 4: 4'},
 {text:'لأننا بالإيمان نسلك لا بالعيان',ref:'2 كورنثوس 5: 7'},
 {text:'وكونوا لطفاء بعضكم نحو بعض، شفوقين متسامحين كما سامحكم الله أيضا في المسيح',ref:'أفسس 4: 32'},
 {text:'وأما أنا وبيتي فنعبد الرب',ref:'يشوع 24: 15'}
];
function verseOfDay(){
 const now=new Date();
 const start=new Date(now.getFullYear(),0,0);
 const day=Math.floor((now-start)/86400000);
 return VERSES[day%VERSES.length];
}
function verseCardHTML(){
 const v=verseOfDay();
 return `<div class="card verseCard"><div class="sub">آية اليوم · ترجمة فاندايك</div>
 <div class="verseText">«${esc(v.text)}»</div><div class="verseRef">${esc(v.ref)}</div>
 <button class="small" id="shareVerseBtn">مشاركة الآية</button></div>`;
}
/* ---------- الرسم ---------- */
function captureInputs(){
 const vals={};
 document.querySelectorAll('#app input[id],#app select[id],#app textarea[id]').forEach(el=>{if(el.type!=='file')vals[el.id]=el.value});
 document.querySelectorAll('#app input.svcMember').forEach(el=>{vals['svcm:'+el.value]=el.checked});
 const ae=document.activeElement;
 const focus=(ae&&ae.id&&document.getElementById('app').contains(ae))?{id:ae.id,start:typeof ae.selectionStart==='number'?ae.selectionStart:null,end:typeof ae.selectionEnd==='number'?ae.selectionEnd:null}:null;
 return {vals:vals,focus:focus};
}
function restoreInputs(saved){
 if(!saved)return;
 const vals=saved.vals;
 document.querySelectorAll('#app input[id],#app select[id],#app textarea[id]').forEach(el=>{
  if(el.type!=='file'&&vals[el.id]!==undefined&&vals[el.id]!==''){try{el.value=vals[el.id]}catch(e){}}
 });
 document.querySelectorAll('#app input.svcMember').forEach(el=>{if(vals['svcm:'+el.value]!==undefined)el.checked=vals['svcm:'+el.value]});
 if(saved.focus){
  const el=document.getElementById(saved.focus.id);
  if(el&&document.activeElement!==el){el.focus({preventScroll:true});if(saved.focus.start!==null&&el.setSelectionRange){try{el.setSelectionRange(saved.focus.start,saved.focus.end)}catch(e){}}}
 }
}

/* ---------- إشعارات OneSignal الفورية (استقبالًا وإرسالًا عبر الوسيط) ----------
   ربط هذا التطبيق مستقل: external_id بصيغة amanat:<churchId>:<code>
   ووسوم app/church/role، فلا تختلط أجهزة التطبيقات ولا الكنائس.
   مفتاح الإرسال REST لا يوضع في الكود ولا على أي جهاز أبدًا: الإرسال
   عبر amanat-gateway بالمفتاح سرًا على الخادم، وهو يتحقق من وجود
   المصدر في بيانات الكنيسة ويحسب المستلمين خادميًا. إن لم تُضبط
   خدمة الدفع على الخادم أو لم يوجد جهاز مفعّل، يقول زر «اختبار
   الإشعارات» الحقيقة ولا يدّعي إرسالًا؛ وصول الإشعارات لأجهزة أخرى
   يحتاج قاعدة البيانات وخدمة الدفع معًا. إن تعذر الإرسال يبقى الطلب
   منتظرًا متزامنًا ويُعاد تلقائيًا أو يدويًا، ونتيجته ظاهرة دائمًا. */
const ONESIGNAL_APP_ID='3ff4f560-d425-4529-8902-74e48b778537';
const PUSH_APP_TAG='amanat';
const PUSH_APP_NAME='أمانة السر';
const PUSH_RESULT_STORAGE='amanat-alsirr-churches-last-push-result';
const PUSH_DEVICE_KEY='amanat-alsirr-churches-push-device-id';
let pushState=('Notification' in window&&'serviceWorker' in navigator&&'PushManager' in window)?Notification.permission:'unsupported'; // default|granted|denied|subscribed|unsupported — يظهر دائمًا بحالته
let pushError='';
let pushLinkState=''; // '' لم يُتحقق بعد | 'linked' مرتبط | 'failed' فشل الربط وسببه في pushLinkError
let pushLinkError='';
let pushLinkSignature=''; // آخر ربط ناجح حتى لا نكرر الوسوم بلا داعٍ
let lastPushResult=null;try{lastPushResult=JSON.parse(localStorage.getItem(PUSH_RESULT_STORAGE)||'null')}catch(e){}
let oneSignalReady=null; // وعد التهيئة الجارية فقط؛ الفشل لا يُحفظ أبدًا حتى تنجح إعادة المحاولة
let oneSignalInstance=null;
function pushSupported(){return 'Notification' in window&&'serviceWorker' in navigator&&'PushManager' in window}
function loadOneSignalSdk(){
 return new Promise((resolve,reject)=>{
  if(window.OneSignal&&window.OneSignal.init){resolve(window.OneSignal);return}
  window.OneSignalDeferred=window.OneSignalDeferred||[];
  let settled=false;
  const done=os=>{if(!settled){settled=true;resolve(os)}};
  const fail=e=>{if(!settled){settled=true;reject(e)}};
  window.OneSignalDeferred.push(os=>done(os));
  // إن لم يصل SDK خلال المهلة (شبكة بطيئة/محجوبة) نعيد حقن السكربت مرة عند كل محاولة
  setTimeout(()=>{
   if(settled)return;
   if(window.OneSignal&&window.OneSignal.init){done(window.OneSignal);return}
   const s=document.createElement('script');
   s.src='https://cdn.onesignal.com/sdks/web/v16/OneSignalSDK.page.js';
   s.async=true;
   s.onerror=()=>fail(new Error('تعذّر تحميل مكتبة الإشعارات من خادمها (cdn.onesignal.com). تحقق من الاتصال أو مانع الإعلانات.'));
   document.head.appendChild(s);
   setTimeout(()=>{if(!settled)fail(new Error('تأخر تحميل مكتبة الإشعارات. تحقق من الاتصال وحاول مجددًا.'))},15000);
  },6000);
 });
}
async function initOneSignalOnce(){
 if(oneSignalInstance)return oneSignalInstance;
 if(!pushSupported()){pushState='unsupported';return null}
 const OneSignal=await loadOneSignalSdk();
 const base=appBasePath();
 try{
  // توثيق OneSignal الحالي: serviceWorkerPath بلا شرطة مائلة أولى، والنطاق هو مجلد التطبيق
  await OneSignal.init({
   appId:ONESIGNAL_APP_ID,
   serviceWorkerPath:base.replace(/^\//,'')+'OneSignalSDKWorker.js',
   serviceWorkerParam:{scope:base},
   allowLocalhostAsSecureOrigin:true
  });
 }catch(e){
  const msg=(e&&e.message)?e.message:String(e);
  if(/already initialized/i.test(msg)){oneSignalInstance=OneSignal;refreshPushState(OneSignal);return OneSignal}
  throw new Error('رفضت خدمة الإشعارات التهيئة: '+msg);
 }
 oneSignalInstance=OneSignal;
 pushError='';
 refreshPushState(OneSignal);
 if(OneSignal.User&&OneSignal.User.PushSubscription&&OneSignal.User.PushSubscription.addEventListener)
  OneSignal.User.PushSubscription.addEventListener('change',async()=>{refreshPushState(OneSignal);if(pushState==='subscribed'&&me())await tagPushSubscription();render(true)});
 return OneSignal;
}
function initOneSignal(){
 if(oneSignalInstance)return Promise.resolve(oneSignalInstance);
 if(oneSignalReady)return oneSignalReady;
 oneSignalReady=initOneSignalOnce()
  .catch(e=>{
   pushError=(e&&e.message)?e.message:String(e);
   console.error('[push]',e);
   // عامل التطبيق للتثبيت والعمل دون اتصال حتى لو فشلت خدمة الإشعارات
   if('serviceWorker' in navigator)navigator.serviceWorker.register('OneSignalSDKWorker.js',{scope:'./'}).catch(err=>console.error('[sw]',err));
   return null;
  })
  .finally(()=>{oneSignalReady=null});
 return oneSignalReady;
}
async function initOneSignalWithRetry(attempts){
 let OS=null;
 for(let i=0;i<(attempts||3)&&!OS;i++){
  OS=await initOneSignal();
  if(!OS&&i<(attempts||3)-1)await new Promise(r=>setTimeout(r,1200*(i+1)));
 }
 return OS;
}
function refreshPushState(OS){
 try{
  const opted=OS&&OS.User&&OS.User.PushSubscription&&OS.User.PushSubscription.optedIn;
  if(opted)pushState='subscribed';
  else if('Notification' in window)pushState=Notification.permission;
 }catch(e){}
 return pushState;
}
function pushIdentity(){const m=me();return m?{code:String(m.code),role:'secretary',roleLabel:'أمين السر'}:null}
function pushChurchId(){return churchCtx&&churchCtx.churchId?String(churchCtx.churchId):''}
function pushExternalId(idn){return PUSH_APP_TAG+':'+pushChurchId()+':'+idn.code}
function pushSignature(idn){return [pushExternalId(idn),idn.role].join('::')}
async function waitForPushSubscription(OS,timeoutMs){
 // الاشتراك يكتمل بشكل غير متزامن بعد optIn؛ لا نحكم بالفشل ولا نربط الوسوم قبل ظهوره فعلًا
 const deadline=Date.now()+(timeoutMs||10000);
 while(Date.now()<deadline){
  const sub=OS&&OS.User&&OS.User.PushSubscription;
  if(sub&&sub.optedIn&&(sub.id||sub.token))return true;
  await new Promise(r=>setTimeout(r,400));
 }
 const sub=OS&&OS.User&&OS.User.PushSubscription;
 return !!(sub&&sub.optedIn);
}
async function tagPushSubscription(force){
 const idn=pushIdentity();
 if(!idn||!pushChurchId())return {ok:false,reason:'no-session'};
 const OS=await initOneSignal();
 if(!OS){pushLinkState='failed';pushLinkError=pushError||'تعذّر تحميل خدمة الإشعارات.';render(true);return {ok:false,reason:'no-sdk',error:pushLinkError}}
 refreshPushState(OS);
 if(pushState!=='subscribed'){
  // لا نربط رقم التعريف والوسوم بمستخدم مجهول قبل اكتمال الاشتراك، وإلا ضاع الربط
  return {ok:false,reason:'not-subscribed'};
 }
 const sig=pushSignature(idn);
 if(!force&&pushLinkState==='linked'&&pushLinkSignature===sig)return {ok:true,cached:true};
 try{
  if(!OS.login)throw new Error('مكتبة الإشعارات لا تدعم ربط رقم التعريف (login).');
  await OS.login(pushExternalId(idn));
  const tags={app:PUSH_APP_TAG,church:pushChurchId(),role:idn.role};
  if(!OS.User||!OS.User.addTags)throw new Error('مكتبة الإشعارات لا تدعم الوسوم (addTags).');
  await OS.User.addTags(tags);
  // تحقق فعلي من الربط إن أتاحته المكتبة، بدل افتراض النجاح
  const ext=OS.User.externalId;
  if(ext!==undefined&&ext!==null&&String(ext)!==pushExternalId(idn))
   throw new Error('لم يثبت ربط رقم التعريف: المسجّل عند خدمة الإشعارات «'+ext+'» بدل «'+pushExternalId(idn)+'».');
  if(OS.User.getTags){
   const got=await OS.User.getTags();
   if(got&&((got.app!==undefined&&String(got.app)!==PUSH_APP_TAG)||(got.church!==undefined&&String(got.church)!==pushChurchId())||(got.role!==undefined&&String(got.role)!==idn.role)))
    throw new Error('لم تثبت وسوم التطبيق والكنيسة والصفة عند خدمة الإشعارات.');
  }
  pushLinkState='linked';pushLinkError='';pushLinkSignature=sig;
  render(true); // لا يبقى الشريط «جارٍ التحقق» بعد ربط مشترك سابق عند الدخول
  return {ok:true};
 }catch(e){
  pushLinkState='failed';pushLinkSignature='';
  pushLinkError=(e&&e.message)?e.message:String(e);
  console.error('[push-link]',e);
  render(true);
  return {ok:false,reason:'link',error:pushLinkError};
 }
}
async function enablePush(btn){
 if('Notification' in window&&Notification.permission==='denied'){pushState='denied';render(true);toast('الإشعارات محظورة من إعدادات المتصفح لهذا الموقع. فعّلها من إعدادات الموقع في المتصفح ثم اضغط إعادة التفعيل.','err');return}
 if(!pushSupported()){toast('هذا المتصفح لا يدعم الإشعارات الفورية. على أندرويد جرّب Chrome، وعلى آيفون ثبّت التطبيق على الشاشة الرئيسية أولًا.','err');return}
 toast('جارٍ تفعيل الإشعارات الفورية…');
 const OS=await initOneSignalWithRetry(3);
 if(!OS){toast(pushError||'تعذّر تحميل خدمة الإشعارات الآن. تحقق من الاتصال وحاول مجددًا.','err');render(true);return}
 try{
  const granted=await OS.Notifications.requestPermission();
  if(!granted&&Notification.permission!=='granted'){
   refreshPushState(OS);render(true);
   toast('لم يُسمح بالإشعارات. فعّلها من إعدادات المتصفح لهذا الموقع.','warn');return;
  }
  if(OS.User&&OS.User.PushSubscription&&OS.User.PushSubscription.optIn)await OS.User.PushSubscription.optIn();
  const opted=await waitForPushSubscription(OS,12000);
  if(!opted){refreshPushState(OS);pushError='سُمح بالإشعارات لكن لم يكتمل الاشتراك عند خدمة الإشعارات خلال المهلة.';render(true);toast(pushError+' اضغط إعادة التفعيل.','warn');return}
  const link=await tagPushSubscription(true);
  refreshPushState(OS);
  render(true);
  if(!link.ok){toast('الاشتراك تم، لكن فشل ربطه بك وبكنيستك: '+(link.error||pushLinkError||'')+' اضغط إعادة التفعيل.','err');return}
  pushError='';
  const idn=pushIdentity();
  toast('تم تفعيل الإشعارات الفورية وربطها بك'+(idn?' ('+idn.roleLabel+')':'')+' ✓');
  processPendingPushRequests(false); // أي طلب منتظر قد يصل الآن بعد التفعيل
 }catch(e){pushError=(e&&e.message)?e.message:String(e);console.error('[push]',e);toast('تعذّر تفعيل الإشعارات الفورية: '+pushError,'err');render(true)}
}
async function unlinkPush(){
 // فك ربط هذا الجهاز بصاحبه عند الخروج حتى لا تصله إشعاراته بعدها
 pushLinkState='';pushLinkError='';pushLinkSignature='';
 try{
  const OS=oneSignalInstance||await initOneSignal();
  if(OS&&OS.User&&OS.User.addTags)await OS.User.addTags({app:'',church:'',role:''});
  if(OS&&OS.logout)await OS.logout();
 }catch(e){}
}
function pushDeniedStepsHTML(){
 return '<br><span class="pushSteps">لتفعيلها: افتح التطبيق في Chrome، اضغط النقاط الثلاث ⋮، ثم «الإعدادات»، ثم «إعدادات الموقع»، ثم «الإشعارات»، واختر هذا الموقع واسمح. وإن كان التطبيق مثبّتًا: إعدادات الهاتف ← التطبيقات ← «'+PUSH_APP_NAME+'» ← الإشعارات وفعّلها. ثم ارجع واضغط إعادة التفعيل.</span>';
}
function pushResultDate(v){try{return new Date(v).toLocaleString('ar',{dateStyle:'medium',timeStyle:'short'})}catch(e){return ''}}
function recordPushResult(ok,text){
 lastPushResult={ok:!!ok,text:text,at:nowISO()};
 try{localStorage.setItem(PUSH_RESULT_STORAGE,JSON.stringify(lastPushResult))}catch(e){}
 return lastPushResult;
}
function pendingPushCount(){return (db.pushRequests||[]).filter(r=>r&&r.status!=='sent').length}
function pushBannerHTML(){
 // زر الإشعارات الفورية ظاهر دائمًا بحالته الصحيحة، ولا يختفي بصمت أبدًا
 const idn=pushIdentity();if(!idn)return '';
 const states={
  subscribed:['الإشعارات الفورية مفعّلة على هذا الجهاز ✓','إعادة تفعيل الإشعارات الفورية'],
  granted:['الإشعارات مسموحة، اضغط لإتمام الاشتراك حتى تصلك حتى والتطبيق مطفي.','إتمام تفعيل الإشعارات الفورية'],
  denied:['الإشعارات الفورية محظورة من إعدادات المتصفح لهذا الموقع. فعّلها من إعدادات الموقع ثم اضغط إعادة التفعيل.','إعادة تفعيل الإشعارات الفورية'],
  unsupported:['هذا المتصفح لا يدعم الإشعارات الفورية. على أندرويد جرّب Chrome، وعلى آيفون ثبّت التطبيق على الشاشة الرئيسية أولًا.','تفعيل الإشعارات الفورية'],
  default:['فعّل الإشعارات الفورية لتصلك إشعارات أمانة السر حتى والتطبيق مطفي.','تفعيل الإشعارات الفورية']
 };
 const st=states[pushState]||states.default;
 let main=st[0],btn=st[1];
 if(pushState==='subscribed'&&pushLinkState==='linked')main='الإشعارات الفورية مفعّلة ومرتبطة بك ('+idn.roleLabel+') على هذا الجهاز ✓';
 else if(pushState==='subscribed'&&pushLinkState==='failed'){main='الإشعارات مفعّلة على الجهاز، لكن ربطها بك وبكنيستك فشل، فلن تصلك الإشعارات الفورية.';btn='إعادة ربط الإشعارات الفورية'}
 else if(pushState==='subscribed')main='الإشعارات الفورية مفعّلة على هذا الجهاز، وجارٍ التحقق من ربطها بك وبكنيستك…';
 const errText=pushLinkState==='failed'&&pushLinkError?pushLinkError:pushError;
 const pending=pendingPushCount();
 return `<div class="pushBanner"><span>${main}${pushState==='denied'?pushDeniedStepsHTML():''}${errText?'<br><span class="pushErr">سبب الفشل: '+esc(errText)+'</span>':''}${pending?'<br><span class="pushErr">يوجد '+pending+' طلب إشعار فوري منتظر الإرسال عبر الوسيط الخادمي.</span>':''}${lastPushResult?'<br><span class="pushResult">نتيجة آخر إرسال فوري ('+esc(pushResultDate(lastPushResult.at))+'): '+esc(lastPushResult.text)+'</span>':''}</span><span class="row"><button class="primary" id="enablePushBtn">${btn}</button><button class="small" data-test-push="1">اختبار الإشعارات</button>${pending?'<button class="small" data-retry-push="1">إعادة إرسال المنتظر</button>':''}</span></div>`;
}
function pushSettingsHTML(){
 const idn=pushIdentity();if(!idn)return '';
 const labels={subscribed:'مفعّلة على هذا الجهاز ✓',granted:'مسموحة، اضغط التفعيل لإتمام الاشتراك',denied:'محظورة من المتصفح — فعّلها من إعدادات المتصفح لهذا الموقع',default:'غير مفعّلة بعد',unsupported:'هذا المتصفح لا يدعمها — جرّب Chrome',unknown:'جارٍ التحقق…'};
 const linkLabel=pushState!=='subscribed'?'غير مرتبط بعد':pushLinkState==='linked'?'مرتبط بك ('+idn.roleLabel+') وبكنيستك ✓':pushLinkState==='failed'?'فشل الربط بك وبكنيستك':'جارٍ التحقق من الربط…';
 const errText=pushLinkState==='failed'&&pushLinkError?pushLinkError:pushError;
 const pending=pendingPushCount();
 return `<div class="card"><h3>الإشعارات الفورية</h3>
 <p class="sub">الحالة: ${labels[pushState]||labels.unknown}</p>
 <p class="sub">الربط: ${linkLabel}</p>
 ${errText?`<p class="err">سبب الفشل: ${esc(errText)}</p>`:''}
 ${pending?`<p class="err">يوجد ${pending} طلب إشعار فوري منتظر الإرسال؛ يُعاد تلقائيًا، أو اضغط «إعادة إرسال المنتظر».</p>`:''}
 ${lastPushResult?`<p class="${lastPushResult.ok?'sub':'err'}">نتيجة آخر إرسال فوري (${esc(pushResultDate(lastPushResult.at))}): ${esc(lastPushResult.text)}</p>`:''}
 <p class="note">الإرسال يتم عبر وسيط الحماية الخادمي الذي يحمل مفتاح الإرسال سرًا على الخادم؛ لا مفتاح على هذا الجهاز ولا يُلصق هنا أبدًا. وصول الإشعارات لأجهزة أخرى يحتاج قاعدة البيانات وخدمة الدفع (OneSignal) مضبوطة على الخادم معًا؛ إن لم تُضبط بعد أو لم يوجد جهاز مفعّل، يقول زر «اختبار الإشعارات» الحقيقة ولا يدّعي إرسالًا. إن تعذر إرسال إشعار يبقى طلبه منتظرًا متزامنًا ويُعاد تلقائيًا.</p>
 <div class="row"><button class="primary" id="enablePushBtn2" style="width:auto">${pushState==='subscribed'?(pushLinkState==='failed'?'إعادة ربط الإشعارات الفورية':'إعادة تفعيل الإشعارات الفورية'):'تفعيل الإشعارات الفورية'}</button><button class="small" data-test-push="1">إرسال اختبار الإشعارات</button>${pending?'<button class="small" data-retry-push="1">إعادة إرسال المنتظر الآن</button>':''}</div></div>`;
}
/* طلبات إشعار متزامنة في صف الكنيسة: تُحفظ مع مصدرها، والوسيط الخادمي
   يتحقق من المصدر ويحسب المستلمين، ووسم «sent» يمنع التكرار. */
function normalizePushRequests(list){
 if(!Array.isArray(list))return [];
 return list.filter(x=>x&&x.id&&x.kind&&x.sourceId)
  .map(x=>Object.assign({fromCode:'',text:'',destLabel:'',at:null,_u:null,status:'pending',claimedBy:null,claimedAt:null,attempts:0,nextAttemptAt:null,lastError:null,sentAt:null,recipients:null},x,
   {text:String(x.text||'').slice(0,300),status:x.status==='sent'?'sent':'pending',attempts:Number(x.attempts)||0}))
  .sort((a,b)=>new Date(a.at||0)-new Date(b.at||0)).slice(-50);
}
function mergePushRequests(remoteList,localList){
 const map={};
 normalizePushRequests(remoteList).forEach(x=>map[x.id]=x);
 normalizePushRequests(localList).forEach(x=>{
  const r=map[x.id];
  if(!r){map[x.id]=x;return}
  if(r.status==='sent'&&x.status!=='sent')return; // المُرسل لا يرجع منتظرًا أبدًا
  if(x.status==='sent'&&r.status!=='sent'){map[x.id]=x;return}
  if(new Date(x._u||0)>new Date(r._u||0))map[x.id]=x;
 });
 return normalizePushRequests(Object.values(map));
}
function queuePushRequest(kind,sourceId,text,fromCode,destLabel){
 if(!Array.isArray(db.pushRequests))db.pushRequests=[];
 const id=kind+'-'+sourceId;
 let req=db.pushRequests.find(x=>x.id===id);
 if(req&&req.status==='sent')return req;
 const now=nowISO();
 req=Object.assign(req||{},{id:id,kind:kind,sourceId:sourceId,fromCode:String(fromCode||''),
  text:String(text||'').slice(0,300),destLabel:destLabel||'',at:(req&&req.at)||now,_u:now,
  status:'pending',claimedBy:null,claimedAt:null,attempts:(req&&req.attempts)||0,nextAttemptAt:null,lastError:null});
 if(!db.pushRequests.some(x=>x.id===id))db.pushRequests.push(req);
 db.pushRequests=db.pushRequests.slice(-50);
 return req;
}
async function relayPushRequest(req){
 if(!req||!sessionToken)return {ok:false,reason:'no-session',detail:'لا جلسة مسجّلة الآن.'};
 try{
  const res=await apiClient.pushDeliver(sessionToken,req.id);
  return {ok:true,recipients:(typeof res.recipients==='number'?res.recipients:null),duplicate:!!res.duplicate};
 }catch(e){
  return {ok:false,reason:e.code||'push_failed',detail:gatewayReasonText(e)};
 }
}
async function deliverPushRequest(req,destLabel){
 const relay=await relayPushRequest(req);
 const cur=(db.pushRequests||[]).find(x=>x.id===req.id)||req;
 if(relay.ok){
  cur.status='sent';cur.sentAt=nowISO();cur._u=cur.sentAt;cur.claimedBy=null;cur.claimedAt=null;cur.lastError=null;cur.nextAttemptAt=null;
  if(typeof relay.recipients==='number')cur.recipients=relay.recipients;
  persist();await save();
  recordPushResult(true,'نجح الإرسال الفوري '+destLabel+(relay.duplicate?' (كان مُرسلًا من قبل، فلم يُكرر)':relay.recipients!==null?' (المستلمون: '+relay.recipients+')':'')+'.');
 }else if(relay.reason==='in-progress'){
  recordPushResult(false,'الإرسال الفوري '+destLabel+' جارٍ من جهاز آخر الآن، والطلب منتظر حتى تظهر نتيجته.');
 }else{
  cur.status='pending';cur.attempts=(cur.attempts||0)+1;cur.claimedBy=null;cur.claimedAt=null;
  cur.lastError=relay.detail||relay.reason||'تعذر الإرسال';
  cur.nextAttemptAt=new Date(Date.now()+Math.min(1800000,60000*Math.pow(2,Math.min(cur.attempts,5)))).toISOString();
  cur._u=nowISO();persist();await save();
  recordPushResult(false,'فشل الإرسال الفوري '+destLabel+': '+cur.lastError+' الطلب محفوظ منتظرًا وسيُعاد تلقائيًا أو بزر «إعادة إرسال المنتظر».');
 }
 toast(lastPushResult.text,relay.ok?'ok':'warn');
 render(true);
 return relay;
}
let pendingPushProcessing=false;
async function processPendingPushRequests(manual){
 if(pendingPushProcessing||!me()||!ROW_ID)return {sent:0,kept:pendingPushCount()};
 if(manual){try{await syncFromRemote()}catch(e){}}
 if(dirty)await save(); // حتى يجد الوسيط الطلب ومصدره على الخادم
 const now=Date.now();
 const due=(db.pushRequests||[]).filter(r=>r&&r.status!=='sent'&&
  (manual||((!r.nextAttemptAt||new Date(r.nextAttemptAt).getTime()<=now)&&(r.attempts||0)<20)));
 if(!due.length)return {sent:0,kept:pendingPushCount()};
 pendingPushProcessing=true;let sent=0,kept=0;
 try{
  for(const req of due){
   const relay=await deliverPushRequest(req,req.destLabel||'');
   if(relay.ok)sent++;else kept++;
  }
 }finally{pendingPushProcessing=false}
 return {sent:sent,kept:kept};
}
async function sendTestPush(){
 const idn=pushIdentity();if(!idn)return;
 toast('جارٍ إرسال إشعار اختبار إليك عبر الوسيط الخادمي…');
 try{
  const res=await apiClient.pushTest(sessionToken);
  recordPushResult(true,res.messageAr||'أُرسل إشعار الاختبار.');
 }catch(e){
  recordPushResult(false,gatewayReasonText(e));
 }
 toast(lastPushResult.text,lastPushResult.ok?'ok':'warn');
 render(true);
}
function bindPushButtons(){
 ['enablePushBtn','enablePushBtn2'].forEach(id=>{
  const b=document.getElementById(id);
  if(b)b.onclick=()=>guard(id,b,()=>enablePush(b),'جارٍ التفعيل…');
 });
 document.querySelectorAll('[data-test-push]').forEach(btn=>{
  btn.onclick=()=>guard('testPush',btn,()=>sendTestPush(),'جارٍ الإرسال…');
 });
 document.querySelectorAll('[data-retry-push]').forEach(btn=>{
  btn.onclick=()=>guard('retryPush',btn,async()=>{
   if(!pendingPushCount()){toast('لا طلب إشعار منتظر.');return}
   toast('جارٍ إعادة إرسال المنتظر عبر الوسيط الخادمي…');
   await processPendingPushRequests(true);
   render(true);
  },'جارٍ الإرسال…');
 });
}

const TABS=[['home','الرئيسية'],['members','الأعضاء'],['services','الخدمات'],['minutes','المحاضر'],['letters','الكتب'],['events','المناسبات'],['bible','الكتاب المقدس'],['prayers','طلبات الصلاة'],['notifications','الإشعارات'],['contact','تواصل معنا'],['settings','الإعدادات']];
function render(preserve){
 const savedInputs=preserve?captureInputs():null;
 const app=document.getElementById('app');const top=document.getElementById('topbar');const navEl=document.getElementById('bottomnav');
 const m=me();
 if(founderSession&&!m){
  top.innerHTML=`<div class="brand">${logoHTML(76,'headerLogo')}<div><div class="title">أمانة السر</div><div class="sub">المؤسس: الأخ ${FOUNDER_NAME}</div><div class="versionStamp">${versionStamp()}</div></div></div>`;
  navEl.innerHTML='';
  app.innerHTML=appUpdatePanelHTML()+founderHTML()+versionFooterHTML();
  bindFounder();bindAppUpdate();restoreInputs(savedInputs);return;
 }
 if(!m){
  top.innerHTML='';navEl.innerHTML='';
  app.innerHTML=(!authGate?gateHTML():authGate==='setup'?setupHTML():loginHTML(authGate))+appUpdatePanelHTML()+versionFooterHTML();
  bindAuth();bindAppUpdate();restoreInputs(savedInputs);return;
 }
 const cur=stack[stack.length-1];
 top.innerHTML=`<div class="brand">${logoHTML(76,'headerLogo')}<div><div class="title">أمانة السر</div><div class="sub">${esc(churchName())}${churchPlace()?' — '+esc(churchPlace()):''}</div><div class="versionStamp">${versionStamp()}</div></div></div><div class="who"><div>${esc(m.name)}</div><span class="badge">أمين السر</span><button class="small topSearchBtn" id="topSearchBtn">بحث</button></div>`;
 const topSearch=document.getElementById('topSearchBtn');
 if(topSearch)topSearch.onclick=()=>nav('search',{});
 navEl.innerHTML=TABS.map(t=>`<button class="tab ${cur.screen===t[0]||cur.screen===t[0]+'Form'?'active':''}" data-tab="${t[0]}">${t[1]}</button>`).join('');
 navEl.querySelectorAll('[data-tab]').forEach(b=>b.onclick=()=>goTab(b.dataset.tab));
 let html='';
 if(cur.screen==='home')html=homeHTML();
 else if(cur.screen==='members')html=membersHTML();
 else if(cur.screen==='membersForm')html=memberFormHTML(cur.id);
 else if(cur.screen==='services')html=servicesHTML();
 else if(cur.screen==='servicesForm')html=serviceFormHTML(cur.id);
 else if(cur.screen==='minutes')html=minutesHTML();
 else if(cur.screen==='minutesForm')html=minuteFormHTML(cur.id);
 else if(cur.screen==='letters')html=lettersHTML();
 else if(cur.screen==='lettersForm')html=letterFormHTML(cur.id);
 else if(cur.screen==='events')html=eventsHTML();
 else if(cur.screen==='eventsForm')html=eventFormHTML(cur.id);
 else if(cur.screen==='weeklyForm')html=weeklyFormHTML(cur.id);
 else if(cur.screen==='bible')html=bibleHTML();
 else if(cur.screen==='studiesForm')html=studyFormHTML(cur.id);
 else if(cur.screen==='readingForm')html=readingFormHTML(cur.id);
 else if(cur.screen==='versesForm')html=verseFormHTML(cur.id);
 else if(cur.screen==='prayers')html=prayersHTML();
 else if(cur.screen==='prayersForm')html=prayerFormHTML(cur.id);
 else if(cur.screen==='notifications')html=notificationsHTML();
 else if(cur.screen==='notificationsForm')html=notificationFormHTML(cur.id);
 else if(cur.screen==='contact')html=contactHTML();
 else if(cur.screen==='settings')html=settingsHTML();
 else if(cur.screen==='search')html=searchHTML();
 else html=homeHTML();
 app.innerHTML=pushBannerHTML()+html+versionFooterHTML();bind(cur);bindPushButtons();bindAppUpdate();restoreInputs(savedInputs);
}
/* بيان حماية ظاهر للرعاة والمستخدمين في بوابة الدخول وشاشاته، بصياغة صادقة بلا مبالغة */
function securityStatementHTML(){return '<div class="card securityStatement" role="note"><b>🔒 محمي بموجب شفرة ورموز</b><p class="note">الدخول برقم تعريف ورمز شخصي لكل مستخدم، والرموز محفوظة مجزّأة لا نصًا واضحًا، وبيانات كل كنيسة منفصلة عن غيرها ومغلقة حتى على المؤسس بعد تسليمها، ولا تُقرأ ولا تُكتب إلا بعد التحقق عبر وسيط الحماية. حافظ على رمزك ولا تشاركه مع أحد.</p></div>'}
function authHeaderHTML(){
 const specific=!!linkChurch;
 return `${logoHTML(170,'authLogo')}<h1>أمانة السر</h1>${specific?`<p class="sub">${esc(linkChurch.churchName)}${churchPlace()?' — '+esc(churchPlace()):''}</p>`:''}<p class="versionStamp authVersion">${versionStamp()}</p><p class="note">طلب التطبيق يتم من الأخ صموئيل سمعان</p>${securityStatementHTML()}`;
}
function gateHTML(){
 const specific=!!linkChurchSlug;
 const known=!!linkChurch;
 return `<div class="auth">${authHeaderHTML()}<h2>${known?'أمانة سر '+esc(linkChurch.churchName):'أمانة سر الكنيسة'}</h2>
<p class="note">${specific?(known?'هذا الرابط خاص بـ'+esc(linkChurch.churchName)+' فقط. اختر نوع الدخول:':'هذا رابط كنيسة خاص. ادخل برقم التعريف والرمز الشخصي فقط، فتظهر كنيستك وحدها بعد التحقق.'):'اختر نوع الدخول:'}</p>
<div class="gateOptions">
<button class="gateOption gatePastor" id="gateSecretaryBtn"><span class="gateTitle">دخول أمين السر</span><span class="gateSub">برقم التعريف والرمز الشخصي فقط كما حددهما الأخ صموئيل سمعان لهذه الكنيسة</span></button>
${specific?'':'<button class="gateOption" id="gateFounderBtn"><span class="gateTitle">دخول المؤسس</span><span class="gateSub">الأخ صموئيل سمعان فقط</span></button>'}
</div>${themeHTML()}</div>`;
}
function contactHTML(){return `<h2>تواصل معنا</h2><div class="card">
<p>لطلب التطبيق لكنيسة أو فعالية أخرى، أو لأي استفسار، تواصل مع الأخ <b>صموئيل سمعان</b>، مؤسس التطبيق.</p>
${founderPhone?`<p class="contactPhone" dir="ltr">${esc(founderPhone)}</p>
<div class="row"><a class="primary contactBtn" href="tel:${esc(founderPhone)}">اتصال</a><a class="primary contactBtn" href="https://wa.me/${esc(founderPhone.replace('+',''))}" target="_blank" rel="noopener">واتساب</a></div>`:'<p class="note">رقم التواصل يظهر هنا بعد تسجيل الدخول؛ إن لم يظهر فهو غير مضبوط على الخادم بعد.</p>'}
<p class="note">هذا القسم يظهر للرعاة وأمناء السر.</p></div>`}
function founderHTML(){
 const churches=registry?registry.churches:[];
 return `<h2>كنائس وفعاليات التطبيق (${churches.length})</h2>
 <p class="note">أنت المؤسس، ورمزك الخاص بك وحدك لا يُعطى لأي أمين سر. من هنا تنشئ الكنائس وترى بياناتها الوصفية فقط (الاسم والبلد والمدينة واسم أمين السر ورقم تعريفه ورابطها وحالتها)، وتوقفها أو تحذفها. <b>بيانات كل كنيسة مغلقة عليك تمامًا بعد إعطائها الرابط وتسليمها لأمين سرها</b>: لا فتح لكنيسة، ولا عرض لرمز أمين سرها؛ أمين السر يختار رمزه بنفسه عبر رابط إعداد لمرة واحدة فلا يراه المؤسس أبدًا. وإن نسي أمين السر رمزه، تقدر إصدار رابط إعداد جديد له من بطاقة كنيسته، فيموت رمزه القديم وجلساته وروابطه القديمة ويختار رمزًا جديدًا بنفسه. الاستثناء الوحيد نسخة الطوارئ الاحتياطية المشفّرة أدناه، وهي ملف مغلق بكلمة سر تختارها، لا تصفّح لبيانات الكنائس في الواجهة.</p>
 <button class="primary" id="shareAppBtn">مشاركة التطبيق</button>
 ${lastInvite?`<div class="card oneTimeInvite"><h3>رسالة دعوة أمين السر — تظهر مرة واحدة فقط</h3>
 <p class="err">انسخ هذه الرسالة الآن وأرسلها إلى أمين السر شخصيًا فقط. رابط الإعداد فيها يعمل مرة واحدة وينتهي بعد 24 ساعة، ولن يظهر لك بعد إغلاقها أبدًا.</p>
 <pre class="inviteText">${esc(lastInvite.text)}</pre>
 <div class="row"><button class="primary" id="copyInviteBtn" style="width:auto">نسخ رسالة أمين السر</button>
 <button class="small" id="dismissInviteBtn">أرسلتها، إخفاء الرسالة نهائيًا</button></div></div>`:''}
 ${showShareAppForm?`<div class="card"><h3>مشاركة التطبيق مع أمين سر جديد</h3>
 <p class="note">حدّد اسم الكنيسة أو الفعالية واسم الشخص المستقبِل (أمين السر) ورقم تعريفه ورابط كنيسته الخاص. أمين السر يختار رمزه بنفسه عبر رابط إعداد لمرة واحدة يصله في رسالة الدعوة، فلا يمر رمزه بك أبدًا.</p>
 <label>اسم الكنيسة / الفعالية<input id="chName" maxlength="80"></label>
 <label>البلد (اختياري)<input id="chCountry" maxlength="60"></label>
 <label>المدينة (اختياري)<input id="chCity" maxlength="60"></label>
 <label>اسم الشخص المستقبِل (أمين السر)<input id="chRecipient" maxlength="60"></label>
 <label>رقم تعريف أمين السر<input id="chCode" inputmode="numeric" maxlength="20"></label>
 <label>رابط الكنيسة الخاص (حروف إنجليزية وأرقام وشرطة)<input id="chSlug" maxlength="40" dir="ltr" placeholder="مثال: kafrbo"></label>
 <p class="note">سيظهر الرابط هكذا: ${esc(appLink())}?church=<span dir="ltr">kafrbo</span></p>
 <p class="err" id="chErr" role="alert"></p>
 <button class="primary" id="addChurchBtn">إنشاء الكنيسة وإرسال دعوة أمين السر</button></div>`:''}
 ${churches.map(c=>`<div class="card"><div class="row"><b>${esc(c.churchName)}</b><span class="badge ${c.active?'gold':'gray'}">${c.active?'مفعّلة':'موقوفة'}</span>${c.setupPending?'<span class="badge gray">بانتظار إعداد أمين السر</span>':''}</div>
 <div class="sub">${[c.city,c.country].filter(Boolean).map(esc).join('، ')}${(c.city||c.country)?' · ':''}أمين السر: ${esc(c.recipientName)}</div>
 <div class="sub">رقم تعريف أمين السر: ${esc(c.code)} · رمز أمين السر محفوظ مجزّأً ولا يظهر، وبيانات الكنيسة مغلقة على المؤسس بعد التسليم.</div>
 <div class="sub">رابط الكنيسة الخاص: <span dir="ltr">${esc(churchLink(c))}</span></div>
 ${editingChurchId===c.id?`<div class="card"><h3>تعديل البيانات الوصفية</h3>
 <label>اسم الكنيسة / الفعالية<input id="editChName" maxlength="80" value="${esc(c.churchName)}"></label>
 <label>البلد (اختياري)<input id="editChCountry" maxlength="60" value="${esc(c.country||'')}"></label>
 <label>المدينة (اختياري)<input id="editChCity" maxlength="60" value="${esc(c.city||'')}"></label>
 <label>رابط الكنيسة الخاص<input id="editChSlug" maxlength="40" dir="ltr" value="${esc(churchSlug(c))}"></label>
 <p class="note">اسم أمين السر ورقم تعريفه ورمزه لا تُعدَّل من المؤسس بعد التسليم؛ أمين السر يغيّر اسمه ورمزه من إعداداته.</p>
 <p class="err" id="editChErr" role="alert"></p>
 <div class="row"><button class="primary" data-ch-edit-save="${esc(c.id)}" style="width:auto">حفظ البيانات الوصفية</button>
 <button class="small" id="cancelEditChurchBtn">إلغاء</button></div></div>`:''}
 <div class="row"><button class="small" data-ch-link="${esc(c.id)}">نسخ رابط الكنيسة</button>
 <button class="small" data-ch-edit="${esc(c.id)}">تعديل البيانات الوصفية</button>
 <button class="small" data-ch-reset="${esc(c.id)}">رابط إعداد جديد لأمين السر</button>
 <button class="small" data-ch-toggle="${esc(c.id)}">${c.active?'إيقاف':'تفعيل'}</button>
 <button class="danger small" data-ch-del="${esc(c.id)}">حذف</button></div></div>`).join('')||'<p class="empty">لا كنائس بعد.</p>'}
 <div class="card"><h3>نسخة احتياطية كاملة (طوارئ)</h3>
 <p class="note">ملف JSON مشفّر AES-GCM بمفتاح مشتق من كلمة سر تختارها عند التصدير ولا تُحفظ في أي مكان. يضم سجل المؤسس وبيانات الكنائس كاملة للاستعادة عند تسجيل الخروج أو وجود ثغرة أو عطل، ويُشفَّر على جهازك فقط دون تصفّح بيانات الكنائس في الواجهة. بصمة الملف: ${versionStamp()}.</p>
 <p class="err">تنبيه: الملف مع كلمة سره مفتاح طوارئ كامل يفتح كل البيانات. احفظ الملف وكلمة السر منفصلين، ولا ترسلهما معًا لأحد.</p>
 <label>كلمة سر النسخة الاحتياطية<input id="backupPassword" type="password" maxlength="80" autocomplete="off"></label>
 <label>تأكيد كلمة السر<input id="backupPassword2" type="password" maxlength="80" autocomplete="off"></label>
 <button class="primary" id="exportBackupBtn">تنزيل نسخة احتياطية كاملة مشفّرة</button>
 <h3>استعادة من ملف</h3>
 <p class="note">اختر ملف النسخة الاحتياطية المشفّرة وأدخل كلمة سره. كلمة خاطئة أو ملف تالف يعني رفضًا بلا أي تغيير. الاستعادة تستبدل سجل المؤسس وبيانات الكنائس بما في الملف، صفًا صفًا، مع تقرير بالنتيجة.</p>
 <label>ملف النسخة الاحتياطية<input id="restoreFile" type="file" accept=".json,application/json"></label>
 <label>كلمة سر الملف<input id="restorePassword" type="password" maxlength="80" autocomplete="off"></label>
 <button class="danger" id="restoreBackupBtn">استعادة التطبيق من الملف</button>
 <p class="note" id="backupStatus" role="status">${esc(backupStatus)}</p></div>
 <div class="card"><h3>رمز المؤسس الخاص</h3>
 <p class="note">لصموئيل سمعان المؤسس رمز خاص به وحده، محفوظ مجزّأً، لا يظهر لأمناء السر ولا يُرسل مع أي دعوة.</p>
 <div class="sub">رقم تعريف المؤسس: ${esc(registry&&registry.founder?registry.founder.code:'')}</div>
 <label>رمز المؤسس الحالي<input id="founderCurPin" type="password" maxlength="30" autocomplete="off"></label>
 <label>رمز المؤسس الجديد<input id="founderNewPin" type="password" maxlength="30" autocomplete="off"></label>
 <p class="err" id="founderPinErr" role="alert"></p><p class="note" id="founderPinOk" role="status" style="font-weight:700"></p>
 <button class="primary" id="changeFounderPinBtn">تغيير رمز المؤسس الخاص</button></div>
 ${contactHTML()}${themeHTML()}
 <button class="danger" id="founderLogoutBtn">تسجيل خروج المؤسس</button>`;
}
function secretaryInviteText(meta,setupLink,churchLinkUrl){
 const NL=String.fromCharCode(10);
 return ['أهلًا '+meta.recipientName+'،',
 'أعطيك تطبيق «أمانة السر» لتنظيم أمانة سر '+meta.churchName+((meta.city||meta.country)?' ('+[meta.city,meta.country].filter(Boolean).join('، ')+')':'')+'.','',
 'أول خطوة: افتح رابط الإعداد هذا واختر رمزك بنفسك (يعمل مرة واحدة وينتهي بعد 24 ساعة):',setupLink,'',
 'رابط كنيستك الخاص لتنزيل التطبيق والدخول:',churchLinkUrl||churchLink(meta),'',
 'نوع الدخول: دخول أمين السر','رقم التعريف: '+meta.code,'الرمز: الذي تختاره بنفسك في رابط الإعداد','',
 'حسابك مربوط باسمك وبكنيستك وبرابطها الخاص، ولا يعمل لغيرك ولا لكنيسة أخرى. بيانات كنيستك مغلقة على الجميع بعدك، حتى المؤسس؛ اسم الكنيسة يظهر عندك كما هو، ومن داخل التطبيق تدخل أسماء الأشخاص وكل البيانات، وتقدر تغيير اسمك ورمزك من الإعدادات. لا تشارك التطبيق لغيرك؛ طلب التطبيق لكنيسة أخرى يتم من الأخ صموئيل سمعان'+(founderPhone?': '+founderPhone:''),
 'بعد تنزيل التطبيق وتثبيته، ادخل باسمك ورقم تعريفك ورمزك، وفعّل الإشعارات الفورية من الشريط الظاهر أعلى التطبيق.',
 'رمزك خاص بك، لا تشاركه مع أحد، واحفظه جيدًا؛ المؤسس لا يقدر إظهاره أبدًا، وإن نسيته يصدر لك رابط إعداد جديدًا تختار فيه رمزًا جديدًا بنفسك.'].join(NL);
}
function setBackupStatus(msg){
 backupStatus=msg;
 const el=document.getElementById('backupStatus');
 if(el)el.textContent=msg;else render(true);
}
async function founderLogout(){
 showShareAppForm=false;lastInvite=null;editingChurchId=null;backupStatus='';
 await serverLogout();
 authGate=null;stack=[{screen:'home',scrollY:0}];render();toast('تم تسجيل خروج المؤسس.');
}
function bindFounder(){
 bindTheme();
 const shareApp=document.getElementById('shareAppBtn');
 if(shareApp)shareApp.onclick=()=>{showShareAppForm=!showShareAppForm;render();if(showShareAppForm){const el=document.getElementById('chName');if(el)el.focus()}};
 const copyInvite=document.getElementById('copyInviteBtn');
 if(copyInvite)copyInvite.onclick=()=>{if(lastInvite)copyText(lastInvite.text,'نُسخت رسالة أمين السر، الصقها وأرسلها إليه الآن؛ لن تظهر مجددًا.')};
 const dismissInvite=document.getElementById('dismissInviteBtn');
 if(dismissInvite)dismissInvite.onclick=()=>{lastInvite=null;render();toast('أُخفيت رسالة الدعوة نهائيًا، ورابط الإعداد لا يظهر بعد الآن.')};
 const changeFounderPin=document.getElementById('changeFounderPinBtn');
 if(changeFounderPin)changeFounderPin.onclick=()=>guard('changeFounderPin',changeFounderPin,async()=>{
  const cur=document.getElementById('founderCurPin').value.trim(),next=document.getElementById('founderNewPin').value.trim();
  const err=document.getElementById('founderPinErr');
  const weak=AmanatCore.validatePin(next);
  if(weak){err.textContent=weak;return}
  try{
   await apiClient.changePin(sessionToken,cur,next);
   document.getElementById('founderCurPin').value='';document.getElementById('founderNewPin').value='';
   err.textContent='';const ok=document.getElementById('founderPinOk');if(ok)ok.textContent='✅ تم تغيير الرمز بنجاح';
   toast('تم تغيير الرمز بنجاح');
  }catch(e){
   render(true);const e2=document.getElementById('founderPinErr');
   if(e2)e2.textContent=gatewayReasonText(e);
  }
 });
 const add=document.getElementById('addChurchBtn');
 if(add)add.onclick=()=>guard('addChurch',add,async()=>{
  const v=id=>document.getElementById(id).value.trim();
  const name=v('chName'),country=v('chCountry'),city=v('chCity'),recipient=v('chRecipient'),code=v('chCode'),slug=normalizeChurchSlug(v('chSlug'));
  const err=document.getElementById('chErr');
  if(!name||!recipient||!code||!slug){err.textContent='املأ الحقول: اسم الكنيسة/الفعالية واسم المستقبِل ورقم التعريف ورابط الكنيسة الخاص.';return}
  if(!validChurchSlug(slug)){err.textContent='رابط الكنيسة غير صالح: 3 إلى 40 حرفًا إنجليزيًا صغيرًا أو رقمًا أو شرطة، ويبدأ وينتهي بحرف أو رقم.';return}
  if(sessionAccount&&code===sessionAccount.code){err.textContent='رقم تعريف أمين السر لا يكون رقم تعريف المؤسس نفسه. اختر رقمًا آخر.';return}
  try{
   const res=await apiClient.churchCreate(sessionToken,{
    churchName:name,country:country,city:city,recipientName:recipient,code:code,linkSlug:slug});
   await loadRegistry();
   lastInvite={churchId:res.church.id,text:secretaryInviteText(res.church,res.setupLink,res.churchLink)};
   showShareAppForm=false;render();
   toast('أُنشئت كنيسة «'+name+'». انسخ رسالة الدعوة الآن، فهي تظهر مرة واحدة فقط.');
  }catch(e){
   render(true);const e2=document.getElementById('chErr');
   if(e2)e2.textContent='تعذّر إنشاء الكنيسة: '+gatewayReasonText(e);
  }
 });
 document.querySelectorAll('[data-ch-link]').forEach(el=>el.onclick=()=>{
  const c=registry.churches.find(x=>x.id===el.dataset.chLink);
  if(c)copyText(churchLink(c),'نُسخ رابط كنيسة «'+c.churchName+'» الخاص.');
 });
 document.querySelectorAll('[data-ch-edit]').forEach(el=>el.onclick=()=>{
  editingChurchId=editingChurchId===el.dataset.chEdit?null:el.dataset.chEdit;render();
 });
 const cancelEdit=document.getElementById('cancelEditChurchBtn');
 if(cancelEdit)cancelEdit.onclick=()=>{editingChurchId=null;render()};
 document.querySelectorAll('[data-ch-edit-save]').forEach(el=>el.onclick=()=>guard('editCh'+el.dataset.chEditSave,el,async()=>{
  const v=id=>document.getElementById(id).value.trim();
  const name=v('editChName'),country=v('editChCountry'),city=v('editChCity'),slug=normalizeChurchSlug(v('editChSlug'));
  const err=document.getElementById('editChErr');
  if(!name||!slug){err.textContent='املأ اسم الكنيسة ورابطها الخاص.';return}
  if(!validChurchSlug(slug)){err.textContent='رابط الكنيسة غير صالح: 3 إلى 40 حرفًا إنجليزيًا صغيرًا أو رقمًا أو شرطة.';return}
  try{
   await apiClient.churchUpdateMeta(sessionToken,{
    churchId:el.dataset.chEditSave,churchName:name,country:country,city:city,linkSlug:slug});
   editingChurchId=null;
   await loadRegistry();render();
   toast('حُفظت البيانات الوصفية لكنيسة «'+name+'».');
  }catch(e){
   render(true);const e2=document.getElementById('editChErr');
   if(e2)e2.textContent=gatewayReasonText(e);
  }
 }));
 document.querySelectorAll('[data-ch-reset]').forEach(el=>el.onclick=()=>guard('resetCh'+el.dataset.chReset,el,async()=>{
  const c=registry.churches.find(x=>x.id===el.dataset.chReset);
  if(!confirm('إصدار رابط إعداد جديد لأمين سر «'+(c?c.churchName:'')+'»؟ سيموت رمزه القديم وجلساته وروابط إعداده القديمة فورًا، ولن يقدر الدخول حتى يختار رمزًا جديدًا من الرابط الجديد.'))return;
  try{
   const res=await apiClient.churchSecretaryResetSetup(sessionToken,el.dataset.chReset);
   await loadRegistry();
   lastInvite={churchId:res.church.id,text:secretaryInviteText(res.church,res.setupLink,res.churchLink)};
   render();
   toast(res.messageAr||'أُنشئ رابط إعداد جديد لأمين السر.');
  }catch(e){toast(gatewayReasonText(e),'err');render(true)}
 }));
 document.querySelectorAll('[data-ch-toggle]').forEach(el=>el.onclick=()=>guard('toggle'+el.dataset.chToggle,el,async()=>{
  const c=registry.churches.find(x=>x.id===el.dataset.chToggle);
  try{
   const res=await apiClient.churchToggle(sessionToken,el.dataset.chToggle,c?!c.active:undefined);
   await loadRegistry();render();
   toast(res.messageAr||'تم.');
  }catch(e){toast(gatewayReasonText(e),'err');render(true)}
 }));
 document.querySelectorAll('[data-ch-del]').forEach(el=>el.onclick=()=>guard('delCh'+el.dataset.chDel,el,async()=>{
  const c=registry.churches.find(x=>x.id===el.dataset.chDel);
  if(!confirm('حذف كنيسة «'+(c?c.churchName:'')+'» نهائيًا؟ تُحذف بياناتها وحساب أمين سرها من الخادم، ولن يقدر الدخول بعدها. هذا لا يُسترجع إلا من نسخة احتياطية مشفّرة سابقة.'))return;
  try{
   await apiClient.churchDelete(sessionToken,el.dataset.chDel);
   if(lastInvite&&lastInvite.churchId===el.dataset.chDel)lastInvite=null;
   await loadRegistry();render();
   toast('حُذفت الكنيسة وبياناتها وحساب أمين سرها من الخادم.');
  }catch(e){toast(gatewayReasonText(e),'err');render(true)}
 }));
 const exportBackup=document.getElementById('exportBackupBtn');
 if(exportBackup)exportBackup.onclick=()=>guard('exportBackup',exportBackup,async()=>{
  const pw=document.getElementById('backupPassword').value;
  const pw2=document.getElementById('backupPassword2').value;
  if(pw.length<8){setBackupStatus('كلمة سر النسخة الاحتياطية قصيرة؛ اختر 8 خانات على الأقل، فالملف مع كلمته مفتاح طوارئ كامل.');return}
  if(pw!==pw2){setBackupStatus('كلمتا السر غير متطابقتين. لم يُنشأ أي ملف.');return}
  setBackupStatus('جارٍ جلب البيانات عبر الوسيط وتشفيرها على جهازك…');
  let res;
  try{res=await apiClient.backupExport(sessionToken)}
  catch(e){setBackupStatus('تعذّر إنشاء النسخة الاحتياطية: '+gatewayReasonText(e));toast(backupStatus,'err');return}
  const exportedAt=res.exportedAt||nowISO();
  const plaintext={
   app:'amanat-alsirr-churches',versionStamp:versionStamp(),exportedAt:exportedAt,
   registry:res.data&&res.data.registry?res.data.registry:res.registry,
   churches:res.data&&Array.isArray(res.data.churches)?res.data.churches:(res.churches||[])
  };
  let envelope;
  try{envelope=await encryptBackup(plaintext,pw,{versionStamp:versionStamp(),exportedAt:exportedAt})}
  catch(e){setBackupStatus('تعذّر تشفير النسخة الاحتياطية: '+((e&&e.message)?e.message:String(e)));toast(backupStatus,'err');return}
  const blob=new Blob([JSON.stringify(envelope,null,2)],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download='amanat-alsirr-backup-'+exportedAt.slice(0,10)+'.json';
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(a.href),2000);
  backupStatus='نُزّلت النسخة الاحتياطية الكاملة المشفّرة ('+plaintext.churches.length+' كنيسة، '+versionStamp()+'). احفظ الملف وكلمة سره منفصلين؛ معًا هما مفتاح طوارئ كامل.';
  render();toast('نُزّلت النسخة الاحتياطية المشفّرة. احفظ الملف وكلمة السر منفصلين.');
 });
 const restoreBackup=document.getElementById('restoreBackupBtn');
 if(restoreBackup)restoreBackup.onclick=()=>guard('restoreBackup',restoreBackup,async()=>{
  const fileEl=document.getElementById('restoreFile');
  const pw=document.getElementById('restorePassword').value;
  const file=fileEl&&fileEl.files&&fileEl.files[0];
  if(!file){setBackupStatus('اختر ملف النسخة الاحتياطية أولًا. لم يتغيّر شيء.');return}
  if(!pw){setBackupStatus('أدخل كلمة سر الملف أولًا. لم يتغيّر شيء.');return}
  let envelope;
  try{envelope=JSON.parse(await file.text())}
  catch(e){setBackupStatus('ملف النسخة الاحتياطية تالف (ليس JSON صالحًا). لم يتغيّر شيء.');toast(backupStatus,'err');return}
  let data;
  try{data=await decryptBackup(envelope,pw)}
  catch(e){setBackupStatus((e&&e.message)?e.message:'كلمة سر خاطئة أو ملف تالف. لم يتغيّر شيء.');toast(backupStatus,'err');return}
  const names=((data.registry&&data.registry.churches)||[]).map(c=>c.churchName).filter(Boolean);
  const summary='استعادة نسخة احتياطية من '+(data.exportedAt||envelope.exportedAt||'تاريخ غير معروف')+
   ' ('+(data.versionStamp||envelope.versionStamp||versionStamp())+') فيها '+data.churches.length+' كنيسة'+
   (names.length?': '+names.join('، '):'')+
   '.\n\nستُستبدل بيانات التطبيق الحالية (حسابات المؤسس وأمناء السر وبيانات الكنائس) بما في الملف، وتُحذف أي كنيسة حالية ليست في الملف، وتُلغى كل الجلسات فيلزم الدخول من جديد.\n\nهل أنت متأكد تمامًا من الاستعادة؟';
  if(!confirm(summary)){setBackupStatus('أُلغيت الاستعادة. لم يتغيّر شيء.');return}
  setBackupStatus('جارٍ الاستعادة عبر الوسيط…');
  let res;
  try{res=await apiClient.restore(sessionToken,data)}
  catch(e){
   setBackupStatus('فشلت الاستعادة: '+gatewayReasonText(e));
   toast('فشلت الاستعادة. راجع الرسالة في بطاقة النسخة الاحتياطية.','err');return;
  }
  const report=Array.isArray(res.report)?res.report:[];
  const reportText=report.length?report.map(r=>r.rowId+'='+(r.ok?'تم':'فشل'+(r.error?' ('+r.error+')':''))).join('، '):'لا صفوف.';
  // الاستعادة تلغي كل الجلسات خادميًا: خروج وإعادة دخول بالرمز المستعاد
  lastInvite=null;editingChurchId=null;backupStatus='';
  await serverLogout();
  authGate=null;stack=[{screen:'home',scrollY:0}];render();
  toast('تمت الاستعادة بنجاح. تقرير الصفوف: '+reportText+' ادخل الآن برقم تعريف المؤسس ورمزه كما في النسخة المستعادة.');
 });
 const out=document.getElementById('founderLogoutBtn');
 if(out)out.onclick=()=>guard('founderLogout',out,()=>founderLogout(),'جارٍ الخروج…');
}
function setAuthError(msg){authError=msg;const e=document.getElementById('authErr');if(e)e.textContent=msg}
function loginHTML(role){
 if(role==='founder')return `<div class="auth"><button class="back gateBack" id="gateBackBtn">→ رجوع إلى بوابة الدخول</button>${authHeaderHTML()}
<h2>دخول المؤسس</h2><p class="note">الأخ صموئيل سمعان فقط، برقم تعريفه ورمزه الذي اختاره بنفسه. جلسة الدخول تبقى حتى تسجيل الخروج بنفسك.</p>
<label>رقم التعريف<input id="loginCode" autocomplete="username" maxlength="40"></label>
<label>الرمز<input id="loginPin" type="password" autocomplete="off" maxlength="64"></label>
<p class="err" id="authErr" role="alert">${esc(authError)}</p><button class="primary" id="loginBtn">دخول المؤسس</button></div>`;
 return `<div class="auth"><button class="back gateBack" id="gateBackBtn">→ رجوع إلى بوابة الدخول</button>${authHeaderHTML()}
<h2>دخول أمين السر</h2><p class="note">ادخل رقم تعريفك ورمزك الشخصي فقط كما حددهما الأخ صموئيل سمعان لكنيستك. حسابك مربوط بكنيستك وبرابطها الخاص، ولا يعمل لغيرك ولا لكنيسة أخرى، وبيانات كنيستك مغلقة على الجميع بعدك حتى المؤسس. جلسة الدخول تبقى حتى تسجيل الخروج بنفسك.</p>
<label>رقم التعريف<input id="loginCode" autocomplete="username" maxlength="40"></label>
<label>الرمز<input id="loginPin" type="password" autocomplete="off" maxlength="64"></label>
<p class="err" id="authErr" role="alert">${esc(authError)}</p><button class="primary" id="loginBtn">دخول أمين السر</button></div>`;
}
function setupHTML(){
 const info=setupInfo||{};
 const churchNameSetup=info.church&&info.church.churchName?' لكنيسة «'+esc(info.church.churchName)+'»':'';
 return `<div class="auth">${authHeaderHTML()}
<h2>إعداد حسابك واختيار رمزك</h2>
<p class="note">أهلًا ${esc(info.displayName||'')}${churchNameSetup}. رقم تعريفك: ${esc(info.accountId||'')}. اختر رمزك بنفسك الآن واحفظه عندك، فبه ستدخل التطبيق. رمزك لا يصل إلى من أرسل لك الرابط، ويُحفظ على الخادم مجزّأً لا يقرأه أحد. هذا الرابط يعمل مرة واحدة فقط ثم ينتهي.</p>
<label>اختر رمزك (6 خانات على الأقل)<input id="setupPin" type="password" maxlength="64" autocomplete="off"></label>
<label>اكتب الرمز نفسه مرة ثانية للتأكيد<input id="setupPin2" type="password" maxlength="64" autocomplete="off"></label>
<p class="err" id="authErr" role="alert">${esc(authError)}</p>
<button class="primary" id="setupBtn">حفظ رمزي وإنشاء حسابي</button></div>`;
}
function enterKey(ids,btnId){ids.forEach(id=>{const el=document.getElementById(id);if(el)el.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();const b=document.getElementById(btnId);if(b)b.click()}})})}
async function enterSession(res){
 sessionToken=res.sessionToken;
 sessionAccount={code:res.account.code||res.account.id,name:res.account.displayName||res.account.name,role:res.account.role,churchId:res.account.churchId||null};
 saveSession();
 authGate=null;authError='';stack=[{screen:'home',scrollY:0}];
 if(sessionAccount.role==='founder'){
  founderSession=true;
  await loadRegistry();
  render();
  toast('أهلًا بك أيها المؤسس.');
  return;
 }
 founderSession=false;
 const meta=res.meta||res.church;
 try{
  const pulled=await pullRemote();
  if(pulled.ok)await openChurch(pulled.meta||meta,pulled.data,pulled.revision);
  else if(meta)await openChurch(meta,null,undefined);
 }catch(e){if(meta)await openChurch(meta,null,undefined)}
 render();
 toast('أهلًا بك، تم دخول أمين سر '+churchName()+'.');
 tagPushSubscription();processPendingPushRequests(false);
}
function bindAuth(){
 bindTheme();
 const gateSec=document.getElementById('gateSecretaryBtn');
 if(gateSec)gateSec.onclick=()=>{authGate='secretary';authError='';render()};
 const gateFounder=document.getElementById('gateFounderBtn');
 if(gateFounder)gateFounder.onclick=()=>{authGate='founder';authError='';render()};
 const gateBack=document.getElementById('gateBackBtn');
 if(gateBack)gateBack.onclick=()=>{authGate=null;authError='';render()};
 enterKey(['loginCode','loginPin'],'loginBtn');
 enterKey(['setupPin','setupPin2'],'setupBtn');
 const login=document.getElementById('loginBtn');
 if(login)login.onclick=()=>guard('login',login,async()=>{
  const role=authGate;
  const code=normalizeDigits(document.getElementById('loginCode').value.trim()),pin=normalizeDigits(document.getElementById('loginPin').value);
  if(!code||!pin){setAuthError('أدخل رقم التعريف والرمز الشخصي فقط.');return}
  setAuthError('');
  let res;
  try{
   res=await apiClient.login(code,pin,linkChurchSlug);
  }catch(e){
   if(e.network)setAuthError('لا يوجد اتصال الآن. تحقق من الاتصال وحاول مجددًا.');
   else if(e.code==='church_inactive')setAuthError('هذه الكنيسة موقوفة حاليًا. تواصل مع الأخ صموئيل سمعان.');
   else if(e.code==='locked')setAuthError(gatewayReasonText(e));
   else setAuthError(role==='founder'
    ?'رقم تعريف المؤسس أو رمزه غير صحيح.'
     :'رقم التعريف أو الرمز غير صحيح، أو هذا الحساب لكنيسة أخرى، أو لم يفعّل الأخ صموئيل سمعان كنيستك بعد. طلب التطبيق يتم من الأخ صموئيل سمعان.');
   return;
  }
  // الدور الحقيقي من الخادم هو المعتمد: إن دخل المؤسس من بوابة أمين
  // السر أو العكس، يُفتح حسابه الصحيح بدل رفض دخول ناجح خادميًا.
  await enterSession(res);
 });
 const setup=document.getElementById('setupBtn');
 if(setup)setup.onclick=()=>guard('setup',setup,async()=>{
  if(!setupInfo||!setupInfo.token){setAuthError('رابط الإعداد لم يعد صالحًا. اطلب رابطًا جديدًا.');return}
  const pin=normalizeDigits(document.getElementById('setupPin').value);
  const pin2=normalizeDigits(document.getElementById('setupPin2').value);
  const weak=AmanatCore.validatePin(pin,pin2);
  if(weak){setAuthError(weak);return}
  let res;
  try{res=await apiClient.setupComplete(setupInfo.token,pin)}
  catch(e){setAuthError(gatewayReasonText(e));return}
  setupInfo=null; // مات الرابط بعد أول استعمال
  await enterSession(res);
  toast('تم إنشاء حسابك وحفظ رمزك. الرابط الذي استعملته لم يعد يعمل.');
 });
}
/* ---------- بحث مستقل على شاشة خاصة ---------- */
function searchHTML(){
 const groups=AmanatCore.searchAll(db,globalSearchQ);
 const total=AmanatCore.countResults(groups);
 const titleOf=(col,item)=>item.name||item.title||item.subject||item.reference||item.text||'عنصر';
 return `${backBtn()}<h2>بحث</h2>
 <div class="card"><label>ابحث في كل الأقسام<input id="globalSearch" value="${esc(globalSearchQ)}" placeholder="اسم أو هاتف أو موضوع أو آية…"></label>
 <p class="note">${globalSearchQ.trim()?'النتائج: '+total:'اكتب كلمة للبحث في الأعضاء والخدمات والمحاضر والكتب والمناسبات والدراسات والآيات وطلبات الصلاة والإشعارات.'}</p></div>
 ${groups.map(g=>`<h3>${esc(g.label)} (${g.items.length})</h3>${g.items.map(item=>`<div class="card"><div class="row"><b>${esc(titleOf(g.col,item))}</b><button class="small" data-search-goto="${esc(g.col)}:${esc(item.id)}">فتح</button></div></div>`).join('')}`).join('')}
 ${globalSearchQ.trim()&&!total?'<p class="empty">لا نتائج مطابقة.</p>':''}
 ${backBtnBottom()}`;
}
/* ---------- الأقسام ---------- */
function homeHTML(){
 const upcoming=db.events.filter(e=>e.date&&e.date>=new Date().toISOString().slice(0,10)).sort((a,b)=>String(a.date).localeCompare(String(b.date))).slice(0,3);
 const openPrayers=db.prayers.filter(p=>!p.answered).length;
 return `${appUpdatePanelHTML()}${verseCardHTML()}
 <h2>${esc(churchName())}</h2>
 <div class="stats">
 <div class="card stat"><b>${db.members.length}</b><span>الأعضاء والأشخاص</span></div>
 <div class="card stat"><b>${db.services.length}</b><span>الخدمات</span></div>
 <div class="card stat"><b>${db.minutes.length}</b><span>محاضر الجلسات</span></div>
 <div class="card stat"><b>${db.letters.length}</b><span>الكتب والمراسلات</span></div>
 <div class="card stat"><b>${db.events.length}</b><span>المناسبات</span></div>
 <div class="card stat"><b>${openPrayers}</b><span>طلبات صلاة بانتظار الاستجابة</span></div>
 </div>
 <div class="grid">${TABS.filter(t=>t[0]!=='home').map(t=>`<button class="card svc" data-goto="${t[0]}"><b>${t[1]}</b></button>`).join('')}</div>
 ${upcoming.length?`<h3>مناسبات قادمة</h3>${upcoming.map(e=>`<div class="card"><b>${esc(e.title)}</b><div class="sub">${fmtDate(e.date)}${e.time?' · '+esc(e.time):''}${e.place?' · '+esc(e.place):''}</div></div>`).join('')}`:''}`;
}
function fieldHTML(label,id,value,attrs){return `<label>${label}<input id="${id}" value="${esc(value||'')}" ${attrs||''}></label>`}
function areaHTML(label,id,value){return `<label>${label}<textarea id="${id}">${esc(value||'')}</textarea></label>`}
function selectHTML(label,id,options,value){
 return `<label>${label}<select id="${id}">${options.map(o=>`<option value="${esc(o)}" ${o===value?'selected':''}>${esc(o)}</option>`).join('')}</select></label>`;
}
function formShell(title,inner){return `${backBtn()}<h2>${title}</h2><div class="card">${inner}<p class="err" id="formErr" role="alert"></p><button class="primary" id="saveFormBtn">حفظ</button></div>${backBtnBottom()}`}
function itemActions(col,id){
 return `<div class="row"><button class="small" data-edit-item="${esc(col)}:${esc(id)}">تعديل</button><button class="danger small" data-del-item="${esc(col)}:${esc(id)}">حذف</button></div>`;
}
function membersHTML(){
 const q=memberFilter.q.trim();
 const list=db.members.filter(m=>(memberFilter.category==='الكل'||m.category===memberFilter.category)&&(!q||(m.name+' '+m.phone+' '+m.email+' '+m.address).includes(q)))
  .sort((a,b)=>String(a.name).localeCompare(String(b.name),'ar'));
 const counts=MEMBER_CATEGORIES.map(c=>c+': '+db.members.filter(m=>m.category===c).length).join(' · ');
 return `<h2>الأعضاء (${db.members.length})</h2><p class="note">${esc(counts)}</p>
 <div class="filterRow"><label>بحث<input id="memberSearch" value="${esc(memberFilter.q)}" placeholder="الاسم أو الهاتف أو البريد أو السكن"></label>
 ${selectHTML('الفئة','memberCategoryFilter',['الكل'].concat(MEMBER_CATEGORIES),memberFilter.category)}</div>
 <div class="chipRow">${['الكل'].concat(MEMBER_CATEGORIES).map(c=>`<button class="chip ${memberFilter.category===c?'active':''}" data-member-cat="${esc(c)}">${esc(c)}</button>`).join('')}</div>
 <button class="primary" id="addMemberBtn">إضافة شخص</button>
 <button class="small" id="exportMembersPdfBtn">تصدير الأعضاء PDF</button>
 ${list.map(m=>`<div class="card"><div class="row"><b>${esc(m.name)}</b><span class="badge gold">${esc(m.category)}</span></div>
 <div class="detailGrid">
 ${m.phone?`<div><b>الهاتف:</b> <span dir="ltr">${esc(m.phone)}</span></div>`:''}
 ${m.email?`<div><b>البريد:</b> ${esc(m.email)}</div>`:''}
 ${m.address?`<div><b>السكن:</b> ${esc(m.address)}</div>`:''}
 ${m.birthDate?`<div><b>الولادة:</b> ${fmtDate(m.birthDate)}</div>`:''}
 ${ageOf(m)?`<div><b>العمر:</b> ${esc(ageOf(m))}</div>`:''}
 ${m.marital?`<div><b>الحالة الاجتماعية:</b> ${esc(m.marital)}</div>`:''}
 ${m.children?`<div><b>الأولاد:</b> ${esc(m.children)}</div>`:''}
 ${m.health?`<div><b>الصحة:</b> ${esc(m.health)}</div>`:''}
 ${m.studies?`<div><b>الدراسات:</b> ${esc(m.studies)}</div>`:''}
 ${m.baptized?`<div><b>المعمودية:</b> ${esc(m.baptized)}</div>`:''}
 ${m.evangelical?`<div><b>إنجيلي:</b> ${esc(m.evangelical)}</div>`:''}
 ${m.memberServices?`<div><b>خدمات العضو:</b> ${esc(m.memberServices)}</div>`:''}
 ${m.extra?`<div><b>حقول إضافية:</b> ${esc(m.extra)}</div>`:''}
 </div>
 ${m.notes?`<p class="note">${esc(m.notes)}</p>`:''}
 ${itemActions('members',m.id)}</div>`).join('')||'<p class="empty">لا أشخاص مطابقون بعد.</p>'}`;
}
function memberFormHTML(id){
 const m=id?db.members.find(x=>x.id===id):null;
 if(id&&!m)return `${backBtn()}<p class="empty">هذا الشخص لم يعد موجودًا.</p>`;
 const x=m||{};
 return formShell(m?'تعديل شخص':'إضافة شخص',`
 ${fieldHTML('الاسم الكامل','f_name',x.name,'maxlength="80"')}
 ${selectHTML('الفئة','f_category',MEMBER_CATEGORIES,x.category||'أعضاء عاديون')}
 ${fieldHTML('الهاتف','f_phone',x.phone,'inputmode="tel" maxlength="30"')}
 ${fieldHTML('البريد الإلكتروني','f_email',x.email,'inputmode="email" maxlength="80"')}
 ${fieldHTML('السكن','f_address',x.address,'maxlength="120"')}
 <label>تاريخ الولادة<input id="f_birthDate" type="date" value="${esc(x.birthDate||'')}"></label>
 ${fieldHTML('العمر (إن لم يُعرف تاريخ الولادة)','f_age',x.age,'inputmode="numeric" maxlength="10"')}
 ${selectHTML('الحالة الاجتماعية','f_marital',['','أعزب/عزباء','متزوج/متزوجة','أرمل/أرملة','مطلق/مطلقة'],x.marital||'')}
 ${fieldHTML('الأولاد','f_children',x.children,'maxlength="120" placeholder="العدد والأسماء والأعمار"')}
 ${fieldHTML('الصحة','f_health',x.health,'maxlength="200"')}
 ${fieldHTML('الدراسات','f_studies',x.studies,'maxlength="200"')}
 ${selectHTML('المعمودية','f_baptized',['','معمّد','غير معمّد'],x.baptized||'')}
 ${selectHTML('إنجيلي','f_evangelical',['','نعم','لا'],x.evangelical||'')}
 ${fieldHTML('خدمات العضو','f_memberServices',x.memberServices,'maxlength="200" placeholder="مثال: الترنيم، الاستقبال"')}
 ${areaHTML('حقول إضافية','f_extra',x.extra)}
 ${areaHTML('ملاحظات','f_notes',x.notes)}`);
}
function servicesHTML(){
 return `<h2>الخدمات (${db.services.length})</h2>
 <button class="primary" id="addServiceBtn">إضافة خدمة</button>
 <button class="small" id="exportServicesPdfBtn">تصدير الخدمات PDF</button>
 ${db.services.map(s=>`<div class="card"><div class="row"><b>${esc(s.name)}</b>${s.type?`<span class="badge">${esc(s.type)}</span>`:''}</div>
 ${s.responsible?`<div class="sub">المسؤول: ${esc(s.responsible)}</div>`:''}
 ${s.when?`<div class="sub">الموعد: ${esc(s.when)}</div>`:''}
 ${s.description?`<p>${esc(s.description)}</p>`:''}
 <div class="sub">الأعضاء (${(s.memberIds||[]).length}): ${(s.memberIds||[]).map(memberName).filter(Boolean).map(esc).join('، ')||'—'}</div>
 ${itemActions('services',s.id)}</div>`).join('')||'<p class="empty">لا خدمات بعد.</p>'}`;
}
function serviceFormHTML(id){
 const s=id?db.services.find(x=>x.id===id):null;
 if(id&&!s)return `${backBtn()}<p class="empty">هذه الخدمة لم تعد موجودة.</p>`;
 const x=s||{memberIds:[]};
 return formShell(s?'تعديل خدمة':'إضافة خدمة',`
 ${fieldHTML('اسم الخدمة','f_name',x.name,'maxlength="80"')}
 ${fieldHTML('النوع','f_type',x.type,'maxlength="60" placeholder="مثال: عبادة، شبيبة، أولاد، زيارات"')}
 ${fieldHTML('المسؤول','f_responsible',x.responsible,'maxlength="80"')}
 ${fieldHTML('الموعد','f_when',x.when,'maxlength="80" placeholder="مثال: الأحد 10 صباحًا"')}
 ${areaHTML('الوصف','f_description',x.description)}
 <h3>أعضاء الخدمة</h3>
 ${db.members.length?db.members.slice().sort((a,b)=>String(a.name).localeCompare(String(b.name),'ar')).map(m=>`<label class="check"><input type="checkbox" class="svcMember" value="${esc(m.id)}" ${(x.memberIds||[]).includes(m.id)?'checked':''}> ${esc(m.name)} <span class="sub">(${esc(m.category)})</span></label>`).join(''):'<p class="note">لا أشخاص بعد؛ أضفهم من قسم الأعضاء أولًا.</p>'}`);
}
function minutesHTML(){
 const list=db.minutes.slice().sort((a,b)=>String(b.date||'').localeCompare(String(a.date||'')));
 return `<h2>محاضر الجلسات (${db.minutes.length})</h2>
 <button class="primary" id="addMinuteBtn">إضافة محضر جلسة</button>
 ${list.map(m=>`<div class="card"><div class="row"><b>${esc(m.title)}</b><span class="sub">${fmtDate(m.date)}</span></div>
 ${m.attendees?`<div class="sub">الحاضرون: ${esc(m.attendees)}</div>`:''}
 ${m.decisions?`<p><b>القرارات:</b><br>${esc(m.decisions).replace(/\n/g,'<br>')}</p>`:''}
 ${m.text?`<p>${esc(m.text).replace(/\n/g,'<br>')}</p>`:''}
 ${itemActions('minutes',m.id)}</div>`).join('')||'<p class="empty">لا محاضر بعد.</p>'}`;
}
function minuteFormHTML(id){
 const m=id?db.minutes.find(x=>x.id===id):null;
 if(id&&!m)return `${backBtn()}<p class="empty">هذا المحضر لم يعد موجودًا.</p>`;
 const x=m||{};
 return formShell(m?'تعديل محضر جلسة':'إضافة محضر جلسة',`
 ${fieldHTML('عنوان الجلسة','f_title',x.title,'maxlength="120"')}
 <label>التاريخ<input id="f_date" type="date" value="${esc(x.date||'')}"></label>
 ${areaHTML('الحاضرون','f_attendees',x.attendees)}
 ${areaHTML('القرارات','f_decisions',x.decisions)}
 ${areaHTML('نص المحضر','f_text',x.text)}`);
}
function lettersHTML(){
 const list=db.letters.slice().sort((a,b)=>String(b.date||'').localeCompare(String(a.date||'')));
 return `<h2>الكتب والمراسلات (${db.letters.length})</h2>
 <button class="primary" id="addLetterBtn">إضافة كتاب / مراسلة</button>
 ${list.map(l=>`<div class="card"><div class="row"><b>${esc(l.subject||'بلا موضوع')}</b><span class="badge ${l.direction==='صادر'?'gold':'gold'}">${esc(l.direction||'')}</span></div>
 <div class="sub">الرقم: ${esc(l.number||'—')} · التاريخ: ${fmtDate(l.date)}${l.party?' · الجهة: '+esc(l.party):''}</div>
 ${l.text?`<p>${esc(l.text).replace(/\n/g,'<br>')}</p>`:''}
 ${l.notes?`<p class="note">${esc(l.notes)}</p>`:''}
 ${itemActions('letters',l.id)}</div>`).join('')||'<p class="empty">لا كتب ولا مراسلات بعد.</p>'}`;
}
function letterFormHTML(id){
 const l=id?db.letters.find(x=>x.id===id):null;
 if(id&&!l)return `${backBtn()}<p class="empty">هذا الكتاب لم يعد موجودًا.</p>`;
 const x=l||{};
 return formShell(l?'تعديل كتاب / مراسلة':'إضافة كتاب / مراسلة',`
 ${fieldHTML('الرقم','f_number',x.number,'maxlength="40"')}
 <label>التاريخ<input id="f_date" type="date" value="${esc(x.date||'')}"></label>
 ${selectHTML('صادر / وارد','f_direction',['صادر','وارد'],x.direction||'صادر')}
 ${fieldHTML('الجهة','f_party',x.party,'maxlength="120"')}
 ${fieldHTML('الموضوع','f_subject',x.subject,'maxlength="160"')}
 ${areaHTML('النص','f_text',x.text)}
 ${areaHTML('ملاحظات','f_notes',x.notes)}`);
}

const WEEK_DAYS=['الأحد','الاثنين','الثلاثاء','الأربعاء','الخميس','الجمعة','السبت'];
function eventsHTML(){
 const list=db.events.slice().sort((a,b)=>String(a.date||'').localeCompare(String(b.date||'')));
 const weekly=db.weekly.slice().sort((a,b)=>(WEEK_DAYS.indexOf(a.day)-WEEK_DAYS.indexOf(b.day))||String(a.time||'').localeCompare(String(b.time||'')));
 return `<h2>المناسبات (${db.events.length})</h2>
 <button class="primary" id="addEventBtn">إضافة مناسبة</button>
 ${list.map(e=>`<div class="card"><div class="row"><b>${esc(e.title)}</b><span class="sub">${fmtDate(e.date)}${e.time?' · '+esc(e.time):''}</span></div>
 ${e.place?`<div class="sub">المكان: ${esc(e.place)}</div>`:''}
 ${e.description?`<p>${esc(e.description)}</p>`:''}
 ${itemActions('events',e.id)}</div>`).join('')||'<p class="empty">لا مناسبات بعد.</p>'}
 <h2>البرنامج الأسبوعي</h2>
 <button class="primary" id="addWeeklyBtn">إضافة موعد أسبوعي</button>
 ${weekly.length?`<div class="card tableWrap"><table class="dataTable"><thead><tr><th>اليوم</th><th>الوقت</th><th>الاجتماع / النشاط</th><th>المسؤول</th><th>المكان</th><th></th></tr></thead><tbody>
 ${weekly.map(w=>`<tr><td>${esc(w.day)}</td><td>${esc(w.time||'—')}</td><td>${esc(w.title)}</td><td>${esc(w.responsible||'—')}</td><td>${esc(w.place||'—')}</td><td>${itemActions('weekly',w.id)}</td></tr>`).join('')}
 </tbody></table></div>`:'<p class="empty">لا برنامج أسبوعي بعد.</p>'}`;
}
function eventFormHTML(id){
 const e=id?db.events.find(x=>x.id===id):null;
 if(id&&!e)return `${backBtn()}<p class="empty">هذه المناسبة لم تعد موجودة.</p>`;
 const x=e||{};
 return formShell(e?'تعديل مناسبة':'إضافة مناسبة',`
 ${fieldHTML('عنوان المناسبة','f_title',x.title,'maxlength="120"')}
 <label>التاريخ<input id="f_date" type="date" value="${esc(x.date||'')}"></label>
 ${fieldHTML('الوقت','f_time',x.time,'maxlength="40" placeholder="مثال: 6 مساءً"')}
 ${fieldHTML('المكان','f_place',x.place,'maxlength="120"')}
 ${areaHTML('الوصف','f_description',x.description)}`);
}
function weeklyFormHTML(id){
 const w=id?db.weekly.find(x=>x.id===id):null;
 if(id&&!w)return `${backBtn()}<p class="empty">هذا الموعد لم يعد موجودًا.</p>`;
 const x=w||{};
 return formShell(w?'تعديل موعد أسبوعي':'إضافة موعد أسبوعي',`
 ${selectHTML('اليوم','f_day',WEEK_DAYS,x.day||'الأحد')}
 ${fieldHTML('الوقت','f_time',x.time,'maxlength="40" placeholder="مثال: 10 صباحًا"')}
 ${fieldHTML('الاجتماع / النشاط','f_title',x.title,'maxlength="120"')}
 ${fieldHTML('المسؤول','f_responsible',x.responsible,'maxlength="80"')}
 ${fieldHTML('المكان','f_place',x.place,'maxlength="120"')}`);
}
function bibleHTML(){
 return `<h2>الكتاب المقدس</h2>${verseCardHTML()}
 <h3>الدراسات (${db.studies.length})</h3>
 <button class="primary" id="addStudyBtn">إضافة دراسة</button>
 ${db.studies.map(s=>`<div class="card"><b>${esc(s.title)}</b>${s.reference?`<div class="sub">${esc(s.reference)}</div>`:''}${s.text?`<p>${esc(s.text).replace(/\n/g,'<br>')}</p>`:''}${itemActions('studies',s.id)}</div>`).join('')||'<p class="empty">لا دراسات بعد.</p>'}
 <h3>خطة القراءة (${db.readingPlan.filter(r=>r.done).length}/${db.readingPlan.length})</h3>
 <button class="primary" id="addReadingBtn">إضافة يوم قراءة</button>
 ${db.readingPlan.slice().sort((a,b)=>String(a.date||'').localeCompare(String(b.date||''))).map(r=>`<div class="card"><label class="check"><input type="checkbox" data-reading-done="${esc(r.id)}" ${r.done?'checked':''}> <span class="${r.done?'doneText':''}"><b>${esc(r.reference)}</b>${r.date?' · '+fmtDate(r.date):''}${r.note?' · '+esc(r.note):''}</span></label>${itemActions('readingPlan',r.id)}</div>`).join('')||'<p class="empty">لا خطة قراءة بعد.</p>'}
 <h3>آيات محفوظة (${db.verses.length})</h3>
 <button class="primary" id="addVerseBtn">إضافة آية</button>
 ${db.verses.map(v=>`<div class="card verseCard"><div class="verseText">«${esc(v.text)}»</div><div class="verseRef">${esc(v.reference)}</div>
 <button class="small" data-share-verse="${esc(v.id)}">مشاركة الآية</button>${itemActions('verses',v.id)}</div>`).join('')||'<p class="empty">لا آيات محفوظة بعد.</p>'}`;
}
function studyFormHTML(id){
 const s=id?db.studies.find(x=>x.id===id):null;
 if(id&&!s)return `${backBtn()}<p class="empty">هذه الدراسة لم تعد موجودة.</p>`;
 const x=s||{};
 return formShell(s?'تعديل دراسة':'إضافة دراسة',`
 ${fieldHTML('عنوان الدراسة','f_title',x.title,'maxlength="120"')}
 ${fieldHTML('الشاهد الكتابي','f_reference',x.reference,'maxlength="80" placeholder="مثال: يوحنا 1: 9-12"')}
 ${areaHTML('نص الدراسة','f_text',x.text)}`);
}
function readingFormHTML(id){
 const r=id?db.readingPlan.find(x=>x.id===id):null;
 if(id&&!r)return `${backBtn()}<p class="empty">هذا اليوم لم يعد موجودًا.</p>`;
 const x=r||{};
 return formShell(r?'تعديل يوم قراءة':'إضافة يوم قراءة',`
 <label>التاريخ<input id="f_date" type="date" value="${esc(x.date||'')}"></label>
 ${fieldHTML('القراءة','f_reference',x.reference,'maxlength="120" placeholder="مثال: مزمور 23"')}
 ${fieldHTML('ملاحظة','f_note',x.note,'maxlength="160"')}
 <label class="check"><input type="checkbox" id="f_done" ${x.done?'checked':''}> تمت القراءة</label>`);
}
function verseFormHTML(id){
 const v=id?db.verses.find(x=>x.id===id):null;
 if(id&&!v)return `${backBtn()}<p class="empty">هذه الآية لم تعد موجودة.</p>`;
 const x=v||{};
 return formShell(v?'تعديل آية':'إضافة آية',`
 ${areaHTML('نص الآية (فاندايك)','f_text',x.text)}
 ${fieldHTML('الشاهد','f_reference',x.reference,'maxlength="80" placeholder="مثال: مزمور 23: 1"')}`);
}
function prayersHTML(){
 const list=db.prayers.slice().sort((a,b)=>(a.answered-b.answered)||String(b.date||'').localeCompare(String(a.date||'')));
 return `<h2>طلبات الصلاة (${db.prayers.length})</h2>
 <p class="note">بانتظار الاستجابة: ${db.prayers.filter(p=>!p.answered).length} · استُجيبت: ${db.prayers.filter(p=>p.answered).length}</p>
 <button class="primary" id="addPrayerBtn">إضافة طلب صلاة</button>
 ${list.map(p=>`<div class="card"><div class="row"><b>${esc(p.name)}</b><span class="badge ${p.answered?'gold':'gold'}">${p.answered?'استُجيب ✓':'بانتظار الاستجابة'}</span></div>
 <p>${esc(p.request).replace(/\n/g,'<br>')}</p>
 ${p.date?`<div class="sub">${fmtDate(p.date)}</div>`:''}
 <div class="row"><button class="small" data-prayer-toggle="${esc(p.id)}">${p.answered?'إرجاعه بانتظار الاستجابة':'تعليمه مستجابًا ✓'}</button></div>
 ${itemActions('prayers',p.id)}</div>`).join('')||'<p class="empty">لا طلبات صلاة بعد.</p>'}`;
}
function prayerFormHTML(id){
 const p=id?db.prayers.find(x=>x.id===id):null;
 if(id&&!p)return `${backBtn()}<p class="empty">هذا الطلب لم يعد موجودًا.</p>`;
 const x=p||{};
 return formShell(p?'تعديل طلب صلاة':'إضافة طلب صلاة',`
 ${fieldHTML('الاسم','f_name',x.name,'maxlength="80"')}
 ${areaHTML('طلب الصلاة','f_request',x.request)}
 <label>التاريخ<input id="f_date" type="date" value="${esc(x.date||new Date().toISOString().slice(0,10))}"></label>
 <label class="check"><input type="checkbox" id="f_answered" ${x.answered?'checked':''}> استُجيب</label>`);
}
function notificationsHTML(){
 const list=db.notifications.slice().sort((a,b)=>String(b.at||'').localeCompare(String(a.at||'')));
 return `<h2>الإشعارات (${db.notifications.length})</h2>
 <p class="note">الإشعار الجديد يُرسل فوريًا عبر الوسيط الخادمي إلى أجهزة أمين السر المفعّلة، ونتيجة الإرسال (المستلمون أو سبب الفشل) تظهر في الشريط أعلى التطبيق وفي الإعدادات.</p>
 <button class="primary" id="addNotificationBtn">إضافة إشعار / إعلان</button>
 ${list.map(n=>`<div class="card"><div class="row"><b>${esc(n.title)}</b><span class="sub">${fmtDateTime(n.at)}</span></div>
 ${n.text?`<p>${esc(n.text).replace(/\n/g,'<br>')}</p>`:''}
 ${itemActions('notifications',n.id)}</div>`).join('')||'<p class="empty">لا إشعارات بعد.</p>'}`;
}
function notificationFormHTML(id){
 const n=id?db.notifications.find(x=>x.id===id):null;
 if(id&&!n)return `${backBtn()}<p class="empty">هذا الإشعار لم يعد موجودًا.</p>`;
 const x=n||{};
 return formShell(n?'تعديل إشعار':'إضافة إشعار / إعلان',`
 ${fieldHTML('العنوان','f_title',x.title,'maxlength="120"')}
 ${areaHTML('النص','f_text',x.text)}`);
}
function settingsHTML(){
 const m=me();
 const standalone=window.matchMedia&&window.matchMedia('(display-mode: standalone)').matches;
 return `<h2>الإعدادات والتسليم</h2>
 <div class="card"><b>${esc(m.name)}</b><div class="sub">الصفة: أمين السر · رقم التعريف: ${esc(m.code)}</div>
 <div class="sub">الكنيسة / الفعالية: ${esc(churchName())}${churchPlace()?' — '+esc(churchPlace()):''}</div>
 <div class="sub">رابط كنيستك الخاص: <span dir="ltr">${esc(currentChurchLink())}</span></div>
 <p class="note">اسم الكنيسة أو الفعالية حدده الأخ صموئيل سمعان عند تفعيلها، ولا يُغيَّر من هنا. لطلب تعديله أو تطبيق لكنيسة أخرى تواصل معه من قسم «تواصل معنا».</p></div>
 ${appUpdatePanelHTML()}
 <div class="card"><h3>تنزيل التطبيق</h3>
 <p class="note">التنزيل محمي ولا يعمل إلا بعد تسجيل الدخول، برابط موقّع ينتهي بعد دقائق. أحدث إصدار يثبت فوق القديم بلا فقدان بيانات ويحل محل ما قبله تمامًا.</p>
 <button class="primary" id="downloadAppBtn">تنزيل أحدث إصدار</button></div>
 ${pushSettingsHTML()}
 <div class="card"><h3>التصدير والتسليم</h3>
 <button class="primary" id="exportMembersPdfBtn">تصدير الأعضاء PDF</button>
 <button class="primary" id="exportServicesPdfBtn">تصدير الخدمات PDF</button>
 <button class="small" id="exportJsonBtn">تنزيل نسخة احتياطية من بيانات الكنيسة (JSON)</button>
 <p class="note">النسخة الاحتياطية لتسليم البيانات وحفظها عند الحاجة.</p></div>
 ${themeHTML()}
 <div class="card"><h3>تغيير اسم أمين السر</h3>
 <label>الاسم الجديد<input id="newSecretaryName" maxlength="60" value="${esc(m.name)}"></label>
 <p class="err" id="nameErr" role="alert"></p>
 <button class="primary" id="changeNameBtn">تغيير الاسم</button>
 <p class="note">بعد التغيير يظهر الاسم الجديد، ودخولك يبقى برقم تعريفك ورمزك فقط.</p></div>
 <div class="card"><h3>تغيير الرمز</h3>
 <label>الرمز الحالي<input id="curPin" type="password" maxlength="64" autocomplete="off"></label>
 <label>الرمز الجديد<input id="newPin" type="password" maxlength="64" autocomplete="off"></label>
 <p class="err" id="pinErr" role="alert"></p><p class="note" id="pinOk" role="status" style="font-weight:700"></p>
 <button class="primary" id="changePinBtn">تغيير الرمز</button></div>
 ${standalone?'<p class="note">التطبيق مثبّت على هذا الجهاز.</p>':`<button class="primary" id="installBtn">تثبيت التطبيق على الشاشة الرئيسية</button><p class="note" id="installNote"></p>`}
 <button class="danger" id="logoutBtn">تسجيل خروج</button>`;
}
/* ---------- تصدير PDF (حفظ كـ PDF من الطباعة) ---------- */
function pdfShell(title,body){
 return `<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>${esc(title)} — ${esc(churchName())}</title>
 <style>body{font-family:system-ui,Tahoma,sans-serif;color:#16233a;margin:32px}h1{text-align:center}table{width:100%;border-collapse:collapse}th,td{border:1px solid #999;padding:10px;text-align:right;vertical-align:top}th{background:#0b2440;color:#fff}.sub{text-align:center;color:#555}</style></head>
 <body><h1>أمانة السر</h1><p class="sub">${esc(churchName())}${churchPlace()?' — '+esc(churchPlace()):''}</p>
 <p class="sub">أمين السر: ${esc(me()?me().name:'')} · ${versionStamp()}</p>
 <h2>${esc(title)}</h2>${body}
 <p class="sub">طلب التطبيق يتم من الأخ صموئيل سمعان${founderPhone?' — '+esc(founderPhone):''}</p></body></html>`;
}
function membersPdfHTML(){
 const rows=db.members.slice().sort((a,b)=>String(a.name).localeCompare(String(b.name),'ar')).map(m=>`<tr><td>${esc(m.name)}</td><td>${esc(m.category)}</td><td dir="ltr">${esc(m.phone||'—')}</td><td>${esc(m.email||'—')}</td><td>${esc(m.address||'—')}</td><td>${esc(ageOf(m)||'—')}</td><td>${esc(m.marital||'—')}</td><td>${esc(m.memberServices||'—')}</td></tr>`).join('');
 return pdfShell('الأعضاء',`<table><thead><tr><th>الاسم الكامل</th><th>الفئة</th><th>الهاتف</th><th>البريد</th><th>السكن</th><th>العمر</th><th>الحالة الاجتماعية</th><th>خدمات العضو</th></tr></thead><tbody>${rows||'<tr><td colspan="8">لا أعضاء بعد.</td></tr>'}</tbody></table>`);
}
function servicesPdfHTML(){
 const rows=db.services.map(s=>`<tr><td>${esc(s.name)}</td><td>${esc(s.type||'—')}</td><td>${esc(s.responsible||'—')}</td><td>${esc(s.when||'—')}</td><td>${esc(s.description||'—')}</td><td>${(s.memberIds||[]).map(memberName).filter(Boolean).map(esc).join('، ')||'—'}</td></tr>`).join('');
 return pdfShell('الخدمات',`<table><thead><tr><th>الخدمة</th><th>النوع</th><th>المسؤول</th><th>الموعد</th><th>الوصف</th><th>الأعضاء</th></tr></thead><tbody>${rows||'<tr><td colspan="6">لا خدمات بعد.</td></tr>'}</tbody></table>`);
}
function exportPDF(html,label){
 const w=window.open('','_blank');
 if(!w){toast('حجب المتصفح نافذة التصدير. اسمح بالنوافذ المنبثقة لهذا الموقع وحاول مجددًا.','err');return}
 w.document.open();w.document.write(html);w.document.close();
 w.focus();setTimeout(()=>{try{w.print()}catch(e){}},400);
 toast('فُتحت صفحة '+label+'؛ اختر «حفظ كـ PDF» من الطباعة.');
}
async function shareVerseText(text,ref){
 const full='«'+text+'» ('+ref+')';
 if(navigator.share){try{await navigator.share({title:'آية من الكتاب المقدس',text:full});return}catch(e){if(e&&e.name==='AbortError')return}}
 await copyText(full,'نُسخت الآية، الصقها وشاركها.');
}

/* ---------- ربط الأقسام وحفظ النماذج ---------- */
const FORM_DEFS={
 membersForm:{col:'members',required:[['name','الاسم الكامل']],fields:['name','category','phone','email','address','birthDate','age','marital','children','health','studies','baptized','evangelical','memberServices','extra','notes'],ok:'تم حفظ الشخص.'},
 servicesForm:{col:'services',required:[['name','اسم الخدمة']],fields:['name','type','responsible','when','description'],members:true,ok:'تم حفظ الخدمة.'},
 minutesForm:{col:'minutes',required:[['title','عنوان الجلسة']],fields:['title','date','attendees','decisions','text'],ok:'تم حفظ محضر الجلسة.'},
 lettersForm:{col:'letters',required:[['subject','الموضوع']],fields:['number','date','direction','party','subject','text','notes'],ok:'تم حفظ الكتاب.'},
 eventsForm:{col:'events',required:[['title','عنوان المناسبة']],fields:['title','date','time','place','description'],ok:'تم حفظ المناسبة.'},
 weeklyForm:{col:'weekly',required:[['title','الاجتماع / النشاط']],fields:['day','time','title','responsible','place'],ok:'تم حفظ الموعد الأسبوعي.'},
 studiesForm:{col:'studies',required:[['title','عنوان الدراسة']],fields:['title','reference','text'],ok:'تم حفظ الدراسة.'},
 readingForm:{col:'readingPlan',required:[['reference','القراءة']],fields:['date','reference','note'],checks:['done'],ok:'تم حفظ يوم القراءة.'},
 versesForm:{col:'verses',required:[['text','نص الآية'],['reference','الشاهد']],fields:['text','reference'],ok:'تم حفظ الآية.'},
 prayersForm:{col:'prayers',required:[['name','الاسم'],['request','طلب الصلاة']],fields:['name','request','date'],checks:['answered'],ok:'تم حفظ طلب الصلاة.'},
 notificationsForm:{col:'notifications',required:[['title','العنوان']],fields:['title','text'],stampAt:true,ok:'تم حفظ الإشعار.'}
};
const COL_SCREEN={members:'members',services:'services',minutes:'minutes',letters:'letters',events:'events',weekly:'events',studies:'bible',readingPlan:'bible',verses:'bible',prayers:'prayers',notifications:'notifications'};
function bind(cur){
 const b=document.getElementById('backBtn');if(b)b.onclick=back;
 const bb=document.getElementById('backBtnBottom');if(bb)bb.onclick=back;
 const gs=document.getElementById('globalSearch');
 if(gs)gs.oninput=()=>{globalSearchQ=gs.value;render(true);const g2=document.getElementById('globalSearch');if(g2){g2.focus();try{g2.setSelectionRange(g2.value.length,g2.value.length)}catch(e){}}};
 document.querySelectorAll('[data-search-goto]').forEach(el=>el.onclick=()=>{
  const[col,id]=el.dataset.searchGoto.split(':');
  nav(col+'Form',{id:id});
 });
 document.querySelectorAll('[data-goto]').forEach(el=>el.onclick=()=>goTab(el.dataset.goto));
 const shareVerse=document.getElementById('shareVerseBtn');
 if(shareVerse)shareVerse.onclick=()=>{const v=verseOfDay();shareVerseText(v.text,v.ref)};
 document.querySelectorAll('[data-share-verse]').forEach(el=>el.onclick=()=>{
  const v=db.verses.find(x=>x.id===el.dataset.shareVerse);
  if(v)shareVerseText(v.text,v.reference);
 });
 const adds={addMemberBtn:'membersForm',addServiceBtn:'servicesForm',addMinuteBtn:'minutesForm',addLetterBtn:'lettersForm',addEventBtn:'eventsForm',addWeeklyBtn:'weeklyForm',addStudyBtn:'studiesForm',addReadingBtn:'readingForm',addVerseBtn:'versesForm',addPrayerBtn:'prayersForm',addNotificationBtn:'notificationsForm'};
 Object.keys(adds).forEach(id=>{const el=document.getElementById(id);if(el)el.onclick=()=>nav(adds[id],{})});
 document.querySelectorAll('[data-edit-item]').forEach(el=>el.onclick=()=>{
  const[col,id]=el.dataset.editItem.split(':');
  nav(col+'Form',{id:id});
 });
 document.querySelectorAll('[data-del-item]').forEach(el=>el.onclick=()=>guard('del'+el.dataset.delItem,el,async()=>{
  const[col,id]=el.dataset.delItem.split(':');
  if(!confirm('حذف هذا العنصر نهائيًا؟'))return;
  await syncFromRemote();
  db[col]=db[col].filter(x=>x.id!==id);
  db.deleted[col].push({id:id,at:nowISO()});
  if(col==='members')db.services.forEach(s=>{if((s.memberIds||[]).includes(id)){s.memberIds=s.memberIds.filter(x=>x!==id);s._u=nowISO()}});
  await saveAndReport(el,'تم الحذف.');render();
 }));
 const search=document.getElementById('memberSearch');
 if(search)search.oninput=()=>{memberFilter.q=search.value;render(true);const s2=document.getElementById('memberSearch');if(s2){s2.focus();try{s2.setSelectionRange(s2.value.length,s2.value.length)}catch(e){}}};
 const catFilter=document.getElementById('memberCategoryFilter');
 if(catFilter)catFilter.onchange=()=>{memberFilter.category=catFilter.value;render(true)};
 document.querySelectorAll('[data-member-cat]').forEach(el=>el.onclick=()=>{memberFilter.category=el.dataset.memberCat;render(true)});
 document.querySelectorAll('[data-reading-done]').forEach(el=>el.onchange=()=>guard('reading'+el.dataset.readingDone,null,async()=>{
  await syncFromRemote();
  const r=db.readingPlan.find(x=>x.id===el.dataset.readingDone);
  if(!r){render();return}
  r.done=el.checked;r._u=nowISO();
  await saveAndReport(null,r.done?'أحسنت، تمت قراءة '+r.reference+'.':'أُلغي تعليم القراءة.');render(true);
 }));
 document.querySelectorAll('[data-prayer-toggle]').forEach(el=>el.onclick=()=>guard('prayer'+el.dataset.prayerToggle,el,async()=>{
  await syncFromRemote();
  const p=db.prayers.find(x=>x.id===el.dataset.prayerToggle);
  if(!p){render();return}
  p.answered=!p.answered;p._u=nowISO();
  await saveAndReport(el,p.answered?'نشكر الرب، عُلّم الطلب مستجابًا ✓':'أُرجع الطلب بانتظار الاستجابة.');render(true);
 }));
 const expM=document.getElementById('exportMembersPdfBtn');
 if(expM)expM.onclick=()=>exportPDF(membersPdfHTML(),'الأعضاء');
 const expS=document.getElementById('exportServicesPdfBtn');
 if(expS)expS.onclick=()=>exportPDF(servicesPdfHTML(),'الخدمات');
 const expJ=document.getElementById('exportJsonBtn');
 if(expJ)expJ.onclick=()=>{
  const data=sanitizeForSync(db);
  const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download='amanat-alsirr-'+(churchCtx?churchCtx.linkSlug:'church')+'.json';
  document.body.appendChild(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(a.href),2000);
  toast('نُزّلت النسخة الاحتياطية من بيانات الكنيسة.');
 };
 const def=FORM_DEFS[cur.screen];
 const saveBtn=document.getElementById('saveFormBtn');
 if(def&&saveBtn)saveBtn.onclick=()=>guard('saveForm',saveBtn,async()=>{
  const vals={};
  def.fields.forEach(f=>{const el=document.getElementById('f_'+f);vals[f]=el?el.value.trim():''});
  (def.checks||[]).forEach(f=>{const el=document.getElementById('f_'+f);vals[f]=!!(el&&el.checked)});
  if(def.members)vals.memberIds=Array.from(document.querySelectorAll('.svcMember:checked')).map(c=>c.value);
  const err=document.getElementById('formErr');
  for(const[field,label]of def.required){
   if(!vals[field]){if(err)err.textContent='املأ حقل «'+label+'» أولًا.';toast('املأ حقل «'+label+'» أولًا.','err');return}
  }
  await syncFromRemote();
  const now=nowISO();
  let pushReq=null;
  if(cur.id){
   const item=db[def.col].find(x=>x.id===cur.id);
   if(!item){toast('هذا العنصر لم يعد موجودًا.','err');back();return}
   Object.assign(item,vals,{_u:now});
   if(def.stampAt&&!item.at)item.at=now;
  }else{
   const item=Object.assign({id:uid(),_u:now},vals);
   if(def.stampAt)item.at=now;
   db[def.col].push(item);
   // إشعار جديد: طلب إشعار فوري متزامن يُحفظ معه ويُرسل عبر الوسيط بعد الحفظ
   if(def.col==='notifications')pushReq=queuePushRequest('notification',item.id,(item.title+(item.text?': '+item.text:'')).slice(0,300),me()?me().code:'','لأجهزة أمين السر');
  }
  const savedOk=await saveAndReport(saveBtn,def.ok);
  stack=[{screen:COL_SCREEN[def.col]}];render();
  if(pushReq){
   if(savedOk)await deliverPushRequest(pushReq,'لأجهزة أمين السر');
   else{recordPushResult(false,'حُفظ الإشعار على الجهاز، لكن تعذّر إرساله فوريًا الآن لأن المزامنة لم تكتمل؛ الطلب منتظر وسيُرسل عند عودة الاتصال.');toast(lastPushResult.text,'warn');render(true)}
  }
 });
 bindTheme();
 const changeName=document.getElementById('changeNameBtn');
 if(changeName)changeName.onclick=()=>guard('changeName',changeName,async()=>{
  credentialChangeInProgress=true;
  try{await changeSecretaryName(changeName)}finally{credentialChangeInProgress=false}
 });
 async function changeSecretaryName(changeName){
  const next=document.getElementById('newSecretaryName').value.trim();
  const err=document.getElementById('nameErr');
  if(!next){err.textContent='اكتب الاسم الجديد أولًا.';return}
  try{
   await apiClient.changeName(sessionToken,next);
   sessionAccount.name=next;saveSession();
   if(churchCtx){churchCtx.recipientName=next;try{localStorage.setItem(CTX_KEY,JSON.stringify(churchCtx))}catch(e){}}
   if(linkChurch)linkChurch.recipientName=next;
   toast('تم تغيير اسم أمين السر إلى «'+next+'». تدخل به من الآن.');
   render(true);
  }catch(e){err.textContent=gatewayReasonText(e)}
 }
 const changePin=document.getElementById('changePinBtn');
 if(changePin)changePin.onclick=()=>guard('changePin',changePin,async()=>{
  credentialChangeInProgress=true;
  try{await changeSecretaryPin(changePin)}finally{credentialChangeInProgress=false}
 });
 async function changeSecretaryPin(changePin){
  const curPin=document.getElementById('curPin').value,newPin=document.getElementById('newPin').value;
  const err=document.getElementById('pinErr');
  const weak=AmanatCore.validatePin(newPin);
  if(weak){err.textContent=weak;return}
  try{
   await apiClient.changePin(sessionToken,curPin,newPin);
   document.getElementById('curPin').value='';document.getElementById('newPin').value='';
   err.textContent='';const ok=document.getElementById('pinOk');if(ok)ok.textContent='✅ تم تغيير الرمز بنجاح';
   toast('تم تغيير الرمز بنجاح');
  }catch(e){err.textContent=gatewayReasonText(e)}
 }
 const downloadApp=document.getElementById('downloadAppBtn');
 if(downloadApp)downloadApp.onclick=()=>guard('downloadApp',downloadApp,()=>downloadLatestApp(),'جارٍ تجهيز التنزيل…');
 const inst=document.getElementById('installBtn');
 if(inst)inst.onclick=async()=>{
  if(installPrompt){installPrompt.prompt();await installPrompt.userChoice;installPrompt=null;render(true)}
  else document.getElementById('installNote').textContent='من قائمة المتصفح اختر «تثبيت التطبيق» أو «إضافة إلى الشاشة الرئيسية».';
 };
 const out=document.getElementById('logoutBtn');
 if(out)out.onclick=()=>guard('logout',out,async()=>{
  await unlinkPush();
  await serverLogout(); // الخروج الصريح يلغي الجلسة على الخادم فورًا
  lastInvite=null;
  authGate=null;authError='';stack=[{screen:'home',scrollY:0}];
  closeChurch();render();
  toast('تم تسجيل الخروج.');
 },'جارٍ الخروج…');
}
/* ---------- بدء التشغيل ---------- */
document.addEventListener('visibilitychange',()=>{if(!document.hidden)syncFromRemote().then(()=>processPendingPushRequests(false))});
window.addEventListener('online',()=>{syncFromRemote().then(()=>processPendingPushRequests(false))});
async function restoreSession(){
 const saved=sessionStore.load();
 if(!saved)return false;
 sessionToken=saved.sessionToken;
 sessionAccount=saved.account;
 try{
  const res=await apiClient.whoami(sessionToken);
  sessionAccount={code:res.account.code||res.account.id,name:res.account.displayName||res.account.name,role:res.account.role,churchId:res.account.churchId||null};
  saveSession();
  if(sessionAccount.role==='founder'){
   founderSession=true;
   await loadRegistry();
   render();
   return true;
  }
  founderSession=false;
  const pulled=await pullRemote();
  if(pulled.ok)await openChurch(pulled.meta||res.meta,pulled.data,pulled.revision);
  else if(res.meta)await openChurch(res.meta,null,undefined);
  render();
  tagPushSubscription();processPendingPushRequests(false);
  return true;
 }catch(e){
  if(e.network){
   // دون اتصال: الجلسة والبيانات المحلية تبقى حتى الخروج الصريح،
   // والمزامنة والتحقق عند عودة الاتصال
   if(sessionAccount.role==='founder'){founderSession=true;render();return true}
   if(churchCtx){
    linkChurch={id:churchCtx.churchId,linkSlug:churchCtx.linkSlug,churchName:churchCtx.churchName,city:churchCtx.city,country:churchCtx.country,recipientName:churchCtx.recipientName,active:true};
    ROW_ID='amanat-church-'+churchCtx.churchId;
    applyChurchIdentity(linkChurch);
   }
   render();
   toast('لا اتصال الآن؛ بياناتك المحلية ظاهرة وستتم المزامنة عند عودة الاتصال.','warn');
   return true;
  }
  clearSessionLocal();
  closeChurch();
  render();
  return false;
 }
}
async function handleSetupLink(){
 const m=/#setup=([A-Za-z0-9_-]+)/.exec(location.hash||'');
 if(!m)return false;
 const token=m[1];
 try{history.replaceState(null,'',location.pathname+location.search)}catch(e){}
 try{
  const info=await apiClient.setupInfo(token);
  setupInfo={token:token,displayName:info.displayName,accountId:info.accountId,role:info.role,church:info.church||info.meta||null};
  authGate='setup';authError='';
  render();
  return true;
 }catch(e){
  authGate=null;authError='';
  render();
  toast(gatewayReasonText(e),'err');
  return true;
 }
}
render();
initAppUpdate(); // فحص تحديثات عند الفتح
if(churchCtx&&churchCtx.churchName)applyChurchIdentity(churchCtx);
resolveLinkChurch();
render(true);
handleSetupLink().then(done=>{if(!done)restoreSession()});
initOneSignalWithRetry(2).then(async OS=>{if(OS){refreshPushState(OS);if(pushState==='subscribed'&&me())await tagPushSubscription()}render(true)});
// لا قراءة لبيانات كنيسة ولا لقائمة المؤسس قبل الدخول؛ الجلسة المحفوظة
// تُتحقق خادميًا عند الفتح، وتبقى حتى تسجيل الخروج الصريح.
setInterval(()=>{
 if(pushState!=='subscribed'&&'Notification' in window&&pushSupported()){const p=Notification.permission;if(p!==pushState){pushState=p;render(true)}}
 const cur=stack[stack.length-1];
 if(me()&&!FORM_DEFS[cur.screen]&&cur.screen!=='search')syncFromRemote().then(()=>processPendingPushRequests(false));
 if(pushState==='subscribed'&&me())tagPushSubscription();
},15000);
