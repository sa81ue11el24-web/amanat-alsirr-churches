const C='amanat-secure-v1';
const ASSETS=['.','index.html','styles.css?v=1','config.js?v=1','core.js?v=1','app.js?v=1','manifest.webmanifest','version.json','icons/icon-96.png','icons/icon-144.png','icons/icon-192.png','icons/icon-384.png','icons/icon-512.png','icons/maskable-512.png','icons/apple-touch-icon.png','icons/favicon.ico','icons/favicon-32.png','icons/favicon-16.png'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(ASSETS)).then(()=>self.skipWaiting()))});
self.addEventListener('message',e=>{if(e.data&&e.data.type==='SKIP_WAITING')self.skipWaiting()});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==C).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{
 const url=new URL(e.request.url);
 if(e.request.method!=='GET'||url.origin!==self.location.origin)return;
 if(/OneSignalSDKWorker\.js$|\/sw\.js$/.test(url.pathname))return;
 if(url.pathname.endsWith('version.json'))return; // ملف النسخة دائمًا طازج
 if(e.request.headers.has('range'))return;
 e.respondWith(fetch(e.request).then(res=>{
  if(res.ok){const cl=res.clone();caches.open(C).then(c=>c.put(e.request,cl)).catch(()=>{})}
  return res;
 }).catch(async()=>{
  const cached=await caches.match(e.request,{ignoreSearch:true});
  if(cached)return cached;
  if(e.request.mode==='navigate')return caches.match('index.html');
  return Response.error();
 }));
});
