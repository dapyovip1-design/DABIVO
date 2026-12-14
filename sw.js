const CACHE_NAME='dabivo-shell-v12';
const APP_SHELL=['./','./index.html','./manifest.webmanifest','./dabivo-logo.svg'];

self.addEventListener('install',event=>{
 event.waitUntil((async()=>{
  const cache=await caches.open(CACHE_NAME);
  await cache.addAll(APP_SHELL);
  await self.skipWaiting();
 })());
});

self.addEventListener('activate',event=>{
 event.waitUntil((async()=>{
  const keys=await caches.keys();
  await Promise.all(keys.filter(key=>key!==CACHE_NAME).map(key=>caches.delete(key)));
  await self.clients.claim();
 })());
});

self.addEventListener('fetch',event=>{
 const request=event.request;
 const url=new URL(request.url);
 if(request.method!=='GET'||url.origin!==self.location.origin)return;

 event.respondWith((async()=>{
  const cache=await caches.open(CACHE_NAME);
  try{
   // Always ask the live site first; do not reuse the browser's HTTP cache.
   const freshRequest=new Request(request,{cache:'no-store'});
   const response=await fetch(freshRequest);
   if(response&&response.ok&&response.type==='basic'){
    await cache.put(request,response.clone());
   }
   return response;
  }catch(error){
   // Use the saved shell/resources only when the device is offline.
   const saved=await cache.match(request);
   if(saved)return saved;
   if(request.mode==='navigate'){
    return (await cache.match('./index.html'))||Response.error();
   }
   return Response.error();
  }
 })());
});
