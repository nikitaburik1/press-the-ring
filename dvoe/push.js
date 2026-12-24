self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()))
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()))
self.addEventListener('push',event=>{
 event.waitUntil(self.registration.showNotification('both',{
  body:'Новое сообщение',tag:'both-message',icon:'./icon.svg',renotify:false
 }))
})
self.addEventListener('notificationclick',event=>{
 event.notification.close()
 event.waitUntil((async()=>{
  const windows=await self.clients.matchAll({type:'window',includeUncontrolled:true})
  const existing=windows.find(c=>c.url.startsWith(self.registration.scope))
  if(existing)return existing.focus()
  return self.clients.openWindow(new URL('index.html?both=10',self.registration.scope).href)
 })())
})
