const API='https://dvoe-relay-j8m3q.crispember64.chatgpt.site'
import * as P from '@wireapp/proteus'
import * as db from 'idb-keyval'
let storage=db.createStore('both-chat-v4','vault')
const get=k=>db.get(k,storage),set=(k,v)=>db.set(k,v,storage),setMany=rows=>db.setMany(rows,storage),del=k=>db.del(k,storage)
const $=id=>document.getElementById(id),enc=new TextEncoder(),dec=new TextDecoder(),sub=crypto.subtle
const {IdentityKeyPair,PreKey,PreKeyBundle}=P.keys,{Session}=P.session
function b64(bytes){const a=new Uint8Array(bytes);if(a.toBase64)return a.toBase64();let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return btoa(s)}
function raw(s){
 if(Uint8Array.fromBase64)return Uint8Array.fromBase64(s).buffer
 const str=atob(s),a=new Uint8Array(str.length)
 for(let i=0;i<str.length;i++)a[i]=str.charCodeAt(i)
 return a.buffer
}
const random=n=>crypto.getRandomValues(new Uint8Array(n))
let token,slot,key,state,identity,profile,peer,session,exclusive,toast,busy=false,active=false
function warn(e){$('error').hidden=false;$('error').textContent=e.message||String(e);clearTimeout(toast);toast=setTimeout(()=>$('error').hidden=true,6000)}
function updateNote(message){
 if(active){warn(message);return}
 $('refreshNote').hidden=false
 $('refreshNote').textContent=message
 $('refresh').scrollIntoView({block:'nearest'})
}
$('refresh').onclick=async e=>{
 e.preventDefault()
 const link=$('refresh')
 if(link.hasAttribute('aria-busy'))return
 if($('enter').disabled){updateNote('Дождись завершения входа и повтори.');return}
 link.setAttribute('aria-busy','true')
 $('enter').disabled=true
 const url=new URL(link.href)
 url.searchParams.set('reload',Date.now())
 try{
  updateNote('Проверяем обновления…')
  const page=await fetch(url,{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(10000)})
  if(!page.ok||!(await page.text()).includes('id="gate"'))throw Error()
  location.replace(url.href)
 }catch{
  link.removeAttribute('aria-busy')
  $('enter').disabled=false
  updateNote('Не удалось обновить. Проверь интернет и нажми ещё раз.')
 }
}
if(new URLSearchParams(location.search).has('reload')){
 updateNote('Приложение обновлено · версия 43')
 history.replaceState(null,'',location.pathname)
}
// The relay token is short-lived. A 401 must not tear down the page, a draft
// or a live capture. Coalesce simultaneous renewals from poll, media and send.
let renewal,renewProof
async function renew(stale){
 if(!active||!stale||!renewProof)throw Error('Войди в чат снова')
 if(stale!==token)return
 if(renewal)return renewal
 renewal=(async()=>{
  const credentials=await open('renew',renewProof)
  if(!active)return
  const result=await api('auth',credentials)
  if(!active||stale!==token)return
  if(result.slot!==slot||!result.token)throw Error('Проверь аккаунт')
  token=result.token
  liveFeed?.abort()
  beatTime=0
 })()
 try{await renewal}finally{renewal=null}
}
function unavailable(){
 return Object.assign(Error('Сервер чата не отвечает. Проверь подключение.'),{offline:true})
}
async function api(path,data={},retry=true){
 const auth=path==='auth',used=auth?'':token
 const timeout=auth?10000:path==='send'&&data.body?.length>1000000?120000:30000
 let r
 try{
  r=await fetch(API+'/'+path,{credentials:'omit',redirect:'error',method:'POST',headers:{'Content-Type':'application/json','X-Duo':used||''},body:JSON.stringify(data),signal:AbortSignal.timeout(timeout)})
 }catch{throw unavailable()}
 if(r.status===401&&!auth&&retry){
  await renew(used)
  if(active)return api(path,data,false)
  throw Error('Вход завершён')
 }
 if(r.status===409){document.activeElement?.blur();updateNote('Доступна новая версия. Нажми «Обновить».');throw Error('Обнови both через профиль или экран входа')}
 if(r.status>=500||r.status===408||r.status===429)throw unavailable()
 if(!r.ok)throw Object.assign(Error('Сервер отклонил запрос'),{status:r.status})
 if(!r.headers.get('content-type')?.includes('application/json'))throw unavailable()
 try{return await r.json()}catch{throw unavailable()}
}
// All mutations of the local session and its encrypted journal share one
// writer. Network waits never hold this lock, and failures cannot stall it.
let writes=Promise.resolve()
function writeLocal(fn){
 const result=writes.then(()=>{if(active)return fn()})
 writes=result.catch(()=>{})
 return result
}
async function seal(id,value){
 const iv=random(12)
 return [id,{iv,c:await sub.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(id)},key,enc.encode(JSON.stringify(value)))}]
}
async function open(id,{iv,c}){return JSON.parse(dec.decode(await sub.decrypt({name:'AES-GCM',iv,additionalData:enc.encode(id)},key,c)))}
async function commit(msg){
 state.session=session?b64(session.serialise()):null
 const rows=[await seal('state',state)]
 if(msg){
  rows.push(await seal('msg'+msg.id,msg))
  if(isOldMedia(msg))rows.push(await seal('summary'+msg.id,{...msg,value:'',lazy:true}))
 }
 try{await setMany(rows)}catch{active=false;alert('Не удалось сохранить данные. Проверьте свободное место.');location.reload();throw Error('Ошибка записи')}
 if(msg)show(msg)
}
function offerAccess(title,hint){
 $('auth').hidden=true
 $('access').hidden=false
 $('accessTitle').textContent=title
 $('accessHint').textContent=hint
 $('copyLink').hidden=false
 $('register').hidden=false
 $('info').hidden=true
}
function form(register){
 $('access').hidden=true
 $('auth').hidden=false
 $('info').hidden=false
 $('extra').hidden=!register
 $('invite').required=register
 $('login').value=profile?.name||''
 $('login').readOnly=!!profile
 $('enter').textContent=register?'Создать аккаунт':'Войти'
 $('password').placeholder=register?'Пароль · минимум 12 символов':'Пароль'
 $('password').autocomplete=register?'new-password':'current-password'
 if(!register)$('info').textContent=profile.pending?'Проверим, завершилась ли регистрация с этим ключом. Код не нужен.':'Ключ сохранён здесь. Для входа нужен только пароль.'
}
$('register').onclick=()=>form(true)
$('copyLink').onclick=async()=>{
 const url=new URL('./index.html',location.href).href
 try{await navigator.clipboard.writeText(url);$('copyLink').textContent='Адрес скопирован'}
 catch{$('address').hidden=false;$('address').value=url;$('address').select()}
}
async function start(){
 if(!sub||!navigator.locks)throw Error('Откройте сайт через HTTPS в обновлённом Safari')
 await P.init()
 await new Promise((ok,fail)=>navigator.locks.request('duo',{ifAvailable:true},async lock=>{
 if(!lock){fail(Error('Закрой другую вкладку чата и обнови страницу'));return}
 exclusive=true;ok();await new Promise(()=>{})
 }).catch(fail))
 // A release never moves or clears a vault. Look for each profile independently.
 const stores=['both-chat-v4','both-first-10','both-second-11','both-local'].map(name=>db.createStore(name,'vault'))
 const candidates=[]
 let unused,retired=false
 for(const store of stores){
  const [p,encrypted]=await db.getMany(['profile','state'],store)
  if(!p&&!encrypted){unused=store;continue}
  if(!p||!encrypted)continue
  if(!p.pending&&((p.slot===1&&(p.generation??0)<10)||(p.slot===2&&(p.generation??0)<11))){
   retired=true;continue
  }
  candidates.push({store,p})
 }
 function choose({store,p}){
  storage=store;profile=p
  if(!p.pending){form(false);return}
  offerAccess('Регистрация не подтверждена','Если регистрация уже прошла, проверь вход по паролю. Если она прервалась, продолжи с тем же приглашением.')
  $('copyLink').hidden=true
  $('register').textContent='Продолжить регистрацию'
  const retry=document.createElement('button')
  retry.textContent='Войти по паролю'
  retry.onclick=()=>form(false)
  $('access').prepend(retry)
 }
 const confirmed=candidates.filter(c=>!c.p.pending)
 const available=confirmed.length?confirmed:candidates
 if(available.length===1){
  const c=available[0]
  if(!c.p.pending){
   const saved=await db.get('quickEntry',c.store)
   if(saved&&saved.bundle===c.p.bundle){
    storage=c.store;profile=c.p
    form(false)
    $('auth').hidden=true;$('info').hidden=true
    $('access').hidden=false
    $('accessTitle').textContent='Входим в both…'
    return login(saved)
   }
  }
  return choose(c)
 }
 if(available.length){
  $('accessTitle').textContent='Выбери аккаунт'
  for(const c of available){
   const btn=document.createElement('button')
   btn.textContent='@'+c.p.name
   btn.onclick=()=>{for(const b of $('access').querySelectorAll('[data-profile]'))b.remove();choose(c)}
   btn.dataset.profile='1'
   $('access').append(btn)
  }
  return
 }
 const installed=navigator.standalone===true||matchMedia('(display-mode: standalone)').matches
 storage=unused
 offerAccess(installed?'Ключ здесь не найден':'Открой both с экрана «Домой»',
 installed?'Проверь, что это та же иконка, через которую ты входил. Если чат был в Safari, открой его там. Не удаляй приложение.':
 'Если вы уже переписывались, закрой эту вкладку и нажми прежнюю иконку both. Там можно обновиться и войти по паролю. Новый код не нужен.')
 $('copyLink').hidden=installed
 $('register').hidden=!unused
 $('register').textContent=retired?'Есть новое приглашение после сброса':'У меня первое приглашение'
 if(!installed&&unused){
  $('register').onclick=()=>{
   $('accessTitle').textContent='Первая регистрация'
   $('accessHint').textContent='В Safari добавь both на экран «Домой» и открой иконку. Если зарегистрироваться в этой вкладке, ключ останется здесь.'
   $('register').textContent='Зарегистрироваться в этой вкладке'
   $('register').onclick=()=>form(true)
  }
 }
 if(!unused)$('accessHint').textContent='Не удалось прочитать сохранённые данные. Не очищай их. Попробуй открыть приложение снова.'

}
start().catch(e=>{ $('accessTitle').textContent='Не удалось открыть хранилище';$('accessHint').textContent=e.message })
let remembered=false
$('auth').onsubmit=e=>{e.preventDefault();login()}
async function login(saved){
 if(!exclusive)return
 if($('enter').disabled)return
 const original=$('enter').textContent
 $('enter').disabled=true
 $('enter').textContent='Проверяем пароль…'
 try{
 if(!$('extra').hidden&&!/^[A-Za-z0-9_-]{32}$/.test($('invite').value.trim()))throw Error('Вставь один полный код приглашения')
 const name=$('login').value.toLowerCase()
 if(profile&&profile.name!==name)throw Error('Используй логин, с которым начал регистрацию на этом устройстве')
 const salt=profile?.salt||random(24)
 let proof
 if(saved){
  key=saved.key
  const unlocked=await open('quickEntry',saved.sealed)
  if(unlocked.bundle!==profile.bundle)throw Error('Введи пароль для входа')
  proof=unlocked.proof
 }else{
 const base=await sub.importKey('raw',enc.encode($('password').value),'PBKDF2',false,['deriveBits'])
 const bits=await sub.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},base,512)
 key=await sub.importKey('raw',bits.slice(0,32),'AES-GCM',false,['encrypt','decrypt'])
 proof=b64(bits.slice(32))
 }
 if(!profile){
 identity=new IdentityKeyPair();const pre=new PreKey(1)
 state={identity:b64(identity.serialise()),pre:b64(pre.serialise()),device:b64(random(32)),out:[],seen:[]}
 const p={generation:11,name,salt,bundle:b64(PreKeyBundle.signed(identity,pre).serialise()),pending:true}
 await setMany([['profile',p],await seal('state',state)]);profile=p
 }else{
 try{state=await open('state',await get('state'))}catch{throw Error('Неверный пароль или повреждены данные')}
 identity=IdentityKeyPair.deserialise(raw(state.identity))
 }
 const registering=!$('extra').hidden
 let response
 const credentials={media:27,version:11,slot:profile.slot||(!registering?1:undefined),name,pass:proof,device:state.device,bundle:profile.bundle,invite:registering?$('invite').value.trim():''}
 $('enter').textContent='Подключаемся…'
 try{
  response=await api('auth',credentials)
 }catch(e){
  if(e.offline&&profile.slot&&!profile.pending&&state.session&&state.pin){
   reconnect=true
  }else{
  if(e.status!==403)throw e
  if(!profile.pending)throw Error('Сервер не подтвердил ключ устройства. Не очищай данные браузера.')
  $('password').value=''
  offerAccess('Вход не подтверждён','Если уже общался в Safari, открой тот же адрес в Safari. Использованное приглашение не переносит ключ. Если регистрация ещё не состоялась, проверь код и логин.')
  $('register').textContent='Продолжить регистрацию'
  return
  }
 }
 if(!saved&&!$('remember').checked)await del('quickEntry')
 if(response){
  if(!response.token||![1,2].includes(response.slot)||(profile.slot&&profile.slot!==response.slot))throw Error('Не удалось подтвердить аккаунт')
  token=response.token;slot=response.slot;profile.slot=slot;profile.pending=false;await set('profile',profile)
 }
 else slot=profile.slot
 // Kept only in memory. Never retain the registration invitation.
 renewProof=(await seal('renew',{...credentials,slot,invite:''}))[1]
 $('password').value=$('invite').value=''
 if(response&&slot===1&&state.generation!==11){
  state.pin=null;state.session=null;state.out=[];state.generation=11
  await commit()
 }
 remembered=!!saved
 if(!saved&&response&&$('remember').checked){
  try{
   const [,sealed]=await seal('quickEntry',{proof,bundle:profile.bundle})
   await set('quickEntry',{key,sealed,bundle:profile.bundle})
   remembered=true
  }catch{warn('Не удалось сохранить автовход на устройстве. В следующий раз понадобится пароль.')}
 }
 if(state.session)session=Session.deserialise(identity,raw(state.session))
 applyFont(await get('messageSize').catch(()=>16))
 applyWideChat(await get('wideChat').catch(()=>false)===true)
 const history=[]
 const allKeys=new Set(await db.keys(storage))
 const ids=[...allKeys].filter(id=>String(id).startsWith('msg'))
 let unreadable=0
 async function readHistory(id,row,source){
  const summary='summary'+id.slice(3)
  try{
   let m
   try{m=await open(source,row)}
   catch(error){
    if(source===id)throw error
    m=await open(id,await get(id))
    source=id
   }
   if(!m||'msg'+m.id!==id||!Number.isFinite(m.time)||(m.kind==='text'&&typeof m.value!=='string'))throw Error()
   if(m.expiry&&m.expiry<=Date.now()){db.delMany([id,summary,'film'+m.id],storage).catch(()=>{});return}
   unpackDocument(m)
   if(isOldMedia(m)&&source===id){
    m.value='';m.lazy=true
    await setMany([await seal(summary,m)]).catch(()=>{})
   }
   history.push(m)
  }catch{unreadable++}
 }
 // One read transaction per batch. Never fetch a batch of legacy movies at
 // once when upgrading a vault which doesn't have compact summaries yet.
 const compact=[],legacy=[]
 for(const id of ids){
  const summary='summary'+id.slice(3)
  if(allKeys.has(summary))compact.push([id,summary])
  else legacy.push([id,id])
 }
 for(const [keys,step] of [[compact,64],[legacy,16]]){
  for(let i=0;i<keys.length;i+=step){
   const batch=keys.slice(i,i+step)
   const rows=await db.getMany(batch.map(([,source])=>source),storage)
   await Promise.all(batch.map(([id,source],j)=>readHistory(id,rows[j],source)))
  }
 }
 peer={name:state.peerName||'Собеседник'}
 for(const m of history.sort((a,b)=>a.time-b.time)){
  // A partial wipe saved by a previous version is already a first swipe.
  if(m.fog&&state.wipes?.[m.id]?.points?.length>=2)state.wipes[m.id]={done:true}
  messages.set(m.id,m);older.push(m.id)
  if(m.expiry)expiring.add(m.id)
  if(m.file&&!m.mine&&!allKeys.has('film'+m.id))m.needsFilm=true
 }
 await loadOlder()
 await loadWallpaper();refreshCards();paintPin()
 peer=null;$('gate').hidden=true;$('chat').hidden=false;active=true
 if(state.pin&&session){
  $('who').textContent=displayName(state.peerName)
  $('pair').hidden=true;$('stream').hidden=$('bar').hidden=false
  syncInsets();bottom()
  if(state.playMode?.on)scheduleGame()
  $('status').textContent=token?'Подключаемся…':'Нет связи · отправим позже'
 }
 if(unreadable)warn('Не удалось прочитать часть истории. Записи сохранены на устройстве.')
 if(!token){retryAt=Date.now()+4000;return}
 beat(true);await sync()
 }catch(err){
  if(saved&&!active){
   form(false)
   $('info').textContent='Автовход не удался. Проверь соединение или войди по паролю.'

  }
  warn(err)
 }finally{$('enter').disabled=false;$('enter').textContent=original}
}
let reconnect,retryAt=0,presenceSeq=0,awaySent=false
const defaultName=name=>name==='aliska'?'Aliska':name==='nikitosik'?'Nikitosik':name||'Собеседник'
const displayName=name=>state?.otherCard?.name||defaultName(name)
let lastPresence
function renderPresence(){
 const r=lastPresence
 $('presenceName').textContent=displayName(peer?.name||state.peerName)
 const label=$('presenceLabel'),time=$('presenceTime')
 time.textContent=''
 if(!r||!token){label.textContent='Нет данных о статусе';return}
 if(r.online&&Date.now()-r.received<16000){label.textContent=r.typing?'печатает':'в сети';return}
 if(!r.lastSeen){label.textContent='Время пока неизвестно';return}
 const d=new Date(r.lastSeen)
 label.textContent=r.left?'Последний выход':'Последняя связь'
 const date=d.toDateString()===new Date().toDateString()?'':d.toLocaleDateString('ru-RU')+' · '
 time.textContent=date+d.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit',hourCycle:'h23'})
}
$('fromMenu').onclick=()=>{
 $('sessionMenu').close();renderPresence();$('presenceCard').showModal();placeQuickMenu();sync()
}
$('closePresence').onclick=()=>dismissSheet($('presenceCard'))
function noteExit(signOut=false){
 if(!token||(!signOut&&awaySent))return
 awaySent=true
 const body=JSON.stringify({away:true,at:Date.now(),seq:++presenceSeq})
 fetch(API+(signOut?'/exit':'/presence'),{credentials:'omit',redirect:'error',method:'POST',headers:{'X-Duo':token,'Content-Type':'application/json'},body,keepalive:true}).catch(()=>{})
}
window.addEventListener('pagehide',()=>{if(active)noteExit()})

function lock(){
 if(!active)return
 active=false;renewProof=null;reconnect=null;liveFeed?.abort();$('chat').hidden=true
 noteExit(true)
 location.reload()
}

// Keep the modal in the top layer through the entire dismissing tap.
function dismissSheet(sheet){
 if(sheet===actions)return closeMenu()
 if(!sheet.open||sheet.classList.contains('fadeSheet'))return
 sheet.classList.add('fadeSheet')
 setTimeout(()=>{
  if(sheet.classList.contains('fadeSheet'))sheet.close()
  sheet.classList.remove('fadeSheet')
 },170)
}
for(const sheet of document.querySelectorAll('dialog:not(#viewer)')){
 let outside=false
 function onBackdrop(e){
  const r=sheet.getBoundingClientRect()
  return e.target===sheet&&(e.clientX<r.left||e.clientX>=r.right||e.clientY<r.top||e.clientY>=r.bottom)
 }
 sheet.addEventListener('pointerdown',e=>{outside=e.isPrimary&&e.button===0&&onBackdrop(e)})
 sheet.addEventListener('pointercancel',()=>{outside=false})
 sheet.addEventListener('click',e=>{
  if(sheet.classList.contains('fadeSheet')||sheet.classList.contains('closing')||(outside&&onBackdrop(e))){
   e.preventDefault();e.stopImmediatePropagation();dismissSheet(sheet)
  }
  outside=false
 },true)
 sheet.addEventListener('cancel',e=>{e.preventDefault();dismissSheet(sheet)})
}
function placeQuickMenu(){
 const r=$('settings').getBoundingClientRect()
 const v=window.visualViewport
 for(const sheet of [$('sessionMenu'),$('presenceCard')]){
  if(!sheet.open)continue
  const bottom=(v?.offsetTop||0)+(v?.height||innerHeight)-8
  sheet.style.top=Math.max((v?.offsetTop||0)+6,Math.min(r.bottom+17,bottom-sheet.offsetHeight))+'px'
  sheet.style.left=Math.max(8,Math.min(r.left+5,innerWidth-sheet.offsetWidth-8))+'px'
 }
}
window.addEventListener('resize',placeQuickMenu)
window.visualViewport?.addEventListener('resize',placeQuickMenu)
$('settings').onclick=()=>{
 $('sessionMenu').showModal();placeQuickMenu()
}
$('dismissMenu').onclick=()=>dismissSheet($('sessionMenu'))
$('forget').onclick=async()=>{
 if(!ownView||portrait.hidden)return
 try{
  await del('quickEntry')
  remembered=false
  portrait.hidden=true
  lock()
 }catch{warn('Не удалось отключить автовход. Повтори попытку.')}
}
$('refreshChat').onclick=()=>{
 if(!ownView||portrait.hidden)return
 $('refresh').click()
}
document.addEventListener('visibilitychange',()=>{
 document.documentElement.classList.toggle('privateView',document.hidden)
 if(!active)return
 if(document.hidden){
  if(rec)cancelCapture?.()
  if(!choosing&&!remembered){lock();return}
  noteExit();playEpoch++
  if(watching)shrink(watching)
  for(const el of document.querySelectorAll('audio,video'))el.pause()
 }else{
  retryAt=nextSend=nextPoll=0;beat(true);sync();drain();resumeRounds()
 }
})
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()})
const messages=new Map(),expiring=new Set()
const kinds={video:'Видеокружок',audio:'Голосовое сообщение',photo:'Фото',clip:'Видео'}
let target=null,typingUntil=0,beatTime=0,lastTyping=false,viewURL=null
function beat(force=false){
 if(!active||!token||document.hidden)return
 const now=Date.now(),typing=(!!rec&&!$('record').classList.contains('reviewing'))||typingUntil>now
 if(!force&&typing===lastTyping&&now-beatTime<(typing?3000:6000))return
 lastTyping=typing;beatTime=now
 awaySent=false
 api('presence',{typing,at:now,seq:++presenceSeq}).catch(()=>{beatTime=0})
}
setInterval(()=>beat(),1000)
function node(tag,cls='',str=''){const e=document.createElement(tag);e.className=cls;e.textContent=str;return e}
function concealed(m){return m.fog&&(!m.mine||m.sharedMist)&&!state.wipes?.[m.id]?.done}
function excerpt(m){if(concealed(m))return 'Запотевшее стекло';if(m.kind==='document')return m.name;return m.kind==='text'?m.value.replace(/\s+/g,' ').slice(0,100):kinds[m.kind]}
function quote(btn,id){
 const m=messages.get(id)
 btn.replaceChildren()
 btn.disabled=!m
 if(!m){btn.textContent='Сообщение недоступно';return}
 btn.append(node('b','',m.mine?'Вы':displayName(peer?.name||state.peerName)),node('span','',excerpt(m)))
 btn.onclick=()=>jump(id)
}
const older=[]
let paging
function isOldMedia(m){return !m.file&&['video','audio','photo','clip','document'].includes(m.kind)}
async function loadOlder(){
 if(paging)return paging
 if(!older.length)return
 paging=(async()=>{
  const stream=$('stream'),batch=older.splice(-32)
  const first=stream.firstElementChild,top=first?.getBoundingClientRect().top
  for(const id of batch.reverse()){
   const m=messages.get(id)
   if(m)show(m,true)
  }
  if(first)stream.scrollTop+=first.getBoundingClientRect().top-top
 })()
 try{await paging}finally{paging=null}
}
$('stream').addEventListener('scroll',()=>{
 if($('stream').scrollTop<180&&older.length&&!paging)loadOlder().catch(warn)
},{passive:true})
async function jump(id){
 const run=++navigationRun
 while(!$(id)&&messages.has(id)&&(older.length||paging)){
  await loadOlder()
  if(!$(id))await new Promise(requestAnimationFrame)
  if(run!==navigationRun)return
 }
 const el=$(id)
 if(!el)return
 const s=$('stream')
 const area=readingArea()
 const dest=s.scrollTop+el.getBoundingClientRect().top-area.top-Math.max(0,(area.bottom-area.top-el.offsetHeight)/2)
 const reduced=matchMedia('(prefers-reduced-motion: reduce)').matches
 if(Math.abs(dest-s.scrollTop)>s.clientHeight*2)s.scrollTop=dest+Math.sign(s.scrollTop-dest)*Math.min(400,s.clientHeight/2)
 s.scrollTo({top:dest,behavior:reduced?'instant':'smooth'})
 setTimeout(()=>{
 el.classList.remove('lit');void el.offsetWidth;el.classList.add('lit')
 },reduced?0:340)
}
// Trigger only from a user action, never when restoring a failed send.
function replyPulse(){
 try{
  if(typeof navigator.vibrate==='function'){navigator.vibrate(18);return}
  // Safari provides tactile feedback for native switches on supported phones.
  const input=document.createElement('input')
  if(!('switch' in input))return
  const label=document.createElement('label')
  input.type='checkbox';input.setAttribute('switch','');input.tabIndex=-1
  label.setAttribute('aria-hidden','true')
  label.style.cssText='position:fixed;left:0;top:0;opacity:0;pointer-events:none'
  label.append(input);document.body.append(label)
  try{label.click()}finally{label.remove()}
 }catch{} // Haptics are optional, including in standalone web apps.
}
function replyTo(id,feedback=false){
 if(id&&!session)return warn('Подтверди подключение к чату')
 target=messages.has(id)?id:null
 $('answer').hidden=!target
 if(target&&feedback)replyPulse()
 if(target){$('answer').animate([{opacity:0,translate:'0 9px'},{opacity:1,translate:'0 -2px',offset:.72},{translate:'0 0'}],{duration:245});quote($('draft'),id);$('line').focus({preventScroll:true})}
 else $('draft').replaceChildren()
}
// A fast swipe can suppress the next synthesized click on touch screens.
const cancelReply=$('cancelReply')
cancelReply.onpointerup=e=>{
 if(e.pointerType!=='touch'||!e.isPrimary)return
 const r=cancelReply.getBoundingClientRect()
 if(e.clientX>=r.left&&e.clientX<=r.right&&e.clientY>=r.top&&e.clientY<=r.bottom){
  consumeControlTap=true
  replyTo(null)
 }
}
cancelReply.onclick=()=>replyTo(null)
function drawHeart(id){
 const e=$(id);if(!e)return
 const r=state.hearts?.[id]||{}
 const count=Number(!!r.me)+Number(!!r.peer)
 const heart=e.querySelector('.heart')
 heart.hidden=!count;heart.textContent=count>1?'♥ 2':'♥'
 heart.classList.toggle('chosen',!!r.me);e.classList.toggle('liked',!!count)
}
function updateHeart(m,mine){
 if(!messages.has(m.target))return
 state.hearts??={}
 const pair=state.hearts[m.target]??={}
 pair[mine?'me':'peer']=m.on===true
 drawHeart(m.target)
}
function like(id){
 if(messages.has(id))send('heart',id).catch(warn)
}
function* textLinks(str){
 const re=/(?:https?:\/\/|www\.)[^\s<>"'«»]+/giu
 for(const part of str.matchAll(re)){
  const label=part[0].replace(/[.,;:!?\])]+$/u,'')
  try{
   const url=new URL(/^www\./i.test(label)?'https://'+label:label)
   if(!['http:','https:'].includes(url.protocol))continue
   yield {label,href:url.href,index:part.index}
  }catch{}
 }
}
function linkify(el,str){
 let i=0
 for(const {label,href,index} of textLinks(str)){
  const a=node('a','',label);a.href=href;a.target='_blank';a.rel='noopener noreferrer'
  el.append(str.slice(i,index),a);i=index+label.length
 }
 el.append(str.slice(i))
}
const visibleRounds=new Set()
let watching=null,playingVoice=null,playEpoch=0
function previewRound(v){
 if(!game&&v.hasAttribute('src')&&v.isConnected&&v.paused&&!rec&&!document.hidden&&!watching&&!playingVoice&&!$('viewer').open&&!hub.open&&visibleRounds.has(v))v.play().catch(()=>{})
}
function resumeRounds(){
 if(rec||document.hidden||watching)return
 for(const video of visibleRounds)previewRound(video)
}
const observer=new IntersectionObserver(items=>{
 for(const x of items){
  const v=x.target
  if(x.isIntersecting&&x.intersectionRatio>.25&&v.isConnected){
   visibleRounds.add(v)
   if(v!==watching)previewRound(v)
  }else{
   visibleRounds.delete(v)
   if(v===watching)shrink(v)
   if(!v.paused)v.pause()
  }
 }
},{root:$('stream'),threshold:[0,.25]})
function expandRound(el,v){
 const before=v.getBoundingClientRect()
 el.classList.add('watching')
 const stream=$('stream'),area=readingArea(),after=v.getBoundingClientRect()
 const shift=after.bottom>area.bottom?after.bottom-area.bottom+8:after.top<area.top?after.top-area.top-8:0
 const top=stream.scrollTop
 if(shift)stream.scrollTop+=shift
 if(after.width&&!matchMedia('(prefers-reduced-motion: reduce)').matches){
  // Lay out the larger bubble once, then animate only the video layer.
  v.animate([{transformOrigin:'0 0',transform:'translate('+(before.left-after.left)+'px,'+(before.top-after.top+stream.scrollTop-top)+'px) scale('+before.width/after.width+')'},
   {transformOrigin:'0 0',transform:'none'}],{duration:190,easing:'cubic-bezier(.2,.8,.25,1)'})
 }
}
function shrink(v){
 if(watching!==v)return
 watching=null;playEpoch++
 v.muted=true;v.loop=true
 v.getAnimations().forEach(a=>a.cancel())
 v.closest('.msg')?.classList.remove('watching')
 requestAnimationFrame(resumeRounds)
}
function quiet(except){
 if(watching&&watching!==except)shrink(watching)
 if(playingVoice&&playingVoice!==except){playingVoice.pause();playingVoice=null}
}
const viewer=$('viewer'),viewerBody=$('viewerBody'),viewerNav=$('viewerNav')
let viewerUrl,viewerRun=0,viewerItems=[],viewerIndex=-1,viewerDrag=null
function galleryItems(){
 const now=Date.now()
 return Array.from(messages.values()).filter(m=>isHubMedia(m.kind)&&(!m.expiry||m.expiry>now)).sort((a,b)=>a.time-b.time)
}
function updateViewerCount(){
 $('viewerCount').textContent=(viewerIndex+1)+' из '+viewerItems.length
 for(const button of viewerNav.querySelectorAll('button')){
  button.disabled=button.dataset.step<0?viewerIndex===0:viewerIndex===viewerItems.length-1
 }
}
function refreshViewer(){
 if(!viewer.open)return
 viewerItems=galleryItems()
 viewerIndex=viewerItems.findIndex(m=>m.id===viewer.dataset.id)
 if(viewerIndex<0){viewer.close();return}
 updateViewerCount()
 if(viewerBody.querySelector('.sealedPhoto')&&!concealed(viewerItems[viewerIndex]))displayItem(viewerIndex)
}
function clearViewerMedia(){
 viewerBody.querySelector('video')?.pause()
 viewerBody.replaceChildren()
 if(viewerUrl){URL.revokeObjectURL(viewerUrl);viewerUrl=null}
}
async function displayItem(index,blob){
 const m=viewerItems[index]
 if(!m||!viewer.open)return
 const run=++viewerRun,dir=Math.sign(index-viewerIndex)
 viewerIndex=index
 viewer.dataset.id=m.id
 viewerDrag=null
 clearViewerMedia()
 updateViewerCount()
 // Count sealed photos too, but never decode them before the wipe.
 if(concealed(m)){
  const sealed=node('button','sealedPhoto','Запотевшее фото · Перейти в чат')
  sealed.onclick=()=>jumpFromHub(m.id)
  viewerBody.append(sealed)
  return
 }
 const current=()=>run===viewerRun&&viewer.open&&messages.has(m.id)
 function failed(){
  if(!current())return
  clearViewerMedia()
  const retry=node('button','retryMedia','Загрузить ещё раз')
  retry.onclick=()=>displayItem(viewerIndex)
  viewerBody.append(retry)
 }
 try{
  if(!blob&&!m.url){
   viewerBody.append(node('span','viewerLoading'))
   blob=await attachmentBlob(m)
  }
  if(!current())return
  if(blob)viewerUrl=URL.createObjectURL(blob)
  const media=node(m.kind==='photo'?'img':'video')
  media.draggable=false
  if(m.kind==='clip'){media.controls=true;media.playsInline=true;media.autoplay=true}
  else media.alt='Фото'
  media.onerror=failed
  media.src=viewerUrl||m.url
  viewerBody.replaceChildren(media)
  if(dir&&!reduceReplyMotion.matches)media.animate([{translate:dir*40+'px',opacity:.45},{translate:'0px',opacity:1}],{duration:185,easing:'ease-out'})
 }catch{failed()}
}
function inspect(m,blob){
 if(game||!messages.has(m.id)||concealed(m)||viewer.open||rec||actions.open)return
 viewerItems=galleryItems()
 viewerIndex=viewerItems.findIndex(item=>item.id===m.id)
 if(viewerIndex<0)return
 $('viewerJump').hidden=!blob
 quiet();playEpoch++
 for(const v of visibleRounds)v.pause()
 viewer.showModal()
 displayItem(viewerIndex,blob)
}
function stepViewer(step){
 const next=Math.abs(step)===2?(step<0?0:viewerItems.length-1):viewerIndex+step
 if(next!==viewerIndex&&viewerItems[next])displayItem(next)
}
viewerNav.onclick=e=>{
 const button=e.target.closest('button')
 if(button&&!button.disabled)stepViewer(Number(button.dataset.step))
}
viewer.onkeydown=e=>{
 if(e.target.tagName==='VIDEO'||e.altKey||e.ctrlKey||e.metaKey)return
 const step={ArrowLeft:-1,ArrowRight:1,Home:-2,End:2}[e.key]
 if(step){e.preventDefault();stepViewer(step)}
}
let blockMediaClick=false
viewerBody.onpointerdown=e=>{
 blockMediaClick=false
 if(!e.isPrimary){resetViewerDrag();return}
 if(e.button!==0||e.target.closest('button')||window.visualViewport?.scale>1)return
 if(e.target.tagName==='VIDEO'&&e.clientY>e.target.getBoundingClientRect().bottom-60)return
 viewerDrag={id:e.pointerId,x:e.clientX,y:e.clientY,time:e.timeStamp}
 if(e.pointerType==='mouse'&&e.target.tagName!=='VIDEO')viewerBody.setPointerCapture(e.pointerId)
}
function resetViewerDrag(){
 viewerDrag=null
 viewerBody.style.translate=''
}
viewerBody.onpointermove=e=>{
 const g=viewerDrag
 if(!g||e.pointerId!==g.id)return
 const dx=e.clientX-g.x,dy=Math.abs(e.clientY-g.y)
 if(!g.active){
  if(Math.abs(dx)<8||Math.abs(dx)<dy*1.3)return
  g.active=blockMediaClick=true
  try{viewerBody.setPointerCapture(g.id)}catch{}
 }
 const edge=!viewerItems[viewerIndex-Math.sign(dx)]
 viewerBody.style.translate=Math.max(-120,Math.min(120,dx*(edge ? .14 : .72)))+'px'
}
viewerBody.onpointerup=e=>{
 const g=viewerDrag
 if(!g||g.id!==e.pointerId)return
 const dx=e.clientX-g.x,dy=Math.abs(e.clientY-g.y),offset=viewerBody.style.translate
 resetViewerDrag()
 const step=-Math.sign(dx)
 if(Math.abs(dx)>= (e.timeStamp-g.time<160?25:48)&&Math.abs(dx)>dy*1.3){
  blockMediaClick=true
  if(viewerItems[viewerIndex+step]){stepViewer(step);return}
 }
 if(offset&&!reduceReplyMotion.matches)viewerBody.animate([{translate:offset},{translate:'0px'}],{duration:160,easing:'ease-out'})
}
viewerBody.onpointercancel=viewerBody.onlostpointercapture=e=>{
 if(viewerDrag?.id===e.pointerId&&e.target===viewerBody||e.type==='pointercancel')resetViewerDrag()
}
viewerBody.addEventListener('click',e=>{
 if(blockMediaClick&&e.detail){e.preventDefault();e.stopPropagation()}
},true)
$('dismiss').onclick=()=>viewer.close()
viewer.onclose=()=>{
 if(viewer.open)return
 viewerRun++;viewerItems=[];viewerIndex=-1
 resetViewerDrag();clearViewerMedia()
 resumeRounds()
}
const actions=$('actions')
function paintPin(){
 const m=messages.get(state.fixed?.ref)
 $('pinned').hidden=!m
 $('pinJump').textContent=m?excerpt(m):''
}
function pinTo(ref){
 send('hello',{fixed:{ref,n:(state.fixed?.n||0)+1,by:slot}}).catch(warn)
}
function acceptPin(x,by){
 if(x?.by!==by||!Number.isSafeInteger(x.n)||x.n<1||x.n>1e12||typeof x.ref!=='string'||x.ref.length>80)return
 const prev=state.fixed
 if(!prev||x.n>prev.n||(x.n===prev.n&&by>prev.by)){
  state.fixed={ref:x.ref,n:x.n,by};paintPin()
 }
}
$('pinJump').onclick=()=>jump(state.fixed.ref)
$('unpin').onclick=()=>pinTo('')
function openActions(id){
 if(game||!messages.has(id)||actions.open)return
 actions.dataset.id=id
 const m=messages.get(id)
 $('copyMessage').hidden=m.kind!=='text'||concealed(m)
 $('editMessage').hidden=!m.mine||$('copyMessage').hidden
 $('messageOptions').hidden=false
 $('deletePanel').hidden=true
 actions.classList.remove('closing')
 actions.showModal()
 positionMenu()
}
function positionMenu(){
 const r=$(actions.dataset.id)?.getBoundingClientRect()
 if(!r)return
 const v=visualViewport,top=(v?.offsetTop||0)+12,bottom=top+(v?.height||innerHeight)-24
 actions.style.maxHeight=Math.max(100,bottom-top)+'px'
 const h=actions.offsetHeight,w=actions.offsetWidth
 actions.style.left=Math.max(12,Math.min(innerWidth-w-12,messages.get(actions.dataset.id).mine?r.right-w:r.left))+'px'
 actions.style.top=Math.max(top,Math.min(bottom-h,r.bottom+h+10<bottom?r.bottom+8:r.top-h-8))+'px'
}
function closeMenu(){
 if(actions.classList.contains('closing'))return
 actions.classList.add('closing')
 setTimeout(()=>{if(actions.classList.contains('closing'))actions.close()},155)
}


$('closeActions').onclick=closeMenu
$('replyMessage').onclick=()=>{
 const id=actions.dataset.id
 // Keep focus within the original tap so iOS can open the keyboard.
 actions.close();replyTo(id,true)
}
const editSheet=$('editSheet'),editValue=$('editValue')
let copyTimer
$('copyMessage').onclick=async()=>{
 const m=messages.get(actions.dataset.id)
 if(!m||m.kind!=='text'||concealed(m))return
 let copied=false
 try{await navigator.clipboard.writeText(m.value);copied=true}catch{
  const area=node('textarea','copyBuffer')
  area.readOnly=true;area.value=m.value
  actions.append(area)
  try{area.focus();area.select();area.setSelectionRange(0,area.value.length);copied=document.execCommand('copy')}catch{}
  area.remove()
 }
 closeMenu()
 if(!copied)return warn('Не удалось скопировать текст')
 clearTimeout(copyTimer);$('copyNote').hidden=false
 copyTimer=setTimeout(()=>{$('copyNote').hidden=true},1350)
}
$('editMessage').onclick=()=>{
 const m=messages.get(actions.dataset.id)
 if(!m?.mine||m.kind!=='text'||concealed(m))return
 actions.close()
 editSheet.dataset.id=m.id
 editValue.value=m.value
 $('editError').hidden=true
 $('saveEdit').disabled=false
 editSheet.showModal()
 fitSheets()
 editValue.focus({preventScroll:true})
 editValue.setSelectionRange(m.value.length,m.value.length)
}
editSheet.onclose=()=>{editValue.value='';delete editSheet.dataset.id}
$('cancelEdit').onclick=()=>dismissSheet(editSheet)
editValue.oninput=()=>{$('saveEdit').disabled=!editValue.value.trim()}
$('editForm').onsubmit=async e=>{
 e.preventDefault()
 const id=editSheet.dataset.id,m=messages.get(id),v=editValue.value.trim()
 if(!m?.mine||!v||$('saveEdit').disabled)return
 $('saveEdit').disabled=true
 try{
  if(v!==m.value)await send('edit',id,v)
  if(editSheet.dataset.id===id)editSheet.close()
 }catch(err){
  $('saveEdit').disabled=false
  $('editError').hidden=false;$('editError').textContent=err.message||'Не удалось сохранить. Повтори попытку.'
 }
}
$('pinMessage').onclick=()=>{pinTo(actions.dataset.id);closeMenu()}
$('deleteMessage').onclick=()=>{
 const m=messages.get(actions.dataset.id)
 if(!m)return
 $('messageOptions').hidden=true
 $('deletePanel').hidden=false
 $('confirmDelete').textContent=m.mine?'Удалить у обоих':'Удалить у себя'
 positionMenu()
}
$('confirmDelete').onclick=()=>{
 const id=actions.dataset.id
 closeMenu()
 setTimeout(()=>send('delete',id).catch(warn),160)
}
function updateQuotes(id,changed=messages.get(id)){
 refreshHub(changed)
 if(state.fixed?.ref===id)paintPin()
 for(const q of $('stream').querySelectorAll('button.quote'))if(q.dataset.ref===id)quote(q,id)
 if(target===id){
  if(messages.has(id))quote($('draft'),id)
  else replyTo(null)
 }
}
function removeMessage(id){
 const m=messages.get(id)
 if(!m)return
 if($('viewer').dataset.id===id)$('viewer').close()
 if(actions.open&&actions.dataset.id===id)closeMenu()
 if(editSheet.dataset.id===id)editSheet.close()
 const el=$(id),v=el?.querySelector('audio,video')
 if(el){
  waveReader.unobserve(el);nearMedia.unobserve(el)
  clearTimeout(shelf.get(el)?.timer);shelf.delete(el)
 }
 if(v){if(v===watching)shrink(v);if(v===playingVoice)playingVoice=null;visibleRounds.delete(v);v.pause();observer.unobserve(v)}
 if(m.kind==='video'){
  if(v)nearRounds.unobserve(v);clearTimeout(roundNodes.get(v)?.timer);roundNodes.delete(v)
  db.delMany(['film'+id,'summary'+id],storage).catch(()=>{})
  if(m.file&&!m.mine)api('drop',{received:true,id:m.file.id}).catch(()=>{})
 }
 if(m.url)URL.revokeObjectURL(m.url)
 if(el===replyPull)replyPull=null
 game?.remove?.(id)
 messages.delete(id);expiring.delete(id);el?.unmist?.();el?.remove()
 if(state.hearts)delete state.hearts[id]
 scheduleEnd();updateQuotes(id,m)
 if(m.kind==='video'||m.kind==='audio')requestAnimationFrame(resumeRounds)
}
const stampFormat=new Intl.DateTimeFormat('ru',{hour:'2-digit',minute:'2-digit'})
function messageStamp(m){
 const time=stampFormat.format(m.time)
 return time+(m.edited?' ред.':'')+(m.expiry?' · до '+new Date(m.expiry).toLocaleString('ru',{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'}):'')
}
// Persist changes with the session ratchet and outbox so a restart cannot
// acknowledge an edit or deletion without writing the corresponding history.
async function changeMessage(op,id,value,mine){
 const m=messages.get(id)
 if(!m||m.mine!==mine||!['edit','delete'].includes(op))return commit()
 if(op==='edit'&&(m.kind!=='text'||typeof value!=='string'||value.length>4000||!value.trim()))return commit()
 if(op==='delete'&&state.wipes)delete state.wipes[id]
 if(op==='delete'&&state.hearts)delete state.hearts[id]
 const edited=op==='edit'?{...m,edited:true,value}:null
 state.session=b64(session.serialise())
 const keyId='msg'+id
 try{
  const [,saved]=await seal('state',state)
  const updated=edited&&(await seal(keyId,edited))[1]
  await storage('readwrite',store=>{
   store.put(saved,'state')
   if(updated)store.put(updated,keyId)
   else {store.delete(keyId);store.delete('summary'+id);store.delete('film'+id)}
   return db.promisifyRequest(store.transaction)
  })
 }catch{
  active=false;alert('Не удалось сохранить изменение. Проверьте свободное место.');location.reload()
  throw Error('Ошибка записи')
 }
 if(!edited){removeMessage(id);return}
 if(!messages.has(id)){await del(keyId);return}
 messages.set(id,edited);scheduleEnd()
 if(!$(id)){updateQuotes(id);return}
 const stick=atEnd()
 const el=$(id),content=el.querySelector('.messageText')
 content.replaceChildren();linkify(content,value)
 el.querySelector('small').textContent=messageStamp(edited)
 updateQuotes(id)
 if(stick)bottom()
}
let replyPull=null
const reduceReplyMotion=matchMedia('(prefers-reduced-motion: reduce)')
function gestures(el,m,single){
 let down,timer,last=0,delay,handled=false,suppressZoom=false,drag=false
 let offset=0,rebound,arrowMotion
 const arrow=el.querySelector('.replyArrow')
 const threshold=44
 function reset(reply=false){
  if(!drag)return
  drag=false
  if(replyPull===el)replyPull=null
  el.classList.remove('pulling')
  el.style.translate=''
  arrow.style.removeProperty('--reveal')
  const start=offset
  offset=0
  if(reduceReplyMotion.matches||(!start&&!reply))return
  // A fast flick may finish before the browser paints even one move.
  const peak=reply?Math.max(start,threshold):start
  const frames=[{translate:-start+'px',easing:'ease-out'}]
  if(peak>start)frames.push({translate:-peak+'px',offset:.23,easing:'ease-out'})
  frames.push({translate:Math.min(3,peak*.06)+'px',offset:.76,easing:'ease-in-out'},{translate:'0px'})
  const duration=reply?250:185
  rebound=el.animate(frames,{duration})
  if(reply)arrowMotion=arrow.animate([
   {opacity:Math.min(1,start/threshold),transform:'translateY(-50%) scale('+(.65+.35*Math.min(1,start/threshold))+')'},
   {opacity:1,transform:'translateY(-50%) scale(1.05)',offset:.22},
   {opacity:0,transform:'translateY(-50%) scale(.65)'}
  ],{duration:190,easing:'ease-out'})
 }
 function cancelGesture(){
  clearTimeout(timer);down=null;last=0;suppressZoom=false;reset()
 }
 function track(e){
  const dx=down.x-e.clientX,dy=Math.abs(e.clientY-down.y)
  if(!drag&&Math.hypot(dx,dy)<6)return
  clearTimeout(timer);clearTimeout(delay);last=0;suppressLink=true
  if(!drag){
   if(dy>Math.abs(dx)&&dy>=9||dx<=-9){down=null;return}
   if(dx<6||dx<dy*1.2)return
   drag=true;replyPull=el
   rebound?.cancel();arrowMotion?.cancel()
   el.classList.add('pulling')
   if(e.type==='pointermove'&&!el.hasPointerCapture(e.pointerId)){
    try{el.setPointerCapture(e.pointerId)}catch{}
   }
  }
  if(e.type!=='pointermove')return
  // Track the finger directly, then progressively resist over-pulling.
  offset=dx>threshold?threshold+32*(1-Math.exp((threshold-dx)/32)):Math.max(0,dx)
  el.style.translate=-offset+'px'
  arrow.style.setProperty('--reveal',Math.min(1,offset/threshold))
 }

 // Pointer capture alone does not stop a native pan from cancelling reply.
 // Only claim a single finger that has committed to the horizontal gesture.
 el.addEventListener('touchmove',e=>{
  if(!down||handled||e.touches.length!==1||!e.cancelable)return
  const touch=e.touches[0],dx=down.x-touch.clientX,dy=Math.abs(touch.clientY-down.y)
  if(drag||(dx>=6&&dx>=dy*1.2))e.preventDefault()
 },{passive:false})
 // A reaction is handled on pointerup. Cancel the matching native double tap
 // without preventing scrolling, pinch gestures or clicks on links and quotes.
 el.addEventListener('touchend',e=>{
  if(suppressZoom&&!e.touches.length&&e.cancelable)e.preventDefault()
  suppressZoom=false
 },{passive:false})
 el.ondblclick=e=>{if(!e.target.closest('a,button'))e.preventDefault()}
 // Keep a short tap on a URL native, including links that fill the bubble.
 let suppressLink=false
 el.addEventListener('click',e=>{
  if(suppressLink&&e.detail&&e.target.closest('a,.quote')){e.preventDefault();suppressLink=false}
 },true)
 el.oncontextmenu=e=>{
  if(e.target.closest('button'))return
  e.preventDefault();clearTimeout(timer)
  if(handled||drag||suppressLink)return
  handled=true;openActions(m.id)
 }
 el.onpointerdown=e=>{
  suppressZoom=false
  if(!e.isPrimary){cancelGesture();return}
  suppressLink=false
  if(e.button!==0||edgeGesture?.id===e.pointerId||e.target.closest('button:not(.quote)'))return
  const quoteTap=!!e.target.closest('.quote')
  if(!e.target.closest('a,button')&&e.pointerType==='mouse')el.setPointerCapture(e.pointerId)
  handled=false
  down={id:e.pointerId,x:e.clientX,y:e.clientY,time:e.timeStamp,quoteTap}
  if(!quoteTap)timer=setTimeout(()=>{handled=true;suppressLink=true;openActions(m.id)},500)
 }
 el.onpointermove=e=>{
  if(down?.id===e.pointerId&&!handled)track(e)
 }
 el.onpointercancel=e=>{if(down?.id===e.pointerId)cancelGesture()}
 el.onlostpointercapture=e=>{if(e.target===el&&down?.id===e.pointerId)cancelGesture()}
 el.onpointerup=e=>{
  if(down?.id!==e.pointerId)return
  clearTimeout(timer)
  if(handled){down=null;return}
  track(e)
  if(!down)return
  const dx=down.x-e.clientX,dy=Math.abs(e.clientY-down.y),elapsed=e.timeStamp-down.time
  const pulled=drag,quoteTap=down.quoteTap
  const flick=dx>=24&&elapsed<=145&&dx>=dy*1.5
  const reply=pulled&&(dx>=threshold||flick)
  down=null
  reset(reply)
  if(reply){suppressZoom=e.pointerType==='touch';replyTo(m.id,true);return}
  if(pulled||quoteTap||suppressLink||e.target.closest('a'))return
 const now=Date.now()
 if(now-last<330){
  suppressZoom=e.pointerType==='touch';clearTimeout(delay);last=0
  if(m.kind==='video'){
   if(watching?.parentElement===el)shrink(watching)
   roundNodes.get(el.querySelector('video')).pending=null
  }
  if(shelf.has(el))shelf.get(el).pending=null
  if(playingVoice?.parentElement===el)playingVoice.pause()
  like(m.id);return
 }
 last=now
 if(single){if(m.kind==='video'||m.kind==='audio')single();else delay=setTimeout(single,335)}
 }
}
let decodeChain=Promise.resolve()
const waveReader=new IntersectionObserver(entries=>{
 for(const entry of entries)if(entry.isIntersecting){
  const el=entry.target
  waveReader.unobserve(el)
  decodeChain=decodeChain.then(async()=>{
   if(!el.isConnected)return
   const bars=el.querySelectorAll('.wave i')
   const m=messages.get(el.id)
   const context=new OfflineAudioContext(1,1,16000)
   const bytes=await m.audioBlob.arrayBuffer();delete m.audioBlob
   const decoded=await context.decodeAudioData(bytes)
   displayLength(el.querySelector('.recordLength'),decoded.duration)
   const samples=decoded.getChannelData(0),step=samples.length/bars.length
   const peaks=Array.from(bars,(_,i)=>{
    let sum=0
    for(let j=Math.floor(i*step);j<Math.floor((i+1)*step);j++)sum+=samples[j]**2
    return Math.sqrt(sum/step)
   })
   const max=Math.max(.0001,...peaks)
   bars.forEach((b,i)=>b.style.height=(3+22*Math.sqrt(peaks[i]/max))+'px')
  }).catch(()=>{})
 }
},{root:$('stream'),rootMargin:'100px'})
const drop=$('fog')
function setFog(on){drop.setAttribute('aria-pressed',String(on))}
function takeFog(){
 const enabled=drop.getAttribute('aria-pressed')==='true'
 setFog(false);return enabled
}
// Cancelling pointerdown on WebKit can suppress the click entirely.
drop.onmousedown=e=>e.preventDefault()
drop.onclick=()=>setFog(drop.getAttribute('aria-pressed')!=='true')
// One encrypted receipt per message. Only the recipient can clear its cover.
// v33–34 can also send intermediate strokes, which count as the first wipe.
function acceptWipe(w,remote){
 const m=messages.get(w?.id)
 if(!m?.fog||m.mine!==remote||(remote&&!m.sharedMist)||!['text','photo'].includes(m.kind))return false
 if(w.done!==true&&!(remote&&w.done===false&&Array.isArray(w.points)&&w.points.length>=2))return false
 if(state.wipes?.[m.id]?.done)return false
 state.wipes??={}
 state.wipes[m.id]={done:true}
 if(remote)$(m.id)?.openMist?.()
 updateQuotes(m.id)
 return true
}
function mist(el,m){
 const cover=node('div','mist'),original=node('div','underMist')
 cover.setAttribute('aria-label',m.mine?'Туман может стереть только собеседник':'Проведи пальцем, чтобы стереть туман')
 const detail=el.querySelector(':scope > small')
 while(el.firstChild!==detail)original.append(el.firstChild)
 original.inert=true
 el.prepend(original)
 const frost=original.cloneNode(true)
 frost.className='condensation'
 frost.setAttribute('aria-hidden','true')
 for(const n of frost.querySelectorAll('button,a'))n.replaceWith(node('span','',n.textContent))
 cover.append(frost)
 el.classList.add('fogged')
 el.append(cover)
 const reduced=matchMedia('(prefers-reduced-motion: reduce)').matches
 let pointer,start,spot,frame=0,opened=false,finishing=false
 function detach(){
  cancelAnimationFrame(frame)
  pointer=null
  delete el.unmist;delete el.openMist
 }
 el.unmist=detach
 function finish(){
  if(!el.unmist)return
  detach()
  cover.remove()
  original.replaceWith(...original.childNodes)
  el.classList.remove('fogged')
 }
 // The sender never gets a drawing handler. An incoming receipt fades the
 // whole cover in one step, even if this message is currently off screen.
 function fade(){
  if(finishing)return
  finishing=true
  original.style.visibility='visible'
  if(reduced||document.hidden||!el.getClientRects().length)return finish()
  cover.animate([{opacity:1},{opacity:0}],{duration:225,easing:'ease-out',fill:'forwards'}).finished.then(finish,finish)
 }
 if(m.mine){el.openMist=fade;return}
 cover.tabIndex=0;cover.setAttribute('role','button')
 function remember(){
  if(opened)return
  opened=true
  // Empty points retain compatibility without transmitting any gestures.
  const wipe={id:m.id,done:true,points:[]}
  if(m.sharedMist)send('hello',{wipe}).catch(warn)
  else writeLocal(()=>{if(acceptWipe(wipe,false))return commit()}).catch(warn)
 }
 // Both masks are local CSS gradients. They paint in the same frame and
 // never sample the wallpaper or require an SVG resource repaint in Safari.
 function draw(){
  frame=0
  const {x,y,r}=spot
  const gradient='radial-gradient(circle at '+x+'px '+y+'px,'
  const inner=Math.max(0,r-7)+'px,',outer=(r+7)+'px)'
  original.style.webkitMaskImage=original.style.maskImage=gradient+'black '+inner+'transparent '+outer
  cover.style.webkitMaskImage=cover.style.maskImage=gradient+'transparent '+inner+'black '+outer
  original.style.visibility='visible'
 }
 function complete(){
  if(finishing||!opened)return
  finishing=true
  cancelAnimationFrame(frame)
  if(reduced||document.hidden)return finish()
  const {x,y,r}=spot
  const limit=Math.hypot(Math.max(x,start.w-x),Math.max(y,start.h-y))+12
  const begin=performance.now()
  function open(now){
   const t=Math.min(1,Math.max(0,(now-begin)/285))
   spot.r=r+(limit-r)*(1-(1-t)**2)
   draw()
   if(t<1)frame=requestAnimationFrame(open)
   else finish()
  }
  frame=requestAnimationFrame(open)
 }
 function move(e){
  if(e.pointerId!==pointer||finishing)return
  const dx=e.clientX-start.clientX,dy=e.clientY-start.clientY
  if(!opened&&Math.hypot(dx,dy)<5)return
  const x=Math.max(0,Math.min(start.w,start.x+dx)),y=Math.max(0,Math.min(start.h,start.y+dy))
  // Expand the clear spot towards the finger without covering an already
  // clear area. Use a single pair of masks regardless of stroke length.
  const d=Math.hypot(x-spot.x,y-spot.y)
  if(d>0){
   const grow=Math.max(0,(d+23-spot.r)/2)
   spot.x+=(x-spot.x)*grow/d;spot.y+=(y-spot.y)*grow/d;spot.r+=grow
  }
  if(!opened){draw();remember()}
  else if(!frame)frame=requestAnimationFrame(draw)
 }
 cover.onpointerdown=e=>{
  e.stopPropagation()
  if(edgeGesture?.id===e.pointerId||!e.isPrimary||e.button!==0||pointer!=null||finishing)return
  const rect=cover.getBoundingClientRect()
  pointer=e.pointerId
  start={clientX:e.clientX,clientY:e.clientY,x:e.clientX-rect.left,y:e.clientY-rect.top,w:rect.width,h:rect.height}
  spot={x:start.x,y:start.y,r:23}
  try{cover.setPointerCapture(pointer)}catch{}
 }
 cover.onpointermove=e=>{e.stopPropagation();move(e)}
 cover.onpointerup=cover.onpointercancel=cover.onlostpointercapture=e=>{
  e.stopPropagation()
  if(e.pointerId!==pointer)return
  if(e.type==='pointerup')move(e)
  pointer=null
  complete()
 }
 cover.onkeydown=e=>{
  if(!opened&&(e.key==='Enter'||e.key===' ')){e.preventDefault();remember();fade()}
 }
 cover.oncontextmenu=e=>{e.preventDefault();e.stopPropagation()}
}

// Round files are independent of the ordered Proteus queue. The manifest
// (including a unique random file key) travels inside that queue only on send.
let mediaReady=false,worker27,jobSeq=0
const jobs=new Map(),moving=new Map(),roundNodes=new WeakMap()
async function fileJob(op,bytes,file,n){
 try{return await workerJob(op,bytes,file,n)}
 catch(e){
  if(op==='decode')return raw(bytes)
  if(op!=='decrypt')throw e
  const k=await sub.importKey('raw',raw(file.secret),'AES-GCM',false,['decrypt'])
  return sub.decrypt({name:'AES-GCM',iv:new Uint8Array(bytes,0,12),
   additionalData:enc.encode('both.round.1/'+file.id+'/'+n)},k,new Uint8Array(bytes,12))
 }
}
let workerRetry=0
function workerJob(op,bytes,file,n){
 return new Promise((resolve,reject)=>{
  if(Date.now()<workerRetry)throw Error('Модуль видео недоступен')
  const worker=worker27??=new Worker('./media.js?v=27')
  function failed(e){
   if(worker!==worker27)return
   e?.preventDefault()
   worker.terminate();worker27=null;workerRetry=Date.now()+15000
   for(const j of jobs.values()){
    clearTimeout(j.timer)
    j.reject(Error('Модуль видео недоступен'))
   }
   jobs.clear()
  }
  if(!worker.onmessage){
   worker.onmessage=({data})=>{
    const job=jobs.get(data.job)
    if(!job)return
    clearTimeout(job.timer);jobs.delete(data.job)
    if(data.error)job.reject(Error('Не удалось проверить видео'));else job.resolve(data.result)
   }
   worker.onerror=worker.onmessageerror=failed
  }
  const job=++jobSeq
  jobs.set(job,{resolve,reject,timer:setTimeout(failed,8000)})
  try{worker.postMessage({job,op,bytes,id:file?.id,secret:file?raw(file.secret):null,n})}
  catch{failed()}
 })
}
const wait27=ms=>new Promise(r=>setTimeout(r,ms))
let slots27=0
async function part27(file,n,bytes,retry=true){
 while(slots27>=3)await wait27(50)
 slots27++
 try{
  const used=token
  const r=await fetch(API+'/part?id='+file.id+'&n='+n+'&put='+(bytes?1:0),{
   method:'POST',credentials:'omit',redirect:'error',headers:{'Content-Type':'application/octet-stream','X-Duo':used},
   body:bytes||new Uint8Array(1),signal:AbortSignal.timeout(25000)
  })
  if(r.status===401&&retry){
   await renew(used)
   if(active)return part27(file,n,bytes,false)
  }
  if(!r.ok)throw Object.assign(Error('Часть видео недоступна'),{status:r.status})
  return await (bytes?r.json():r.arrayBuffer())
 }finally{slots27--}
}
async function parallel27(count,fn){
 let cursor=0
 const run=async()=>{
  try{while(cursor<count)await fn(cursor++)}
  catch(e){cursor=count;throw e}
 }
 const jobs=await Promise.allSettled([run(),run()])
 const failed=jobs.find(j=>j.status==='rejected')
 if(failed)throw failed.reason
}
function stageRound(){
 const file={id:crypto.randomUUID(),secret:b64(random(32))}
 const tasks=[],sent=new Set(),parts=[]
 let cancelled=false,begin
 function add(blob){
  for(let offset=0;offset<blob.size;offset+=262144){
   const n=tasks.length,piece=blob.slice(offset,offset+262144)
   tasks.push((async()=>{
    if(n>=80||cancelled)return
    const job=piece.arrayBuffer().then(b=>fileJob('encrypt',b,file,n)).then(bytes=>parts[n]=bytes)
    encrypted.push(job.catch(()=>null));const bytes=await job
    if(cancelled)return
    begin??=api('begin',{id:file.id})
    await begin
    if(cancelled)return
    await part27(file,n,bytes);sent.add(n)
   })().catch(()=>{}))
  }
 }
 async function cancel(){
  cancelled=true
  await Promise.all(tasks)
  if(begin)api('drop',{id:file.id}).catch(()=>{})
 }
 async function finish(blob,mime,reply,durationMs){
  const m={kind:'video',durationMs,id:slot+':'+crypto.randomUUID(),time:Date.now(),expiry:0,mime,value:'',mine:true,file,pending:true,reply}
  file.count=tasks.length;file.size=blob.size
  // Local save waits for encryption only, never for a slow upload.
  await Promise.all(encrypted)
  if(!file.count||file.count>80||parts.filter(Boolean).length!==file.count){
   cancel();return send('video',b64(await blob.arrayBuffer()),mime,false,reply,durationMs)
  }
  await setMany([await seal('msg'+m.id,m),['film'+m.id,parts]])
  show(m)
  // Reuse the captured Blob for local playback without reading it back.
  const v=$(m.id)?.querySelector('video')
  if(v)bindRound(v,blob)
  transfer(m,parts,tasks,sent)
 }
 const encrypted=[]
 return {add,cancel,finish}
}
function transfer(m,parts,tasks=[],sent=new Set()){
 if(moving.has(m.id))return
 const promise=(async()=>{
  await Promise.all(tasks)
  const f=m.file
  for(let retry=0;messages.has(m.id);retry++){
   try{
    if(!token||!canExchange||!active||document.hidden){await wait27(800);retry--;continue}
    if(m.mine){
     const result=await api('begin',{id:f.id})
     if(!result.count){
      parts??=await get('film'+m.id)
      await parallel27(f.count,async n=>{
       if(!sent.has(n)&&messages.has(m.id)){await part27(f,n,parts[n]);sent.add(n)}
      })
      if(!messages.has(m.id))break
      await api('finish',{id:f.id,count:f.count})
     }
     if(!messages.has(m.id))break
     await send('publish',m.id)
    }else{
     parts??=[]
     const decoded=[]
     await parallel27(f.count,async n=>{
      if(!messages.has(m.id)||parts[n])return
      const bytes=await part27(f,n)
      if(bytes.byteLength>262172)throw Error()
      const plain=await fileJob('decrypt',bytes,f,n)
      const video=$(m.id)?.querySelector('video')
      if(video&&roundNodes.get(video)?.near)decoded[n]=plain
      parts[n]=bytes
     })
     if(!messages.has(m.id))break
     if(parts.reduce((sum,b)=>sum+b.byteLength-28,0)!==f.size)throw Error()
     await set('film'+m.id,parts)
     if(!messages.has(m.id)){await del('film'+m.id);break}
     delete m.needsFilm;refreshHub(m)
     const video=$(m.id)?.querySelector('video')
     if(video&&roundNodes.get(video)?.near&&decoded.filter(Boolean).length===f.count){
      bindRound(video,new Blob(decoded,{type:playbackType(m)}))
     }
     api('drop',{received:true,id:f.id}).catch(()=>{})
    }
    $(m.id)?.classList.remove('transferring')
    const v=$(m.id)?.querySelector('video')
    if(v&&roundNodes.get(v)?.near)warmRound(v)
    return
   }catch(e){
    if(retry>=2&&!m.mine&&e?.status===404){
     $(m.id)?.classList.remove('transferring')
     m.missingFilm=true
     if($(m.id))warn('Не удалось загрузить кружок. Коснись его, чтобы повторить.')
     return
    }
    if(retry===1)warn('Повторяем передачу кружка…')
    if(m.mine)sent.clear()
    await wait27(Math.min(30000,1000*2**Math.min(5,retry)))
   }
  }
  if(m.mine)api('drop',{id:f.id}).catch(()=>{})
 })()
 moving.set(m.id,promise)
 promise.finally(()=>moving.delete(m.id))
}
function playbackType(m){
 return (m.mime||'').split(';')[0].trim()
}
function bindRound(v,blob){
 const item=roundNodes.get(v)
 if(!item||!v.isConnected||v.hasAttribute('src'))return
 item.m.url=URL.createObjectURL(blob);v.preload='auto';v.src=item.m.url
 const pending=item.pending
 item.pending=null
 if(pending&&pending.epoch===playEpoch&&visibleRounds.has(v)&&!document.hidden&&!rec)pending.play()
 else previewRound(v)
}
async function warmRound(v){
 const item=roundNodes.get(v)
 if(!item||item.m.needsFilm||item.loading||v.hasAttribute('src'))return
 const {m}=item
 item.loading=true
 try{
  const blob=await attachmentBlob(m)
  if(!item.near||!v.isConnected)return
  bindRound(v,blob)
 }catch{item.pending=null;if(v.isConnected)warn('Не удалось прочитать кружок')}
 finally{item.loading=false}
}
const nearRounds=new IntersectionObserver(items=>{
 for(const {target:v,isIntersecting} of items){
  const item=roundNodes.get(v)
  if(!item)continue
  item.near=isIntersecting
  if(!isIntersecting)item.pending=null
  clearTimeout(item.timer)
  if(isIntersecting)warmRound(v)
  else item.timer=setTimeout(()=>{
   if(item.near||watching===v||!item.m.url)return
   v.pause();v.removeAttribute('src');v.load()
   URL.revokeObjectURL(item.m.url);delete item.m.url
  },1800)
 }
},{root:$('stream'),rootMargin:'500px 0px'})
let liveFeed,feedTime=0,nextFeed=0,wakeAgain=false
async function connectFeed(){
 if(liveFeed||!token||document.hidden||Date.now()<nextFeed)return
 const controller=liveFeed=new AbortController()
 const timer=setTimeout(()=>controller.abort(),30000)
 let count=0
 try{
  const response=await fetch(API+'/events',{method:'POST',credentials:'omit',redirect:'error',headers:{'Content-Type':'application/json','X-Duo':token},body:'{}',signal:controller.signal})
  if(!response.ok||!response.body)throw Error()
  const reader=response.body.getReader()
  while(active&&!document.hidden){
   const {done,value}=await reader.read()
   if(done)break
   count++;feedTime=Date.now()
   if(value.includes(49)){if(busy)wakeAgain=true;else sync()}
  }
 }catch{}finally{
  controller.abort();clearTimeout(timer);liveFeed=null;feedTime=0
  nextFeed=Date.now()+(count<2?60000:300)
  if(active&&!document.hidden)setTimeout(connectFeed,count<2?61000:350)
 }
}
document.addEventListener('visibilitychange',()=>{if(document.hidden)liveFeed?.abort()})

// Long histories keep only lightweight message metadata in memory.
// Decrypt nearby media on demand and cap concurrent reads on iPhones.
const shelf=new WeakMap()
let mediaRead=Promise.resolve()
function bindMedia(el,blob){
 const item=shelf.get(el)
 if(!item||!el.isConnected||item.m.url)return
 const {m}=item
 m.url=URL.createObjectURL(blob)
 if(m.kind==='audio'){
  const audio=el.querySelector('audio')
  audio.src=m.url
  if(!item.wave){m.audioBlob=blob;waveReader.observe(el);item.wave=true}
 }else{
  const elements=el.querySelectorAll('.attachment')
  const pic=elements[0],stream=$('stream')
  pic.addEventListener(m.kind==='photo'?'load':'loadedmetadata',()=>{
   if(!el.isConnected||stream.hidden||!m.url)return
   const bottom=atEnd(),above=el.getBoundingClientRect().bottom<=readingArea().top
   const h=el.offsetHeight
   for(const node of elements){node.style.width='';node.style.height=''}
   if(bottom&&!replyPull?.isConnected)stream.scrollTop=stream.scrollHeight
   else if(above)stream.scrollTop+=el.offsetHeight-h
   scheduleEnd()
  },{once:true})
  for(const node of elements)node.src=m.url+(m.kind==='clip'?'#t=0.1':'')
 }
 if(item.pending===playEpoch&&!document.hidden&&!rec)item.open()
 item.pending=null
}
function readMedia(el){
 const item=shelf.get(el)
 if(!item||item.loading||item.m.url)return
 item.loading=true
 mediaRead=mediaRead.then(async()=>{
  const {m}=item
  try{
   if(!item.near||!el.isConnected)return
   const id='msg'+m.id
   const data=await open(id,await get(id))
   if(!item.near||!el.isConnected)return
   const bytes=await fileJob('decode',data.value)
   if(item.near)bindMedia(el,new Blob([bytes],{type:playbackType(m)}))
  }catch{
   item.pending=null
   if(el.isConnected&&item.near)warn('Не удалось открыть вложение. Коснись его, чтобы повторить.')
  }finally{item.loading=false}
 })
}
function releaseMedia(el){
 const item=shelf.get(el)
 if(!item||item.near||!item.m.url)return
 const {m}=item
 if(($('viewer').open&&$('viewer').dataset.id===m.id)||el.contains(playingVoice)){
  item.timer=setTimeout(()=>releaseMedia(el),3000);return
 }
 const audio=el.querySelector('audio')
 if(audio){
  if(m.audioBlob){waveReader.unobserve(el);delete m.audioBlob;item.wave=false}
  audio.removeAttribute('src');audio.load()
 }else{
  const nodes=el.querySelectorAll('.attachment')
  const w=nodes[0].offsetWidth,h=nodes[0].offsetHeight
  for(const p of nodes){
   if(w&&h){p.style.width=w+'px';p.style.height=h+'px'}
   p.removeAttribute('src');p.load?.()
  }
 }
 URL.revokeObjectURL(m.url);delete m.url
}
const nearMedia=new IntersectionObserver(items=>{
 for(const {target:el,isIntersecting} of items){
  const item=shelf.get(el)
  if(!item)continue
  item.near=isIntersecting
  clearTimeout(item.timer)
  if(item.near)readMedia(el)
  else{item.pending=null;item.timer=setTimeout(()=>releaseMedia(el),3500)}
 }
},{root:$('stream'),rootMargin:'650px 0px'})
function displayLength(duration,seconds){
 if(!Number.isFinite(seconds)||seconds<=0)return
 const n=Math.max(1,Math.round(seconds))
 duration.textContent=Math.floor(n/60)+':'+String(n%60).padStart(2,'0')
}
function recordingInfo(media,m,heart,stamp){
 const info=node('div','recordingInfo'),duration=node('span','recordLength')
 info.append(duration,heart,stamp)
 const display=seconds=>displayLength(duration,seconds)
 // Older messages have no saved length. Use the existing lazy player only.
 if(Number.isFinite(m.durationMs))display(m.durationMs/1000)
 const update=()=>display(media.duration)
 media.addEventListener('durationchange',update)
 media.addEventListener('loadedmetadata',update)
 media.addEventListener('ended',()=>{if(!duration.textContent)display(media.currentTime)})
 return info
}
function show(m,prepend=false){
 if(m.expiry&&m.expiry<=Date.now()){del('msg'+m.id);return}
 const s=$('stream'),stick=!prepend&&(s.scrollHeight-s.scrollTop-s.clientHeight<110||m.mine)
 messages.set(m.id,m)
 if(m.expiry)expiring.add(m.id)
 const el=node('div','msg'+(m.mine?' mine':''));el.id=m.id
 if(m.reply){
 const q=node('button','quote');q.dataset.ref=m.reply;quote(q,m.reply);el.append(q)
 }
 let single,blob
 if(m.kind==='document'){
  delete m.value
  el.classList.add('docMessage')
  el.append(documentRow(m))
 }
 else if(m.kind==='text'){const content=node('span','messageText');linkify(content,m.value);el.append(content)}
 else{
 if(m.kind!=='video'&&!m.lazy)blob=new Blob([raw(m.value)],{type:playbackType(m)})
 delete m.value
 if(m.kind==='video'){
 el.classList.add('circleMessage')
 const v=node('video','round')
 v.muted=true;v.defaultMuted=true;v.loop=true;v.autoplay=false;v.preload='none';v.playsInline=true;v.controls=false;v.disablePictureInPicture=true
 roundNodes.set(v,{m});nearRounds.observe(v)
 el.append(v);observer.observe(v)
 if(m.file){
  if(m.mine&&m.pending)el.classList.add('transferring')
  if(!m.mine&&!m.missingFilm&&(!prepend||m.needsFilm||moving.has(m.id))){
   el.classList.add('transferring')
   if(!prepend){m.needsFilm=true;transfer(m)}
  }
 }
 single=()=>{
  if(!v.isConnected||rec)return
  if(!v.hasAttribute('src')){
   if(m.missingFilm){
    delete m.missingFilm
    el.classList.add('transferring')
    transfer(m)
   }
   quiet(v)
   const item=roundNodes.get(v)
   item.near=true;item.pending={epoch:++playEpoch,play:single}
   warmRound(v);return
  }
  if(v.error)v.load()
  if(watching===v){shrink(v);return}
  quiet(v)
  watching=v
  const epoch=++playEpoch
  v.loop=false;v.muted=false
  if(v.currentTime>.075)v.currentTime=0
  // Invoke play in the original tap, before doing layout or pausing previews.
  v.play().catch(()=>{
   if(watching!==v||epoch!==playEpoch)return
   shrink(v);warn('Не удалось запустить кружок. Нажми ещё раз.')
  })
  for(const other of visibleRounds)if(other!==v&&!other.paused)other.pause()
  expandRound(el,v)
 }
 v.onended=()=>{if(v===watching)shrink(v)}
 }else if(m.kind==='audio'){
 const a=node('audio');a.preload='metadata'
 el.classList.add('voiceMessage')
 const voice=node('div','voice'),icon=node('span','playMark'),wave=node('div','wave')
 voice.append(icon,wave);el.append(a,voice)
 voice.setAttribute('role','button');voice.tabIndex=0
 const bars=Array.from({length:54},()=>node('i'))
 wave.append(...bars)
 function refresh(){
  const progress=a.currentTime/(a.duration||1)
  icon.classList.toggle('playing',!a.paused)
  voice.setAttribute('aria-label',a.paused?'Воспроизвести':'Пауза')
  bars.forEach((b,i)=>b.classList.toggle('heard',i<progress*bars.length))
 }
 voice.onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();single()}}
 a.ontimeupdate=a.onpause=a.onplay=refresh;refresh()
 a.onpause=a.onended=()=>{
  refresh()
  if(playingVoice===a&&a.paused){playingVoice=null;requestAnimationFrame(resumeRounds)}
 }
 single=()=>{
  if(rec)return
  if(!a.paused){a.pause();return}
  quiet(a);playEpoch++;playingVoice=a
  for(const v of visibleRounds)if(!v.paused)v.pause()
  if(a.error)a.load()
  a.play().catch(e=>{
   if(playingVoice!==a||e.name==='AbortError')return
   playingVoice=null;resumeRounds();warn('Не удалось воспроизвести голосовое. Попробуй ещё раз.')
  })
 }
 }else{
 el.classList.add('mediaMessage')
 const pic=node(m.kind==='photo'?'img':'video','attachment')
 if(m.kind==='photo')pic.decoding='async'
 pic.style.width='min(64vw,245px)';pic.style.height='min(44vw,175px)'
 if(m.kind==='clip'){pic.muted=true;pic.playsInline=true;pic.preload='metadata'}
 el.append(pic);if(m.kind==='clip')el.append(node('span','clipLabel','▶'))
 single=()=>{if(!el.classList.contains('fogged'))inspect(m)}
 }
 }
 const inline=!!single&&m.kind!=='video'
 if(inline){
  const item={m,open:single}
  shelf.set(el,item)
  single=()=>{
   if(!el.isConnected||rec||el.classList.contains('fogged'))return
   if(m.url)return item.open()
   item.near=true;item.pending=++playEpoch;readMedia(el)
  }
 }
 if(m.mine&&state.out.some(p=>p.id===m.id))el.classList.add('queued')
 const detail=node('small','',messageStamp(m))
 const heart=node('button','heart');heart.onclick=()=>like(m.id)
 const arrow=node('span','replyArrow')
 arrow.setAttribute('aria-hidden','true')
 arrow.innerHTML='<svg viewBox="0 0 24 24"><path d="M10 5 3 12l7 7v-4q8-1 11 4-1-10-11-10z"/></svg>'
 if(m.kind==='audio'||m.kind==='video')el.append(recordingInfo(el.querySelector('audio,video'),m,heart,detail),arrow)
 else el.append(detail,heart,arrow)
 if(prepend)s.prepend(el);else s.append(el);drawHeart(m.id);gestures(el,m,single)
 if(concealed(m)&&['text','photo'].includes(m.kind))mist(el,m)
 if(inline){
  if(blob)bindMedia(el,blob)
  nearMedia.observe(el)
 }
 if(!prepend)for(const q of s.querySelectorAll('button.quote:disabled'))if(q.dataset.ref===m.id)quote(q,m.id)
 if(stick)bottom()
 if(!prepend){refreshHub(m);scheduleEnd()}
}
// The scroller spans the viewport. Only its first and last items need clearance.
const chatStream=$('stream'),chatHeader=document.querySelector('#chat header'),composerBar=$('bar'),pinBar=$('pinned')
const expandChat=$('expandChat'),nameCapsule=$('nameCapsule')
function applyWideChat(wide){
 chatHeader.classList.toggle('floating',wide)
 nameCapsule.disabled=!wide
 if(wide)nameCapsule.setAttribute('aria-description','Нажми, чтобы вернуть верхнюю панель')
 else nameCapsule.removeAttribute('aria-description')
 for(const button of [expandChat,$('settings'),$('hubButton'),$('peerAvatar')])button.inert=wide
}
// Reflow can change line counts above the viewport. Keep the first visible
// message at its previous screen position without walking the entire history.
let wideAnchor
function toggleWideChat(wide,event){
 const stick=atEnd(),top=readingArea().top
 const rows=chatStream.children
 let lo=0,hi=rows.length
 while(!stick&&lo<hi){
  const mid=(lo+hi)>>1
  if(rows[mid].getBoundingClientRect().bottom<=top)lo=mid+1
  else hi=mid
 }
 if(rows[lo]?.getBoundingClientRect().top<top&&rows[lo+1]?.getBoundingClientRect().top<readingArea().bottom)lo++
 // A shorter preceding row may become fully visible. Reuse the same
 // anchor when toggling back without scrolling.
 const prev=wideAnchor?.row.deref()
 const anchor=prev?.parentElement===chatStream&&Math.abs(prev.getBoundingClientRect().top-wideAnchor.y)<2?prev:rows[lo]
 const y=anchor?.getBoundingClientRect().top
 const atStart=chatStream.scrollTop<=0
 applyWideChat(wide)
 syncInsets()
 if(stick)bottom()
 else if(atStart)chatStream.scrollTop=0
 else if(anchor)chatStream.scrollTop+=anchor.getBoundingClientRect().top-y
 wideAnchor=!stick&&!atStart&&anchor&&typeof WeakRef==="function"?{row:new WeakRef(anchor),y}:null
 if(!event.detail)(wide?nameCapsule:expandChat).focus({preventScroll:true})
 set('wideChat',wide).catch(()=>warn('Не удалось запомнить вид чата'))
}
for(const button of [expandChat,nameCapsule])button.onmousedown=e=>e.preventDefault()
expandChat.onclick=e=>toggleWideChat(true,e)
nameCapsule.onclick=e=>toggleWideChat(false,e)
let topInset=0,lowerInset=0
function readingArea(){
 const r=chatStream.getBoundingClientRect()
 return {top:r.top+topInset,bottom:r.bottom-lowerInset}
}
function atEnd(){
 return chatStream.scrollHeight-chatStream.clientHeight-chatStream.scrollTop<24
}
function syncInsets(){
 if(!chatStream.clientHeight)return
 const head=chatHeader.offsetHeight,top=head+(pinBar.hidden?0:pinBar.offsetHeight+4)
 const lower=composerBar.hidden?0:Math.round(chatStream.getBoundingClientRect().bottom-composerBar.getBoundingClientRect().top)
 const stick=atEnd(),y=chatStream.scrollTop,shift=top-topInset
 chatHeader.parentElement.style.setProperty('--headerH',head+'px')
 chatHeader.parentElement.style.setProperty('--barH',lower+'px')
 scheduleEnd()
 if(top===topInset&&lower===lowerInset)return
 topInset=top;lowerInset=lower
 chatStream.style.setProperty('--above',top+'px')
 chatStream.style.setProperty('--below',lower+'px')
 if(stick)bottom()
 else if(y>0)chatStream.scrollTop=y+shift
}
let insetFrame=0
function scheduleInsets(){
 if(!insetFrame)insetFrame=requestAnimationFrame(()=>{insetFrame=0;syncInsets()})
}
const layoutObserver=new ResizeObserver(scheduleInsets)
for(const element of [chatHeader,composerBar,pinBar,chatStream])layoutObserver.observe(element)
const endButton=$('toEnd')
let navigationRun=0,endFrame=0
function scheduleEnd(){
 if(endFrame)return
 endFrame=requestAnimationFrame(()=>{
  endFrame=0
  const gap=chatStream.scrollHeight-chatStream.clientHeight-chatStream.scrollTop
  const visible=!chatStream.hidden&&gap>48
  if(endButton.hidden!==visible)return
  endButton.hidden=!visible
  if(visible&&!matchMedia('(prefers-reduced-motion: reduce)').matches)
   endButton.animate([{opacity:0,translate:'0 7px',scale:.83},{opacity:1,translate:'0 0',scale:1}],{duration:165,easing:'ease-out'})
 })
}
chatStream.addEventListener('scroll',scheduleEnd,{passive:true})
for(const type of ['pointerdown','wheel'])chatStream.addEventListener(type,()=>{navigationRun++},{passive:true})
function bottom(){if(game||replyPull?.isConnected)return;chatStream.scrollTop=chatStream.scrollHeight;scheduleEnd()}
endButton.onmousedown=e=>e.preventDefault()
endButton.onclick=()=>{
 const run=++navigationRun
 if(matchMedia('(prefers-reduced-motion: reduce)').matches)return bottom()
 const start=performance.now(),from=chatStream.scrollTop
 // A short, bounded transition, even across many screens. Follow media resizing.
 function go(now){
  if(run!==navigationRun)return
  const end=chatStream.scrollHeight-chatStream.clientHeight
  const t=Math.max(0,1-(now-start)/235)
  if(!t)return bottom()
  chatStream.scrollTop=end-Math.min(end-from,chatStream.clientHeight*1.35)*t*t*t
  requestAnimationFrame(go)
 }
 requestAnimationFrame(go)
}
setInterval(()=>{
 for(const id of expiring){
  const m=messages.get(id)
  if(!m||m.expiry>Date.now())continue
  removeMessage(id)
  db.delMany(['msg'+id,'summary'+id,'film'+id],storage).catch(warn)
 }
},500)
async function queue(kind,value='',mime='',fog=false,reply=null,durationMs){
 if(kind==='hello'&&value?.wipe&&!acceptWipe(value.wipe,false))return
 if(kind==='publish'){
  const local=messages.get(value)
  if(!local?.pending)return
  const {id,time,mime,file,reply}=local
  const packet={id,time,kind:'video',durationMs:local.durationMs,expiry:0,value:'',mime,file,reply}
  const body=b64(Session.encrypt(session,enc.encode(JSON.stringify(packet))).serialise())
  state.out.push({id,body,expiry:0,alert:true})
  state.session=b64(session.serialise())
  await setMany([await seal('state',state),await seal('msg'+id,{...packet,mine:true})])
  delete local.pending;$(id)?.classList.add('queued')
  return
 }
 const control=kind==='edit'||kind==='delete'
 const m={kind,value,mime,durationMs,...(fog?{fog:true,sharedMist:true}:{}),time:Date.now(),expiry:0,id:slot+':'+crypto.randomUUID()}
 // Preserve a readable fallback for devices that haven't updated yet.
 if(kind==='document'){m.kind='text';m.doc=value;m.value='Файл · '+value.name}
 if(control){
  const original=messages.get(value)
  if(!original)return
  if(!original.mine){
   if(kind==='delete')await changeMessage(kind,value,'',false)
   return
  }
  if(kind==='edit'&&(original.kind!=='text'||!mime.trim()||mime.length>4000))return
  // Older clients safely ignore encrypted hello extensions instead of
  // rejecting an unknown message type and blocking subsequent deliveries.
  Object.assign(m,{kind:'hello',op:kind,target:value,value:mime,mime:'',expiry:original.expiry||0})
 }else if(kind==='heart'){
 if(!messages.has(value))return
 m.target=value;m.on=!state.hearts?.[value]?.me;m.expiry=messages.get(value).expiry
 }else if(reply&&messages.has(reply))m.reply=reply
 const body=b64(Session.encrypt(session,enc.encode(JSON.stringify(m))).serialise())
 if(kind==='hello'&&value?.playMode)acceptGame(value.playMode,slot)
 if(kind==='hello'&&value?.fixed)acceptPin(value.fixed,slot)
 if(kind==='hello'&&value?.card)state.myCard=value.card
 state.out.push({id:m.id,body,expiry:m.expiry,alert:!control&&!['hello','heart'].includes(kind)})
 if(control)return changeMessage(kind,value,mime,true)
 unpackDocument(m)
 if(kind==='heart')updateHeart(m,true)
 await commit(['hello','heart'].includes(kind)?null:{...m,mine:true})

}
async function receive(item){
 if(!state.seen.includes(item.id)){
 if(typeof item.body!=='string'||item.body.length>15800000)throw Error('Некорректный размер вложения')
 const env=P.message.Envelope.deserialise(raw(item.body))
 const store={load_prekey:async id=>id===1&&state.pre?PreKey.deserialise(raw(state.pre)):undefined,delete_prekey:async id=>id}
 let data,next
 if(!session){[next,data]=await Session.init_from_message(identity,store,env)}
 else{next=Session.deserialise(identity,session.serialise());data=await next.decrypt(store,env)}
 if(next.remote_identity.fingerprint()!==PreKeyBundle.deserialise(raw(peer.bundle)).identity_key.fingerprint())throw Error('Ключ не совпадает')
 const m=JSON.parse(dec.decode(data))
 if(m.file&&!(m.kind==='video'&&typeof m.file.id==='string'&&/^[a-f0-9-]{36}$/.test(m.file.id)&&Number.isInteger(m.file.count)&&m.file.count>0&&m.file.count<=80&&Number.isInteger(m.file.size)&&m.file.size>0&&m.file.size<=8000000&&typeof m.file.secret==='string'&&m.file.secret.length===44))throw Error('Неверные данные видео')
 if(m.id!==item.id||!['hello','text','audio','video','photo','clip','heart'].includes(m.kind))throw Error('Ошибка проверки конверта')
 unpackDocument(m)
 session=next;state.pre=null;state.seen.push(item.id);state.seen=state.seen.slice(-512)
 if(m.kind==='heart')updateHeart(m,false)
 if(m.kind==='hello'&&m.value?.playMode){
  acceptGame(m.value.playMode,3-slot)
  await commit();scheduleGame();return
 }
 if(m.kind==='hello'&&m.value?.toss){
  await commit();incomingThrow(m.value.toss,m.time);return
 }
 if(m.kind==='hello'&&m.value?.wipe)acceptWipe(m.value.wipe,true)
 if(m.kind==='hello'&&m.value?.fixed)acceptPin(m.value.fixed,3-slot)
 if(m.kind==='hello'&&m.value?.card&&validCard(m.value.card)){
  state.otherCard=m.value.card
  await commit();refreshCards()
  for(const q of $('stream').querySelectorAll('button.quote'))quote(q,q.dataset.ref)
 }else if(m.kind==='hello'&&m.value?.askCard&&state.myCard){
  await queue('hello',{card:state.myCard})
 }else if(m.kind==='hello'&&m.op)await changeMessage(m.op,m.target,m.value,false)
 else await commit(['hello','heart'].includes(m.kind)?null:{...m,mine:false})
 }

}
let canExchange=false,peerChanged=false,draining=false,nextSend=0,sendFailures=0,nextPoll=0,pollFailures=0
function backoff(failures){return Math.min(30000,900*2**Math.min(6,failures-1))}
function unavailableStatus(){
 if(!active)return
 $('status').classList.remove('live')
 $('status').textContent=state.out.length?'Нет связи · отправим позже':'Восстанавливаем связь…'
}
async function drain(){
 if(draining||!active||!token||!canExchange||document.hidden||Date.now()<nextSend)return
 draining=true
 try{
  while(active&&token&&canExchange&&!document.hidden){
   // Wait for the previous write transaction, not for a poll or an ACK.
   const packet=await writeLocal(()=>state.out[0])
   if(!packet||!active||!canExchange)break
   if(!packet.expiry||packet.expiry>Date.now())await api('send',packet)
   await writeLocal(async()=>{
    if(state.out[0]?.id!==packet.id)return
    state.out.shift()
    await commit()
    $(packet.id)?.classList.remove('queued')
   })
   nextSend=sendFailures=0
  }
 }catch(e){
  const delay=backoff(++sendFailures)
  nextSend=Date.now()+delay
  if(e.offline)unavailableStatus()
  else if(sendFailures===1)warn(e)
  setTimeout(drain,delay+10)
 }finally{
  draining=false
  if(active&&canExchange&&state.out.length&&nextSend<=Date.now()&&!document.hidden)setTimeout(drain,0)
 }
}
async function sync(verify=false){
 if(!active||document.hidden)return
 if(busy){if(verify)setTimeout(()=>sync(true),100);else wakeAgain=true;return}
 if(!verify&&Date.now()<nextPoll)return
 busy=true
 try{
 if(!token){
  if(!reconnect||Date.now()<retryAt)return
  retryAt=Date.now()+14000
  try{
   const restored=await api('auth',await open('renew',renewProof))
   if(!active)return
   if(restored.slot!==slot)throw Error('Аккаунт изменился')
   token=restored.token;reconnect=null;beat(true)
  }catch(e){
   if(!e.offline){reconnect=null;$('status').textContent='Нужно войти снова';warn('Не удалось подтвердить вход. История сохранена на устройстве.')}
   return
  }
 }
 const r=await api('poll')
 if(!active)return
 lastPresence={online:r.online,lastSeen:r.lastSeen,left:r.left,typing:r.typing,received:Date.now()}
 if($('presenceCard').open)renderPresence()
 if((state.pin&&r.peer?.bundle!==state.pin)||(peer&&peer.bundle!==r.peer?.bundle)){
  canExchange=mediaReady=false;peerChanged=true
  throw Error('Ключ изменился. Обмен остановлен.')
 }
 if(!r.peer){$('status').textContent='Ожидание регистрации';return}
 if(state.peerName!==r.peer.name){state.peerName=r.peer.name;refreshCards()}
 peer=r.peer;$('who').textContent=displayName(peer.name)
 if(!state.pin){
 const bundle=PreKeyBundle.deserialise(raw(peer.bundle))
 if(bundle.verify()!=='Valid')throw Error('Недействительная подпись')
 if(!verify){
 const ordered=slot===1?[profile.bundle,peer.bundle]:[peer.bundle,profile.bundle]
 const digest=await sub.digest('SHA-256',enc.encode(JSON.stringify(ordered)))
 $('digits').textContent=Array.from(new Uint8Array(digest).slice(0,16),v=>v.toString(16).padStart(2,'0')).join('').match(/.{4}/g).join(' ').toUpperCase()
 $('heading').textContent='Сверьте код лично';$('hint').textContent='Все восемь групп на ваших экранах должны совпасть. Если есть различия, закройте чат.';$('verify').hidden=false;$('status').textContent='Проверка устройств';return
 }
 state.pin=peer.bundle
 if(slot===1){session=Session.init_from_prekey(identity,bundle);state.pre=null;await queue('hello')}else await commit()
 }
 canExchange=true;peerChanged=false
 if(r.media===27){
  mediaReady=!!r.peerMedia
  connectFeed()
  if(!resumed27){
   resumed27=true
   for(const m of messages.values())if(m.file&&(m.mine?m.pending:m.needsFilm))transfer(m)
  }
 }
 if(state.out.length)drain()
 function displayChat(){
 if(session){
 if(!preparing)preparePush()
 if(!$('pair').hidden||($('bar').hidden&&!rec)){$('pair').hidden=true;$('stream').hidden=false;$('bar').hidden=false;bottom()}
 $('status').textContent=r.typing?'печатает':r.online?(slot===2?'любимый в сети':'любимая в сети'):'оффлайн, скучаю по тебе ❤️'
 $('status').classList.toggle('live',!!r.online)
 }else{$('verify').hidden=true;$('digits').textContent='';$('heading').textContent='Код подтверждён';$('hint').textContent='Ждём подтверждения на первом iPhone.'}
 }
 // Restore a verified chat even while the next attachment is being processed.
 displayChat()
 if(r.item){
  try{
   await writeLocal(()=>receive(r.item))
   if(active)await api('ack',{id:r.item.id})
  }
  catch(e){
   if(!session){$('heading').textContent='Не удалось принять сообщение';$('hint').textContent='Оно осталось в очереди. Повторяем попытку.'}
   if(e.message==='Field too long')throw Error('Слишком большое вложение. Сообщение сохранено в очереди.')
   throw e
  }
  displayChat()
 }
 if(session&&!state.askedCard)await writeLocal(async()=>{
  state.askedCard=true
  await queue('hello',{askCard:true})
 })
 if(state.out.length)drain()
 nextPoll=pollFailures=0
 if(r.item)setTimeout(()=>sync(),40)
 }catch(e){
  nextPoll=Date.now()+backoff(++pollFailures)
  if(e.offline)unavailableStatus()
  else{$('status').textContent='Обмен приостановлен';if(pollFailures===1)warn(e)}
 }finally{busy=false;if(wakeAgain){wakeAgain=false;setTimeout(()=>sync(),40)}}
}
$('verify').onclick=()=>sync(true)
window.addEventListener('online',()=>{
 retryAt=nextSend=nextPoll=0;beat(true);sync();drain()
})
let resumed27=false
setInterval(()=>{
 if(!active||document.hidden)return
 if(state.out.length)drain()
 if(Date.now()-feedTime>6500||pollFailures)sync()
},2100)
function takeReply(){
 const ref=target
 if(ref)replyTo(null)
 return ref
}
async function send(kind,value='',mime='',fog=false,reply,durationMs){
 if(!active||!session)throw Error('Сначала подтвердите подключение к чату')
 if(peerChanged||(!token&&!reconnect))throw Error('Обмен приостановлен')
 const ref=reply===undefined&&['text','audio','video','photo','clip'].includes(kind)?takeReply():reply
 try{
  await writeLocal(()=>queue(kind,value,mime,fog,ref,durationMs))
 }catch(e){
  if(ref&&!target&&messages.has(ref))replyTo(ref)
  throw e
 }
 if(!token)unavailableStatus()
 else drain()
}
// Native soft wrapping keeps the draft, caret, pasted text and undo stack intact.
// Limit native wrapping by measuring the text in the unchanged system font.
// Never insert formatting into the draft, even when copying or sending a URL.
const draftMeasure=document.createElement('canvas').getContext('2d')
const units=typeof Intl.Segmenter==='function'?new Intl.Segmenter('ru',{granularity:'grapheme'}):null
let lastDraft='',lastFont='',draftLimit=Infinity
function wrapLimit(line){
 const text=line.value
 if(text.length<=36){lastDraft='';draftLimit=Infinity;return Infinity}
 const style=getComputedStyle(line)
 const font=style.fontWeight+' '+style.fontSize+' '+style.fontFamily
 if(lastDraft===text&&lastFont===font)return draftLimit
 draftMeasure.font=font
 const append=font===lastFont&&text.startsWith(lastDraft)
 let width=append?draftLimit:Infinity
 const offsets=[]
 for(const {index,segment} of units?units.segment(text):Array.from(text.matchAll(/./gs),m=>({index:m.index,segment:m[0]}))){
  if(segment==='\n'){offsets.length=0;continue}
  offsets.push(index)
  if(offsets.length<37)continue
  const start=offsets.shift(),end=index+segment.length
  if(append&&end<=lastDraft.length)continue
  width=Math.min(width,draftMeasure.measureText(text.slice(start,end)).width)
 }
 lastDraft=text;lastFont=font;draftLimit=width
 return width
}
function fitDraft(){
 const line=$('line'),box=$('draftBox'),stream=$('stream')
 if(!box.clientWidth||line.selectionStart!==line.selectionEnd)return
 const stick=stream.scrollHeight-stream.scrollTop-stream.clientHeight<24
 const limit=wrapLimit(line)
 line.style.maxWidth=Number.isFinite(limit)?Math.max(4,limit+4-0.5)+'px':''
 const top=line.scrollTop,end=line.selectionEnd===line.value.length
 line.style.height='22px'
 const height=Math.min(132,Math.max(22,line.scrollHeight))
 line.style.height=height+'px'
 line.scrollTop=end?line.scrollHeight:top
 if(stick)bottom()
}
$('draftBox').onclick=e=>{if(e.target===$('draftBox'))$('line').focus()}
let draftWidth=0
new ResizeObserver(([entry])=>{
 const w=entry.contentRect.width
 if(w!==draftWidth){draftWidth=w;requestAnimationFrame(fitDraft)}
}).observe($('draftBox'))
$('line').oninput=()=>{typingUntil=!game&&$('line').value.trim()?Date.now()+4500:0;beat();$('send').hidden=!$('line').value.trim();$('mic').hidden=$('camera').hidden=!$('send').hidden;fitDraft()}
$('compose').onsubmit=async e=>{
 e.preventDefault();const v=$('line').value.trim();if(!v||playCommand(v))return
 // Dismiss the iOS keyboard within the send gesture, before any async work.
 $('line').blur()
 $('line').value='';$('line').oninput()
 const fog=takeFog()
 try{await send('text',v,'',fog)}catch(err){
  if(fog)setFog(true)
  if(!$('line').value){$('line').value=v;$('line').oninput()}
  warn(err)
 }
}
// Only the switch is durable. Physics runs on temporary copies in a separate layer.
let game=null,gameBusy=false,gameTimer,gameLoading=false,lastThrow=-Infinity
function acceptGame(x,by){
 if(!x||x.by!==by||typeof x.on!=='boolean'||!Number.isSafeInteger(x.n)||x.n<1||x.n>1e12)return
 const prev=state.playMode
 // A simultaneous exit wins, then use the same device order on both sides.
 if(prev&&(x.n<prev.n||x.n===prev.n&&(x.on!==prev.on?x.on:x.by<=prev.by)))return
 state.playMode={on:x.on,n:x.n,by}
}
function scheduleGame(delay=0){
 clearTimeout(gameTimer)
 gameTimer=setTimeout(reconcileGame,delay)
}
async function setGame(on){
 if(gameBusy||!session||!active)return
 gameBusy=true
 try{
  await writeLocal(async()=>{
   if(!!state.playMode?.on===on)return
   if(peerChanged||(!token&&!reconnect)){
    if(on)throw Error('Нет связи для запуска игры')
    state.playMode={n:state.playMode.n+1,on:false,by:slot}
    await commit()
    warn('Режим выключен здесь. Нет связи с собеседником.')
    return
   }
   await queue('hello',{playMode:{n:(state.playMode?.n||0)+1,on,by:slot}})
  })
  drain()
 }catch(err){warn(err)}
 finally{gameBusy=false;scheduleGame()}
}
function playCommand(text){
 const word=text.toLowerCase(),playing=game||gameBusy||state?.playMode?.on
 if(!playing&&word!=='vzlom')return false
 if(word!=='vzlom'&&word!=='love')return true
 if(!session||!active||rec||gameBusy)return true
 const line=$('line')
 line.value='';line.oninput()
 if(word==='vzlom'&&!playing)setGame(true)
 if(word==='love'&&playing)setGame(false)
 return true
}
function transmitThrow(id,x,y,vx,vy){
 if(!game||gameBusy||!token||!canExchange||peerChanged||document.hidden||state.out.length||performance.now()-lastThrow<240)return
 lastThrow=performance.now()
 const {n,by}=state.playMode
 const toss={n,by,id,x,y,vx,vy}
 // Skip optional motion if a real message is waiting. Never modify a queued packet.
 writeLocal(async()=>{
  if(game&&state.playMode?.on&&state.playMode.n===n&&state.playMode.by===by&&!state.out.length&&token&&canExchange)
   await queue('hello',{toss})
 }).then(()=>drain()).catch(()=>{})
}
function incomingThrow(t,at){
 if(!game||!state.playMode?.on||document.hidden||t?.n!==state.playMode.n||t.by!==state.playMode.by||
    typeof t.id!=='string'||!Number.isFinite(at)||Math.abs(Date.now()-at)>8000||
    ![t.x,t.y,t.vx,t.vy].every(Number.isFinite)||t.x<0||t.x>1||t.y<0||t.y>1)return
 const current=game
 requestAnimationFrame(()=>{if(game===current)current.toss?.(t)})
}
function visiblePieces(){
 const {top,bottom}=readingArea(),rows=chatStream.children,items=[]
 let lo=0,hi=rows.length
 while(lo<hi){
  const mid=(lo+hi)>>1
  if(rows[mid].getBoundingClientRect().top<bottom)lo=mid+1
  else hi=mid
 }
 for(let i=lo-1;i>=0&&items.length<15;i--){
  const el=rows[i],round=el.classList.contains('circleMessage')
  const r=(round?el.querySelector('.round'):el).getBoundingClientRect()
  if(r.bottom<=top)break
  if(!el.matches('.msg')||!r.width||!r.height)continue
  const piece=node('div','fallPiece'),copy=el.cloneNode(true)
  piece.append(copy)
  copy.removeAttribute('id');copy.inert=true
  copy.classList.remove('pulling','watching','lit')
  copy.removeAttribute('style')
  copy.style.fontSize=getComputedStyle(el).fontSize
  if(el.classList.contains('fogged')){
   // Never copy the clear content of a sealed image or message into the scene.
   copy.replaceChildren()
  }else{
   copy.querySelectorAll('audio,.replyArrow').forEach(n=>n.remove())
   if(round)copy.querySelectorAll('.quote,.recordingInfo').forEach(n=>n.remove())
   const source=el.querySelector('video'),v=copy.querySelector('video')
   if(v){
    const still=node('canvas',v.className),box=source.getBoundingClientRect()
    still.width=Math.max(1,Math.round(box.width));still.height=Math.max(1,Math.round(box.height))
    if(source.readyState>=2)try{still.getContext('2d').drawImage(source,0,0,still.width,still.height)}catch{}
    v.replaceWith(still)
   }
  }
  piece.style.width=r.width+'px';piece.style.height=r.height+'px'
  if(round)piece.classList.add('rolling')
  items.push({el,piece,r,round})
 }
 return items.reverse()
}
function restoreChat(){
 const g=game
 if(!g)return
 game=null
 g.stop?.()
 g.board.remove()
 chat.classList.remove('playingGame')
 chatStream.inert=chatHeader.inert=false
 applyWideChat(g.wide)
 const line=$('line')
 line.blur();line.value=g.draft
 line.setSelectionRange(g.start,g.end)
 line.oninput();syncInsets()
 if(g.endOfChat)bottom()
 else if(g.anchor?.el.isConnected)chatStream.scrollTop+=g.anchor.el.getBoundingClientRect().top-g.anchor.r.top
 else chatStream.scrollTop=g.scroll
 if(!reduceReplyMotion.matches){
  for(const item of g.items){
   if(!item.el.isConnected||!item.body)continue
   const dest=item.el.getBoundingClientRect(),pos=item.body.position
   item.el.animate([{transform:'translate('+(g.left+pos.x-dest.left-dest.width/2)+'px,'+(g.top+pos.y-dest.top-dest.height/2)+'px) rotate('+item.body.angle+'rad) scale('+g.scale+')'},{transform:'none'}],{duration:420,easing:'cubic-bezier(.22,.85,.25,1.08)'})
  }
 }
 resumeRounds();scheduleEnd()
}
function gameFailure(e){
 console.error('Game stopped',e)
 restoreChat()
 if(state?.playMode?.on)setGame(false)
}
async function reconcileGame(){
 if(!active||!session)return
 if(!state.playMode?.on){restoreChat();return}
 if(game||gameLoading)return
 if(document.hidden||rec||chatStream.hidden||!portrait.hidden||!attachments.hidden||choosing||document.querySelector('dialog[open]')){
  scheduleGame(350);return
 }
 gameLoading=true
 try{
  const {default:physics}=await import('matter-js')
  if(!active||!state.playMode?.on||game)return
  const items=visiblePieces(),board=node('div','playBoard'),line=$('line')
  game={items,board,wide:chatHeader.classList.contains('floating'),draft:line.value,start:line.selectionStart,end:line.selectionEnd,
   scroll:chatStream.scrollTop,endOfChat:atEnd(),anchor:items[0]}
  navigationRun++;playEpoch++;quiet()
  for(const v of visibleRounds)v.pause()
  line.blur();line.value='';line.oninput()
  chatStream.inert=chatHeader.inert=true
  chat.classList.add('playingGame')
  applyWideChat(true)
  board.setAttribute('aria-hidden','true')
  board.append(...items.map(i=>i.piece));chat.append(board)
  syncInsets()
  runPhysics(game,physics)
 }catch(e){gameFailure(e)}
 finally{gameLoading=false}
}
function runPhysics(g,{Engine,Composite,Body,Bodies,Constraint,Sleeping}){
 const {items,board}=g
 const engine=Engine.create({enableSleeping:true,positionIterations:9,velocityIterations:6})
 const world=engine.world
 const clamp=(n,min,max)=>Math.max(min,Math.min(max,n))
 let width,height,walls=[],drag,frame,last=0,acc=0
 function release(send=false){
  if(!drag)return
  const {item,joint}=drag,b=item.body
  Composite.remove(world,joint)
  item.piece.classList.remove('held')
  drag=null
  if(send)transmitThrow(item.el.id,clamp(b.position.x/width,0,1),clamp(b.position.y/height,0,1),b.velocity.x/width,b.velocity.y/height)
 }
 function resize(){
  const rect=board.getBoundingClientRect()
  if(!rect.width||!rect.height)return
  g.left=rect.left;g.top=rect.top
  if(width===rect.width&&height===rect.height)return
  release()
  const oldW=width,oldH=height,oldScale=g.scale
  width=rect.width;height=rect.height
  const area=items.reduce((sum,i)=>sum+i.r.width*i.r.height,0)
  g.scale=Math.min(.94,Math.sqrt(.59*width*height/Math.max(1,area)),...items.map(({r,round})=>.92*Math.min(width,height)/(round?r.width:Math.hypot(r.width,r.height))))
  for(const wall of walls)Composite.remove(world,wall)
  const wall=(x,y,w,h)=>Bodies.rectangle(x,y,w,h,{isStatic:true,friction:.5})
  walls=[wall(-60,height/2,120,height+240),wall(width+60,height/2,120,height+240),wall(width/2,-60,width,120),wall(width/2,height+60,width,120)]
  Composite.add(world,walls)
  items.forEach((item,i)=>{
   const {r}=item,w=r.width*g.scale,h=r.height*g.scale
   if(!item.body){
    const x=clamp(r.left+r.width/2-rect.left,w/2,width-w/2),y=clamp(r.top+r.height/2-rect.top,h/2,height-h/2)
    item.body=item.round?Bodies.circle(x,y,w/2,{restitution:.48,friction:.3,frictionAir:.008},36):Bodies.rectangle(x,y,w,h,{chamfer:{radius:Math.min(12,h/4,w/4)},restitution:.34,friction:.44,frictionAir:.012})
    Body.setVelocity(item.body,{x:i%2?1.4:-1.4,y:0})
    Body.setAngularVelocity(item.body,(i%2?1:-1)*.025)
    Composite.add(world,item.body)
   }else{
    const b=item.body
    Body.scale(b,g.scale/oldScale,g.scale/oldScale)
    Body.setPosition(b,{x:b.position.x*width/oldW,y:b.position.y*height/oldH})
    Sleeping.set(b,false)
   }
  })
  paint();wake()
 }
 function paint(){
  for(const {body:b,piece,r,round} of items){
   // The collision hull has rounded corners. Keep even the outermost
   // rotated corner above the input bar when the keyboard moves the floor.
   const halfH=round?r.height*g.scale/2:(Math.abs(Math.sin(b.angle))*r.width+Math.abs(Math.cos(b.angle))*r.height)*g.scale/2
   const y=clamp(b.position.y,halfH,height-halfH)
   piece.style.transform='translate3d('+(b.position.x-r.width/2)+'px,'+(y-r.height/2)+'px,0) rotate('+b.angle+'rad) scale('+g.scale+')'
  }
 }
 function wake(){if(!frame)frame=requestAnimationFrame(loop)}
 function loop(time){
  frame=0
  if(game!==g)return
  try{
   acc+=Math.min(50,last?time-last:17);last=time
   while(acc>=1000/120){
    for(const {body:b} of items){
     if(b.speed>23)Body.setSpeed(b,23)
     if(Math.abs(b.angularVelocity)>.22)Body.setAngularVelocity(b,Math.sign(b.angularVelocity)*.22)
    }
    Engine.update(engine,1000/120);acc-=1000/120
   }
   paint()
   if(drag||items.some(i=>!i.body.isSleeping))wake()
   else last=0
  }catch(e){gameFailure(e)}
 }
 function point(e){return {x:clamp(e.clientX-g.left,0,width),y:clamp(e.clientY-g.top,0,height)}}
 board.onpointerdown=e=>{
  if(drag||e.button!==0||!e.isPrimary)return
  const item=items.find(i=>i.piece===e.target)
  if(!item)return
  e.preventDefault()
  const b=item.body,p=point(e)
  board.setPointerCapture(e.pointerId)
  Sleeping.set(b,false)
  const joint=Constraint.create({pointA:p,bodyB:b,pointB:{x:p.x-b.position.x,y:p.y-b.position.y},length:0,stiffness:.24,damping:.22})
  drag={item,joint,id:e.pointerId}
  Composite.add(world,joint);item.piece.classList.add('held');wake()
 }
 board.onpointermove=e=>{if(drag?.id===e.pointerId)drag.joint.pointA=point(e)}
 board.onpointerup=board.onpointercancel=board.onlostpointercapture=e=>{
  if(drag?.id===e.pointerId)release(e.type==='pointerup')
 }
 g.toss=t=>{
  const b=items.find(i=>i.el.id===t.id)?.body
  if(!b||drag?.item.body===b)return
  Sleeping.set(b,false)
  const dx=(b.bounds.max.x-b.bounds.min.x)/2,dy=(b.bounds.max.y-b.bounds.min.y)/2
  Body.setPosition(b,{x:clamp(t.x*width,dx,width-dx),y:clamp(t.y*height,dy,height-dy)})
  Body.setVelocity(b,{x:clamp(t.vx*width,-20,20),y:clamp(t.vy*height,-20,20)})
  wake()
 }
 g.remove=id=>{
  const index=items.findIndex(i=>i.el.id===id)
  if(index<0)return
  const item=items[index]
  if(drag?.item===item)release()
  Composite.remove(world,item.body);item.piece.remove();items.splice(index,1);wake()
 }
 const observer=new ResizeObserver(resize)
 g.stop=()=>{observer.disconnect();cancelAnimationFrame(frame);Composite.clear(world,false);Engine.clear(engine)}
 resize();observer.observe(board)
}

let rec,cancelCapture
const release=stream=>stream?.getTracks().forEach(t=>t.stop())
let exitMotion
function trackRecording(e,finish){
 const panel=$('record'),holder=$('bar'),id=e.pointerId
 const initialX=e.clientX,initialY=e.clientY
 const listeners=new AbortController(),options={capture:true,signal:listeners.signal}
 const leftLimit=Math.min(84,innerWidth*.21)
 let active=true,paintFrame=0,left=0,up=0
 function detach(){
  active=false;listeners.abort();cancelAnimationFrame(paintFrame)
  panel.classList.remove('holding','sliding','lifting')
  panel.style.removeProperty('--pull');panel.style.removeProperty('--lift')
 }
 function cancel(){
  if(!active)return
  detach();finish(true)
 }
 function render(){
  paintFrame=0
  panel.classList.toggle('sliding',left>10)
  panel.classList.toggle('lifting',up>10)
  panel.style.setProperty('--pull',-left*.63+'px')
  panel.style.setProperty('--lift',-up*.62+'px')
 }
 function move(ev){
  if(ev.pointerId!==id||!active)return
  const dx=Math.max(0,initialX-ev.clientX),dy=Math.max(0,initialY-ev.clientY)
  left=dx>=dy?dx:0;up=dy>dx?dy:0
  if(left>=leftLimit){panel.classList.add('swiped');cancel();return}
  if(up>=64){
   detach()
   $('finish').animate([{translate:'0 -38px',scale:.94},{translate:'0 4px',scale:1.04,offset:.7},{translate:'0 0',scale:1}],{duration:245,easing:'ease-out'})
   return
  }
  if(!paintFrame)paintFrame=requestAnimationFrame(render)
 }
 // Capture on the footer: its child composer becomes inert during recording.
 panel.classList.add('holding')
 try{holder.setPointerCapture(id)}catch{}
 window.addEventListener('pointermove',move,options)
 window.addEventListener('pointerup',ev=>{
  if(ev.pointerId!==id)return
  move(ev)
  if(active){detach();finish(false)}
 },options)
 window.addEventListener('pointercancel',ev=>{if(ev.pointerId===id)cancel()},options)
 holder.addEventListener('lostpointercapture',ev=>{if(ev.target===holder&&ev.pointerId===id)cancel()},options)
 // Blurring a focused composer is part of recording startup.
 window.addEventListener('blur',cancel,{signal:listeners.signal})
 window.addEventListener('pagehide',cancel,options)
 return detach
}
// Keep a short-lived mono backup only during a voice capture. Some WebKit
// sessions end without a usable final dataavailable event.
function voiceBackup(){
 const context=new AudioContext(),frames=[]
 context.resume().catch(()=>{})
 let mic,processor,ended=false
 return {
  attach(stream){
   if(context.state!=='running')context.resume().catch(()=>{})
   mic=context.createMediaStreamSource(stream)
   processor=context.createScriptProcessor(2048,1,1)
   processor.onaudioprocess=e=>{
    if(!ended&&frames.length*2048<context.sampleRate*61)frames.push(e.inputBuffer.getChannelData(0).slice())
   }
   mic.connect(processor)
   // Output remains zero, so the microphone never echoes.
   processor.connect(context.destination)
  },
  freeze(){ended=true},
  close(){
   if(processor)processor.onaudioprocess=null
   processor?.disconnect();mic?.disconnect();context.close().catch(()=>{})
  },
  wav(){
   const rate=context.sampleRate,stride=Math.max(1,Math.ceil(rate/24000))
   const count=Math.floor(frames.length*2048/stride)
   if(!count)return null
   const buf=new ArrayBuffer(44+count*2),view=new DataView(buf)
   const tag=(i,s)=>new Uint8Array(buf,i,4).set(enc.encode(s))
   const u32=(i,v)=>view.setUint32(i,v,true),u16=(i,v)=>view.setUint16(i,v,true)
   const hz=Math.round(rate/stride)
   tag(0,'RIFF');u32(4,buf.byteLength-8);tag(8,'WAVE');tag(12,'fmt ')
   u32(16,16);u16(20,1);u16(22,1);u32(24,hz);u32(28,hz*2);u16(32,2);u16(34,16)
   tag(36,'data');u32(40,count*2)
   for(let i=0,j=0;i<count;i++){
    let sum=0
    for(let n=0;n<stride;n++,j++)sum+=frames[j>>11][j&2047]
    view.setInt16(44+2*i,Math.max(-1,Math.min(1,sum/stride))*32767,true)
   }
   return new Blob([buf],{type:'audio/wav'})
  }
 }
}
// The recording controls can disappear before the synthetic click arrives.
let consumeControlTap=false
document.addEventListener('pointerdown',e=>{
 if(e.isPrimary)consumeControlTap=!!e.target.closest('#cancel,#finish')
},true)
document.addEventListener('click',e=>{
 if(!consumeControlTap||!e.detail)return
 consumeControlTap=false
 if(e.target.closest('#record'))return
 e.preventDefault();e.stopImmediatePropagation()
},true)
async function record(video,press){
 if(game||rec||!active)return
 const preview=$('preview'),flip=$('flip'),panel=$('record')
 let source,feed,output,recorder,tick,frame,canvas,ctx,closing=false,closed=false,front=true,discard=false,switching=false
 let detach=()=>{},returning=false
 const chunks=[]
 let stage,backup,stopTimer,reply,publishRecording,reviewing=false,finalized=false,sendRequested=false
 const pause=$('pauseRec'),torch=$('torch'),compose=$('compose'),ring=$('ring').querySelector('circle')
 let progress,pausedAt=0,pausedTime=0,durationMs,started=0,readyTimer,cancelReady
 const size=540
 const constraints=mode=>({facingMode:mode,width:{ideal:960,max:1280},height:{ideal:720,max:1280},frameRate:{ideal:30,max:30}})
 function paint(){
  const w=preview.videoWidth,h=preview.videoHeight,d=Math.min(w,h)
  if(preview.readyState<2||!d||pausedAt)return
  ctx.setTransform(front?-1:1,0,0,1,front?size:0,0)
  ctx.drawImage(preview,(w-d)/2,(h-d)/2,d,d,0,0,size,size)
 }
 function cancelFrames(){
  if(frame!=null){
   if(preview.cancelVideoFrameCallback)preview.cancelVideoFrameCallback(frame)
   else cancelAnimationFrame(frame)
  }
  frame=null
  cancelReady?.()
 }
 // The preview always displays the device track. Only the outgoing square
 // needs a canvas so changing cameras never replaces the recorder track.
 function pump(){
  if(closing)return
  paint()
  frame=preview.requestVideoFrameCallback?preview.requestVideoFrameCallback(pump):requestAnimationFrame(pump)
 }
 function restoreComposer(){
  if(returning)return
  returning=true;detach()
  compose.inert=false;$('bar').classList.remove('capturing')
  panel.classList.add('leaving')
  const swipe=panel.classList.contains('swiped')
  const motion=exitMotion=panel.animate([
   {opacity:1,translate:swipe?'-40px 0':'0 0'},
   {opacity:0,translate:swipe?'-115px 0':'0 4px'}
  ],{duration:swipe?185:145,easing:'ease-out',fill:'forwards'})
  motion.onfinish=()=>{
   if(exitMotion!==motion)return
   panel.hidden=true;motion.cancel();exitMotion=null
  }
 }
 function releaseCamera(){
  cancelFrames()
  release(feed);release(output);release(source);preview.srcObject=null
  panel.classList.remove('screenLight')
  torch.setAttribute('aria-pressed','false')
 }
 function cleanup(){
  if(closed)return
  closed=true;closing=true;clearTimeout(stopTimer);clearInterval(tick);progress?.cancel()
  backup?.close();backup=null
  releaseCamera()
  canvas?.remove()
  restoreComposer()
  rec=false;cancelCapture=null;beat();resumeRounds()
 }
 function chooseRecording(remove){
  if(!reviewing||closed||sendRequested)return
  if(remove){
   discard=true;chunks.length=0;stage?.cancel();cleanup()
   return
  }
  sendRequested=true
  $('finish').disabled=$('cancel').disabled=true
  reply=takeReply()
  if(finalized)publishRecording()
 }
 function stop(cancel,atLimit=false){
  if(closing)return
  closing=true;discard=cancel;clearInterval(tick)
  reviewing=video&&!cancel&&(atLimit||(pausedAt||performance.now())-started-pausedTime>=60000)
  if(!reviewing)restoreComposer()
  flip.disabled=$('finish').disabled=$('cancel').disabled=true
  backup?.freeze()
  if(!cancel){
   durationMs=Math.max(1,Math.round((pausedAt||performance.now())-started-pausedTime))
   if(reviewing){durationMs=60000;$('seconds').textContent='1:00,00'}
   else reply=takeReply()
  }
  if(video&&!cancel)try{paint();output.getVideoTracks()[0]?.requestFrame?.()}catch{}
  if(cancel){
   chunks.length=0
   stage?.cancel()
   recorder.ondataavailable=recorder.onstop=recorder.onerror=null
   try{if(recorder.state!=='inactive')recorder.stop()}catch{}finally{cleanup()}
  }else{
   if(reviewing){
    detach()
    panel.classList.remove('screenLight')
    panel.classList.add('reviewing')
    $('tools22').hidden=true
    $('cancel').setAttribute('aria-label','Удалить запись')
    $('finish').disabled=$('cancel').disabled=false
    progress?.finish()
    // Keep the last square frame while the encoder delivers the final chunk.
    $('lens').insertBefore(canvas,$('ring'))
   }
   // Some devices occasionally omit the terminal stop event. End capture
   // even in this case, and never publish an interrupted or cancelled take.
   stopTimer=setTimeout(()=>{
    if(closed)return
    if(!video||recorder.state==='inactive')recorder.onstop?.()
    else recorder.onerror?.()
   },3500)
   try{if(recorder.state!=='inactive')recorder.stop()}catch{recorder.onerror?.()}
   if(reviewing)releaseCamera()
  }
 }
 async function useCamera(stream,wantFront){
  if(closing){release(stream);return}
  feed=stream
  const side=feed.getVideoTracks()[0].getSettings().facingMode
  front=side?side!=='environment':wantFront
  preview.classList.toggle('rear',!front)
  const track=feed.getVideoTracks()[0]
  const caps=track.getCapabilities?.()||{}
  const auto={}
  for(const key of ['focusMode','exposureMode','whiteBalanceMode']){
   if(caps[key]?.includes('continuous')&&track.getSettings()[key]!=='continuous')auto[key]='continuous'
  }
  if(Object.keys(auto).length)track.applyConstraints({...track.getConstraints(),advanced:[auto]}).catch(()=>{})
  torch.hidden=!front&&!caps.torch
  torch.setAttribute('aria-label',front?'Подсветка экрана':'Фонарик')
  torch.setAttribute('aria-pressed','false')
  torch.onclick=async()=>{
   if(closing||switching)return
   const on=torch.getAttribute('aria-pressed')!=='true'
   if(front){
    panel.classList.toggle('screenLight',on)
    torch.setAttribute('aria-pressed',String(on))
    return
   }
   try{await track.applyConstraints({...track.getConstraints(),advanced:[{torch:on}]})
    if(!closing&&feed===stream)torch.setAttribute('aria-pressed',String(!!track.getSettings().torch))
   }catch{warn('Не удалось переключить фонарик')}
  }
  preview.classList.remove('ready')
  preview.srcObject=feed
  await preview.play()
  if(closing)return
  // Skip startup frames without delaying permission or camera acquisition.
  await new Promise((resolve,reject)=>{
   let count=0
   function done(ok){
    clearTimeout(readyTimer);cancelReady=null
    if(ok)resolve();else reject(Error('Нет изображения'))
   }
   cancelReady=()=>done(true)
   function next(){
    if(preview.readyState>=2&&preview.videoWidth&&++count>=2){done(true);return}
    frame=preview.requestVideoFrameCallback?preview.requestVideoFrameCallback(next):requestAnimationFrame(next)
   }
   readyTimer=setTimeout(()=>{cancelReady=null;cancelFrames();done(preview.readyState>=2&&preview.videoWidth)},850)
   next()
  })
  if(closing)return
  preview.classList.add('ready')
  pump()
  flip.setAttribute('aria-label',front?'Переключить на основную камеру':'Переключить на селфи')
 }
 async function change(){
  if(switching||closing)return
  const previous=front
  switching=true;flip.disabled=true
  panel.classList.remove('screenLight')
  cancelFrames();release(feed);torch.hidden=true
  async function connect(which,strict=true){
   const facing=which?'user':'environment'
   const incoming=await navigator.mediaDevices.getUserMedia({video:constraints(strict?{exact:facing}:{ideal:facing}),audio:false})
   await useCamera(incoming,which)
  }
  try{await connect(!previous)}
  catch{
   if(!closing){
    release(feed)
    try{await connect(previous,false);warn('Вторая камера недоступна. Запись продолжается.')}
    catch{if(!closing){warn('Камера недоступна. Запись отменена.');stop(true)}}
   }
  }finally{switching=false;if(!closing)flip.disabled=false}
 }
 try{
  rec=true;playEpoch++
  exitMotion?.cancel();exitMotion=null
  panel.classList.remove('leaving','swiped','reviewing','screenLight')
  $('cancel').removeAttribute('aria-label')
  if(press)detach=trackRecording(press,cancel=>{
   if(closing)return
   if(!started){cleanup();return}
   stop(cancel||performance.now()-started<180)
  })
  const acquiring=navigator.mediaDevices.getUserMedia({audio:true,video:video?constraints('user'):false})
  if(!video)try{backup=voiceBackup()}catch{}
  $('line').blur()
  $('options').hidden=true
  panel.style.setProperty('--inputHeight',compose.offsetHeight+'px')
  panel.classList.toggle('cameraMode',video)
  panel.classList.remove('paused')
  $('lens').hidden=$('tools22').hidden=!video
  torch.hidden=true;preview.classList.remove('ready')
  pause.setAttribute('aria-label','Приостановить')
  $('seconds').textContent='0:00,00'
  pause.disabled=flip.disabled=$('finish').disabled=true;$('cancel').disabled=false
  function abortRecording(){
   if(closing)return
   if(recorder)stop(true);else cleanup()
  }
  cancelCapture=abortRecording
  $('cancel').onpointerdown=e=>{
   if(e.button!==0||reviewing)return
   e.preventDefault()
   abortRecording()
  }
  $('cancel').onclick=e=>{if(reviewing)chooseRecording(true);else if(e.detail===0)abortRecording()}
  compose.inert=true
  panel.hidden=false;$('bar').classList.add('capturing')
  beat()
  quiet()
  for(const v of visibleRounds)if(!v.paused)v.pause()
  source=await acquiring
  if(closed){release(source);return}
  if(!active||document.hidden){cleanup();return}
  if(video){
   canvas=document.createElement('canvas');canvas.width=canvas.height=size
   ctx=canvas.getContext('2d',{alpha:false})
   await useCamera(new MediaStream(source.getVideoTracks()),true)
   if(closed)return
   // The recorder keeps one video track and one microphone track across camera changes.
   output=canvas.captureStream(30)
   output.addTrack(source.getAudioTracks()[0])
   paint()
   flip.onclick=change
  }else{
   output=source
   try{backup?.attach(source)}catch{}
  }
  const mp4=video?'video/mp4':'audio/mp4'
  const opts={audioBitsPerSecond:64000}

  if(video){
   opts.videoBitsPerSecond=760000
   opts.videoKeyFrameIntervalDuration=1200
  }
  if(MediaRecorder.isTypeSupported(mp4))opts.mimeType=mp4
  try{recorder=new MediaRecorder(output,opts)}
  catch{
   delete opts.videoKeyFrameIntervalDuration
   if(MediaRecorder.isTypeSupported(mp4))opts.mimeType=mp4
   else delete opts.mimeType
   recorder=new MediaRecorder(output,opts)
  }
  if(video&&mediaReady&&token&&window.Worker)stage=stageRound()
  recorder.ondataavailable=e=>{if(!closed&&!discard&&e.data.size){chunks.push(e.data);stage?.add(e.data)}}
  recorder.onerror=()=>{
   if(closed)return
   stage?.cancel();discard=true;cleanup()
   if(reply&&!target)replyTo(reply)
   warn('Запись прервалась. Попробуй ещё раз.')
  }
  recorder.onstop=()=>{
   if(closed||finalized)return
   clearTimeout(stopTimer)
   finalized=true
   if(reviewing&&!sendRequested){
    if(!chunks.length){recorder.onerror();return}
    return
   }
   publishRecording()
  }
  publishRecording=async()=>{
   const publish=closing&&!discard,voice=backup
   cleanup()
   if(!publish){stage?.cancel();warn('Запись прервалась. Попробуй ещё раз.');return}
   try{
    let blob=new Blob(chunks,{type:chunks[0]?.type||recorder.mimeType})
    chunks.length=0
    if(!video&&voice){
     let usable=false
     if(blob.size&&blob.size<=8000000)try{
      const decode=new OfflineAudioContext(1,1,16000).decodeAudioData(await blob.arrayBuffer())
      const decoded=await Promise.race([decode,wait27(1800)])
      usable=decoded?.length>0
     }catch{}
     if(!usable)blob=voice.wav()||blob
    }
    if(!blob.size)throw Error('Запись не получена. Удерживай кнопку чуть дольше.')
    if(blob.size>8000000)throw Error('Запись больше 8 МБ. Запиши покороче.')
    if(stage)await stage.finish(blob,blob.type,reply,durationMs)
    else await send(video?'video':'audio',b64(await blob.arrayBuffer()),blob.type,false,reply,durationMs)
   }catch(e){
    stage?.cancel()
    if(reply&&!target&&messages.has(reply))replyTo(reply)
    warn(e)
   }
  }
  const finish=$('finish')
  const requestSend=()=>reviewing?chooseRecording(false):stop(false)
  let sendPointer=null
  finish.onpointerdown=e=>{
   if(e.isPrimary&&e.button===0&&!panel.classList.contains('holding'))sendPointer=e.pointerId
  }
  finish.onpointercancel=()=>{sendPointer=null}
  finish.onpointerup=e=>{
   if(sendPointer!==e.pointerId)return
   sendPointer=null
   const r=finish.getBoundingClientRect()
   if(e.clientX>=r.left&&e.clientX<=r.right&&e.clientY>=r.top&&e.clientY<=r.bottom)requestSend()
  }
  finish.onclick=e=>{if(e.detail===0)requestSend()}
  if(stage)recorder.start(1600);else recorder.start()
  started=performance.now()
  if(video)progress=ring.animate([{strokeDashoffset:320.44245},{strokeDashoffset:0}],{duration:60000,fill:'forwards'})
  pause.disabled=flip.disabled=$('finish').disabled=false
  pause.onclick=()=>{
   if(closing||switching)return
   if(recorder.state==='recording'){
    recorder.pause();pausedAt=performance.now();progress?.pause()
   }else if(recorder.state==='paused'){
    recorder.resume();pausedTime+=performance.now()-pausedAt;pausedAt=0;progress?.play()
   }
   panel.classList.toggle('paused',!!pausedAt)
   pause.setAttribute('aria-label',pausedAt?'Продолжить':'Приостановить')
  }
  tick=setInterval(()=>{
   if(pausedAt||closing)return
   const elapsed=performance.now()-started-pausedTime
   if(elapsed>=60000){$('seconds').textContent='1:00,00';sendPointer=null;stop(false,true);return}
   const two=n=>String(Math.floor(n)%100).padStart(2,'0')
   $('seconds').textContent='0:'+two(elapsed/1000)+','+two(elapsed/10)
  },50)
 }catch(e){if(!closed){cleanup();warn('Не удалось начать запись. Проверь разрешения камеры и микрофона.')}}
}
for(const button of [$('mic'),$('camera')]){
 button.onpointerdown=e=>{
  if(game||!e.isPrimary||e.button!==0||rec||edgeGesture?.id===e.pointerId)return
  e.preventDefault()
  button.animate([{scale:1},{scale:.92,offset:.35,backgroundColor:'#ffffff4a'},{scale:1.04,offset:.78},{scale:1}],{duration:190})
  record(button.id==='camera',e)
 }
 button.oncontextmenu=e=>e.preventDefault()
 button.onclick=e=>{if(e.detail===0&&!rec)record(button.id==='camera')}
}

// iOS may pan the visual viewport without resizing the document.
function revealField(){
 const el=document.activeElement
 if(!el?.matches('#auth input'))return
 const vv=window.visualViewport
 if(vv&&vv.height<innerHeight-100)$('auth').classList.add('keyboardSpace')
 else return
 const target=(vv?.offsetTop||0)+Math.max(48,Math.min(110,((vv?.height||innerHeight)-175)/2))
 const dy=el.getBoundingClientRect().top-target
 if(Math.abs(dy)>3)window.scrollBy(0,dy)
}
let settle
function fitKeyboard(){
 const v=window.visualViewport
 if(!v||v.scale!==1)return
 const open=active&&innerHeight-v.height>100&&document.activeElement===$('line')
 const wasAtEnd=atEnd()
 $('chat').classList.toggle('keyOpen',open)
 $('chat').style.height=open?v.height+'px':''
 $('chat').style.transform=open?'translateY('+v.offsetTop+'px)':''
 syncInsets()
 if(wasAtEnd)bottom()
}
window.visualViewport?.addEventListener('scroll',fitKeyboard)
$('line').addEventListener('focus',fitKeyboard)
$('line').addEventListener('blur',fitKeyboard)
function followKeyboard(){
 fitKeyboard()
 clearTimeout(settle)
 settle=setTimeout(revealField,120)
}
$('auth').addEventListener('focusin',()=>{requestAnimationFrame(revealField);followKeyboard()})
window.visualViewport?.addEventListener('resize',followKeyboard)
window.addEventListener('resize',followKeyboard)
$('paste').onclick=async()=>{
 const field=$('invite')
 try{
  const value=(await navigator.clipboard.readText()).trim()
  if(!/^[A-Za-z0-9_-]{32}$/.test(value))throw Error()
  field.value=value
  $('pasteHelp').hidden=true
  $('paste').textContent='Вставлено ✓'
 }catch{
  $('pasteHelp').hidden=false
  field.focus()
  followKeyboard()
 }
}
$('invite').oninput=()=>{$('paste').textContent='Вставить';$('pasteHelp').hidden=true}
$('invite').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();$('login').focus()}}

let choosing=false
const attachments=$('options')
function hideAttachments(){
 if(attachments.hidden||attachments.classList.contains('fadeSheet'))return
 attachments.classList.add('fadeSheet')
 setTimeout(()=>{attachments.hidden=true;attachments.classList.remove('fadeSheet')},170)
}
$('attach').onclick=()=>{if(attachments.hidden)attachments.hidden=false;else hideAttachments()}
$('attachShade').onclick=e=>{e.preventDefault();e.stopPropagation();hideAttachments()}
document.addEventListener('keydown',e=>{if(e.key==='Escape')hideAttachments()})
for(const id of ['file','shoot','film','documentFile']){
 const input=$(id)
 input.oncancel=()=>{choosing=false}
 input.onclick=()=>{choosing=true;$('options').hidden=true}
 input.onchange=async()=>{
 choosing=false
 const f=input.files[0];input.value=''
 if(!f||game||state?.playMode?.on)return
 const doc=id==='documentFile'
 if(!doc&&!/^(image\/(jpeg|png|gif|webp|heic|heif|avif)|video\/(mp4|quicktime|webm|x-m4v))$/i.test(f.type))return warn('Выбери фото или видео в поддерживаемом формате')
 if(!f.size||f.size>8000000)return warn('Выбери файл до 8 МБ или укороти видео')
 $('attach').disabled=true
 const photo=!doc&&f.type.startsWith('image/'),fog=photo&&takeFog(),ref=takeReply()
 try{
  const data=b64(await f.arrayBuffer())
  if(doc)await send('document',{name:safeFilename(f.name),size:f.size,data},'',false,ref)
  else await send(photo?'photo':'clip',data,f.type,fog,ref)
 }
 catch(e){
  if(ref&&!target&&messages.has(ref))replyTo(ref)
  if(fog)setFog(true)
  warn(e)
 }finally{$('attach').disabled=false}
 }
}
window.addEventListener('focus',()=>{setTimeout(()=>{if(!document.hidden)choosing=false},500)})

// No notification request until the user explicitly taps the bell.
const pushKey='BAmhEdvellvkfufPYU_ak2BgBUQdqlpmYN36OmVJxijh1_VTbyX3GhOornwsG9xekJZWm5V-npuYjv-0t2WMnh0'
let pushRegistration,subscribed=false,preparing=false
const bell=$('bell')
function displayBell(enabled){
 subscribed=enabled
 bell.setAttribute('aria-pressed',String(enabled))
 const label=enabled?'Выключить уведомления':'Включить уведомления'
 bell.setAttribute('aria-label',label);bell.title=label
}
async function preparePush(){
 if(preparing||!token||!active||!('serviceWorker' in navigator)||!('PushManager' in window)||!('Notification' in window))return
 preparing=true
 try{
  await navigator.serviceWorker.register('./push.js',{scope:'./',updateViaCache:'none'})
  pushRegistration=await navigator.serviceWorker.ready
  const sub=await pushRegistration.pushManager.getSubscription()
  for(const item of await pushRegistration.getNotifications({tag:'both-message'}))item.close()
  if(sub&&Notification.permission==='granted'){
    await api('push',{subscription:sub.toJSON()})
    displayBell(true)
  }else if(Notification.permission==='denied')await api('push',{subscription:null})
 }catch{preparing=false}
}
bell.onclick=async()=>{
 if(!pushRegistration){
  preparing=false;preparePush()
  return warn('На iPhone открой both с иконки на экране «Домой». Если уже открыл, повтори через несколько секунд.')
 }
 if(!active||!token)return warn('Нет соединения с сервером')
 bell.disabled=true
 try{
  if(subscribed){
   const sub=await pushRegistration.pushManager.getSubscription()
   await api('push',{subscription:null})
   if(sub)await sub.unsubscribe()
   displayBell(false);warn('Уведомления выключены')
   return
  }
  if(Notification.permission==='denied')return warn('Разреши уведомления для both в настройках iPhone.')
  const appKey=new Uint8Array(raw(pushKey.replace(/-/g,'+').replace(/_/g,'/')))
  const sub=await pushRegistration.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:appKey})
  await api('push',{subscription:sub.toJSON()})
  displayBell(true);warn('Уведомления включены. Текст сообщения скрыт.')
 }catch(e){warn(e.name==='NotAllowedError'?'Разреши уведомления для both в настройках устройства.':'Не удалось изменить уведомления. Попробуй ещё раз.')}
 finally{bell.disabled=false}
}

// Only the current device reads the wallpaper. Keep it separate from chat events.
const chat=$('chat'),paper=$('paper'),wallFile=$('wallFile')
let selected='mist',savedWall='mist',savedPhoto='',previewPhoto='',photoBytes
function paintWall(mode){
 selected=mode
 chat.dataset.wall=portrait.dataset.wall=mode
 const src=previewPhoto||savedPhoto
 const value=src?'url("'+src+'")':'none'
 portrait.style.setProperty('--photo',value)
 chat.style.setProperty('--photo',value)
 paper.style.setProperty('--photo',value)
 for(const b of paper.querySelectorAll('[data-wall]'))b.setAttribute('aria-pressed',String(b.dataset.wall===mode))
}
async function loadWallpaper(){
 try{
  const encrypted=await get('wallpaper')
  if(encrypted){
   const {mode,photo}=await open('wallpaper',encrypted)
   if(photo)savedPhoto=URL.createObjectURL(new Blob([raw(photo)],{type:'image/jpeg'}))
   if(mode==='leaves'||(mode==='photo'&&savedPhoto))savedWall=mode
  }
 }catch{warn('Не удалось открыть обои. Выбран стандартный фон.')}
 paintWall(savedWall)
}
function pickPaper(){
 $('sessionMenu').close()
 $('wallHint').textContent='Обои меняются только у тебя'
 paintWall(savedWall)
 paper.showModal()
}
$('wall').onclick=pickPaper
$('paperClose').onclick=()=>dismissSheet(paper)
paper.onclose=()=>{
 if(previewPhoto)URL.revokeObjectURL(previewPhoto)
 previewPhoto='';photoBytes=null;paintWall(savedWall)
}
for(const btn of paper.querySelectorAll('[data-wall]'))btn.onclick=()=>{
 const mode=btn.dataset.wall
 if(mode==='photo'&&!savedPhoto&&!previewPhoto)wallFile.click()
 else paintWall(mode)
}
$('pickWall').onclick=()=>wallFile.click()
wallFile.onclick=()=>{choosing=true}
wallFile.oncancel=()=>{choosing=false}
wallFile.onchange=async()=>{
 choosing=false
 const file=wallFile.files[0];wallFile.value=''
 if(!file)return
 const url=URL.createObjectURL(file)
 $('applyWall').disabled=$('pickWall').disabled=true
 const image=new Image()
 try{
  $('wallHint').textContent='Открываем фото…'
  if(file.size>35*1024*1024||!/^image\/(jpeg|png|heif|heic|webp|avif|gif)$/i.test(file.type))throw Error()
  image.src=url;await image.decode()
  const canvas=document.createElement('canvas'),scale=Math.min(1,1920/Math.max(image.naturalWidth,image.naturalHeight))
  canvas.width=Math.round(image.naturalWidth*scale);canvas.height=Math.round(image.naturalHeight*scale)
  canvas.getContext('2d').drawImage(image,0,0,canvas.width,canvas.height)
  const blob=await new Promise(ok=>canvas.toBlob(ok,'image/jpeg',.87))
  const bytes=b64(await blob.arrayBuffer())
  if(!paper.open)return
  if(previewPhoto)URL.revokeObjectURL(previewPhoto)
  previewPhoto=URL.createObjectURL(blob);photoBytes=bytes
  paintWall('photo');$('wallHint').textContent='Фото останется на этом устройстве'
 }catch{$('wallHint').textContent='Выбери другое фото в JPEG или PNG до 35 МБ'}
 finally{URL.revokeObjectURL(url);$('applyWall').disabled=$('pickWall').disabled=false}
}
$('applyWall').onclick=async()=>{
 const mode=selected
 $('applyWall').disabled=true
 try{
  const photo=mode==='photo'?(photoBytes||(await open('wallpaper',await get('wallpaper'))).photo):null
  await setMany([await seal('wallpaper',{mode,photo})])
  if(mode!=='photo'||previewPhoto){
   if(savedPhoto)URL.revokeObjectURL(savedPhoto)
   savedPhoto=mode==='photo'?previewPhoto:''
   if(savedPhoto)previewPhoto=''
  }
  savedWall=mode;paper.close()
 }catch{$('wallHint').textContent='Не удалось сохранить обои. Проверь свободное место.'}
 finally{$('applyWall').disabled=false}
}

// Cards travel inside the paired session. The login and device identity stay fixed.
const portrait=$('portrait'),photoButton=$('portraitPhoto'),editor=$('profileEditor')
let ownView=false,cardDraft,gesture,hideTimer,ignoreTap=0
const validCard=c=>typeof c.name==='string'&&/^[\p{L}\p{N}_.-]{1,32}$/u.test(c.name)&&
 typeof c.photo==='string'&&c.photo.length<=260000&&(!c.photo||/^\/9j\/[A-Za-z0-9+/]*={0,2}$/.test(c.photo)&&c.photo.length%4===0)&&
 /^#[a-f0-9]{6}$/i.test(c.tint)
function cardFor(mine){
 return (mine?state.myCard:state.otherCard)||{name:mine?defaultName(profile.name):displayName(state.peerName),photo:'',tint:'#d2c2fc'}
}
function avatar(el,c){
 const img=el.querySelector('img')
 el.querySelector('span').textContent=Array.from(c.name)[0].toUpperCase()
 if(img._photo===c.photo)return
 if(img.src)URL.revokeObjectURL(img.src)
 img._photo=c.photo;img.hidden=!c.photo
 if(c.photo)img.src=URL.createObjectURL(new Blob([raw(c.photo)],{type:'image/jpeg'}))
 else img.removeAttribute('src')
}
function drawCard(c){
 avatar(photoButton,c);$('cardName').textContent=c.name
 if(!editor.open)portrait.style.setProperty('--tone',c.tint)
 editor.style.setProperty('--tint',c.tint)
}
function refreshCards(){
 const other=cardFor(false)
 $('who').textContent=other.name
 $('myHandle').textContent='@'+cardFor(true).name
 avatar($('peerAvatar'),other)
 if(!portrait.hidden&&!editor.open)drawCard(cardFor(ownView))
 if($('presenceCard').open)renderPresence()
}
function collapse(on){
 portrait.classList.toggle('compact',on)
 photoButton.setAttribute('aria-expanded',String(!on))
 photoButton.setAttribute('aria-label',on?'Развернуть фото':'Свернуть фото')
}
function prepareCard(mine){
 clearTimeout(hideTimer);$('sessionMenu').close()
 ownView=mine;gesture=null;ignoreTap=0
 $('pEdit').hidden=$('accountControls').hidden=$('dock').hidden=!mine
 drawCard(cardFor(mine));collapse(false)
 portrait.hidden=false
}
function openCard(mine){
 if(!active)return
 prepareCard(mine)
 chat.inert=true
 portrait.getBoundingClientRect()
 portrait.classList.add('visible')
 $('pBack').focus({preventScroll:true})
}
function closeCard(){
 portrait.classList.remove('visible')
 hideTimer=setTimeout(()=>{portrait.hidden=true;$('chat').inert=false;ownView=false},270)
}
$('peerAvatar').onclick=()=>openCard(false)
$('myName').onclick=()=>openCard(true)
$('pBack').onclick=closeCard
document.addEventListener('keydown',e=>{
 if(e.key==='Escape'&&!portrait.hidden&&!document.querySelector('dialog[open]'))closeCard()
})
photoButton.onclick=()=>{if(performance.now()>ignoreTap)collapse(!portrait.classList.contains('compact'))}
portrait.onpointerdown=e=>{
 if(!e.isPrimary||e.button!==0)return
 gesture={x:e.clientX,y:e.clientY,id:e.pointerId,onPhoto:photoButton.contains(e.target)}
}
portrait.onpointermove=e=>{
 const g=gesture
 if(!g||g.id!==e.pointerId)return
 const x=e.clientX-g.x,y=e.clientY-g.y
 if(!g.axis&&Math.hypot(x,y)>8){
  g.axis=x>Math.abs(y)?'close':g.onPhoto&&-y>Math.abs(x)?'up':'skip'
  if(g.axis==='skip')return
  portrait.setPointerCapture(g.id)
  portrait.classList.add('dragging')
 }
 if(g.axis==='close')portrait.style.transform='translateX('+Math.max(0,x)+'px)'
 if(g.axis==='up'&&!portrait.classList.contains('compact')){
  const t=Math.max(0,Math.min(1,-y/220))
  photoButton.style.transform='scale('+(1-.55*t)+')'
  photoButton.style.borderRadius='50%'
  $('cardName').style.opacity=1-t
 }
}
portrait.onpointercancel=portrait.onpointerup=e=>{
 const g=gesture
 if(!g||g.id!==e.pointerId)return
 gesture=null
 portrait.classList.remove('dragging')
 portrait.style.transform=photoButton.style.transform=photoButton.style.borderRadius=$('cardName').style.opacity=''
 if(!g.axis||e.type==='pointercancel')return
 ignoreTap=performance.now()+350
 if(g.axis==='close'&&e.clientX-g.x>60)closeCard()
 if(g.axis==='up'&&g.y-e.clientY>38)collapse(true)
}
for(const el of document.querySelectorAll('.gleam')){
 function light(e){
  const r=el.getBoundingClientRect()
  el.style.setProperty('--gx',e.clientX-r.left+'px');el.style.setProperty('--gy',e.clientY-r.top+'px')
 }
 el.onpointerdown=e=>{light(e);el.classList.add('glow')}
 el.onpointermove=light
 el.onpointerleave=el.onpointerup=el.onpointercancel=()=>el.classList.remove('glow')
}
for(const el of [$('peerAvatar'),photoButton,$('bell'),$('wall'),$('fontButton')]){
 el.addEventListener('pointerdown',()=>el.animate([{scale:'1'},{scale:'.9',offset:.35},{scale:'1.045',offset:.74},{scale:'1'}],{duration:185}))
}
$('pEdit').onclick=()=>{
 if(!ownView||!session)return warn('Для изменения профиля нужен подтверждённый чат')
 cardDraft={...cardFor(true)}
 $('handle').value='@'+cardDraft.name
 $('pickAvatar').textContent=cardDraft.photo?'Изменить фото':'Добавить фото'
 $('handleHint').textContent='Логин для входа останется прежним'
 editor.showModal()
}
$('discard').onclick=()=>dismissSheet(editor)
editor.onclose=()=>{cardDraft=null;drawCard(cardFor(ownView))}
const filePicker=$('avatarFile')
$('pickAvatar').onclick=()=>{if(ownView&&editor.open)filePicker.click()}
filePicker.onclick=()=>{choosing=true}
filePicker.oncancel=()=>{choosing=false}
filePicker.onchange=async()=>{
 choosing=false
 const file=filePicker.files[0],draft=cardDraft
 filePicker.value=''
 if(!file||!ownView||!draft)return
 const url=URL.createObjectURL(file)
 $('saveCard').disabled=$('pickAvatar').disabled=true
 try{
  const img=new Image();img.src=url;await img.decode()
  const size=Math.min(img.naturalWidth,img.naturalHeight)
  const canvas=document.createElement('canvas')
  canvas.width=canvas.height=Math.min(512,size)
  const ctx=canvas.getContext('2d')
  ctx.drawImage(img,(img.naturalWidth-size)/2,(img.naturalHeight-size)/2,size,size,0,0,canvas.width,canvas.height)
  let photo=canvas.toDataURL('image/jpeg',.84).split(',')[1]
  if(photo.length>260000)photo=canvas.toDataURL('image/jpeg',.6).split(',')[1]
  const pixels=ctx.getImageData(0,0,canvas.width,canvas.height).data
  const rgb=[0,0,0]
  for(let i=0;i<pixels.length;i+=4)for(let j=0;j<3;j++)rgb[j]+=pixels[i+j]
  const tint='#'+rgb.map(v=>Math.floor(128+v*2/pixels.length).toString(16)).join('')
  if(cardDraft!==draft)return
  Object.assign(draft,{photo,tint});drawCard(draft)
  $('pickAvatar').textContent='Изменить фото'
 }catch{$('handleHint').textContent='Не удалось открыть фото. Выбери другое.'}
 finally{URL.revokeObjectURL(url);$('saveCard').disabled=$('pickAvatar').disabled=false}
}
$('profileForm').onsubmit=async e=>{
 e.preventDefault()
 if(!ownView||!editor.open||!cardDraft||$('saveCard').disabled)return
 const card={...cardDraft,name:$('handle').value.trim().replace(/^@/,'')}
 if(!validCard(card)){$('handleHint').textContent='Имя до 32 символов. Буквы, цифры, точка, дефис или _';return}
 $('saveCard').disabled=$('discard').disabled=$('pickAvatar').disabled=true
 try{
  await send('hello',{card})
  refreshCards();editor.close()
 }catch(err){$('handleHint').textContent=err.message}
 finally{$('saveCard').disabled=$('discard').disabled=$('pickAvatar').disabled=false}
}

const fontSheet=$('fontSheet'),fontRange=$('fontRange')
function applyFont(value){
 const size=Number.isInteger(value)&&value>=12&&value<=26?value:16
 fontRange.value=String(size)
 document.documentElement.style.setProperty('--chatSize',size+'px')
}
function saveFont(){
 set('messageSize',fontRange.valueAsNumber).catch(()=>warn('Не удалось сохранить размер шрифта'))
}
$('fontButton').onclick=()=>fontSheet.showModal()
$('fontBack').onclick=()=>dismissSheet(fontSheet)

fontRange.oninput=()=>{
 const stream=$('stream'),end=stream.scrollHeight-stream.scrollTop-stream.clientHeight<30
 applyFont(fontRange.valueAsNumber)
 if(end)bottom()
}
fontRange.onchange=saveFont
$('fontReset').onclick=()=>{fontRange.value='16';fontRange.oninput();saveFont()}

// Reserve the right edge before message, fog and recording gestures begin.
// Vertical movement remains native scroll. No overlay intercepts ordinary taps.
let edgeGesture=null,blockEdgeClick=false
chat.addEventListener('pointerdown',e=>{
 blockEdgeClick=false
 if(game||rec||!e.isPrimary||e.button!==0||!portrait.hidden||!attachments.hidden||chatStream.hidden)return
 if(chat.getBoundingClientRect().right-e.clientX>23)return
 edgeGesture={id:e.pointerId,x:e.clientX,y:e.clientY,showing:false}
},true)
window.addEventListener('pointermove',e=>{
 const g=edgeGesture
 if(!g||g.id!==e.pointerId)return
 const dx=g.x-e.clientX,dy=Math.abs(g.y-e.clientY)
 if(!g.showing){
  if(Math.hypot(dx,dy)<9)return
  if(dx<dy*1.35||rec){edgeGesture=null;return}
  g.showing=true;blockEdgeClick=true
  try{chat.setPointerCapture(g.id)}catch{}
  prepareCard(false)
  portrait.classList.add('dragging')
  portrait.inert=true
 }
 portrait.style.transform='translate3d(max(0px, calc(100% - '+Math.max(0,dx)+'px)),0,0)'
},true)
chat.addEventListener('lostpointercapture',e=>{if(e.target===chat)finishEdge(e)})
function finishEdge(e){
 const g=edgeGesture
 if(!g||g.id!==e.pointerId)return
 edgeGesture=null
 if(!g.showing)return
 const show=e.type==='pointerup'&&g.x-e.clientX>=46&&g.x-e.clientX>Math.abs(g.y-e.clientY)
 portrait.getBoundingClientRect()
 portrait.classList.remove('dragging')
 portrait.style.transform=''
 portrait.inert=false
 if(show){
  chat.inert=true;portrait.classList.add('visible')
  $('pBack').focus({preventScroll:true})
 }else closeCard()
}
for(const type of ['pointerup','pointercancel'])window.addEventListener(type,finishEdge,true)
chat.addEventListener('click',e=>{
 if(blockEdgeClick&&e.detail){blockEdgeClick=false;e.preventDefault();e.stopImmediatePropagation()}
},true)

// Text fallback in the encrypted envelope keeps older installations in sync.
// Decode on demand. Only the name and size belong in the compact history.
function safeFilename(name){
 return String(name||'').replace(/[\\/:*?"<>|\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g,'_').trim().replace(/^\.+/,'').slice(0,180)||'Файл'
}
function unpackDocument(m){
 if(m.kind!=='text'||!m.doc)return
 const d=m.doc
 delete m.doc
 if(typeof d.name!=='string'||typeof d.data!=='string'||!Number.isInteger(d.size)||d.size<=0||
    d.size>8000000||d.data.length!==4*Math.ceil(d.size/3))return
 Object.assign(m,{kind:'document',value:d.data,name:safeFilename(d.name),size:d.size,mime:'application/octet-stream',fog:false})
}
async function attachmentBlob(m){
 if(m.file){
  const parts=await get('film'+m.id)
  if(!parts||parts.length!==m.file.count)throw Error('Кружок ещё загружается')
  const decoded=[]
  await parallel27(parts.length,async i=>{decoded[i]=await fileJob('decrypt',parts[i],m.file,i)})
  return new Blob(decoded,{type:playbackType(m)})
 }
 const id='msg'+m.id,data=await open(id,await get(id))
 unpackDocument(data)
 const bytes=await fileJob('decode',data.value)
 if(m.kind==='document'&&bytes.byteLength!==m.size)throw Error('Не удалось прочитать файл')
 return new Blob([bytes],{type:m.kind==='document'?'application/octet-stream':playbackType(m)})
}
const iconPaths={
 file:'M6 3h8l5 5v12a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm7 0v6h6M9 13h6m-6 4h4',
 download:'M12 3v12m-5-5 5 5 5-5M4 16v2a3 3 0 0 0 3 3h10a3 3 0 0 0 3-3v-2',
 link:'M10 6 12 4a5.65 5.65 0 0 1 8 8l-3 3a5.65 5.65 0 0 1-8 0m5 3-2 2a5.65 5.65 0 0 1-8-8l3-3a5.65 5.65 0 0 1 8 0',
 search:'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0Zm-2 5.5 5 5',
 photo:'M7 3h10q4 0 4 4v10q0 4-4 4H7q-4 0-4-4V7q0-4 4-4Zm-4 13 5-5 5 5 3-3 5 5M17 8a1.5 1.5 0 1 1-3 0 1.5 1.5 0 0 1 3 0',
 jump:'M9 8 4 13l5 5M4 13h11q5 0 5-5V5',
 play:'M7 4.5 20 12 7 19.5Z',
 mist:'M3 9q2-3 6 0t6 0 6 0M3 15q2-3 6 0t6 0 6 0'
}
function hubIcon(name){
 const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg'),p=document.createElementNS(ns,'path')
 svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('aria-hidden','true')
 p.setAttribute('d',iconPaths[name]);svg.append(p);return svg
}
function fileSize(bytes){
 return bytes<1000?bytes+' Б':bytes<1000000?Math.ceil(bytes/1000)+' КБ':(bytes/1000000).toFixed(1).replace('.',',')+' МБ'
}
function documentRow(m,inHub=false){
 const row=node('div','documentRow'),body=node('span','itemText'),save=node('button','saveFile')
 body.append(node('b','',m.name),node('span','itemDetail',fileSize(m.size)+(inHub?' · '+itemInfo(m):'')))
 save.setAttribute('aria-label','Скачать '+m.name);save.append(hubIcon('download'))
 save.onclick=async()=>{
  save.disabled=true
  try{
   const blob=await attachmentBlob(m)
   if(!save.isConnected||!messages.has(m.id))return
   const link=node('a')
   link.href=URL.createObjectURL(blob);link.download=m.name
   row.append(link);link.click();link.remove()
   setTimeout(()=>URL.revokeObjectURL(link.href),60000)
  }catch{reportItem('Не удалось скачать файл')}
  finally{save.disabled=false}
 }
 if(inHub){
  const jumpBtn=node('button','fileJump')
  jumpBtn.append(hubIcon('file'),body);jumpBtn.onclick=()=>jumpFromHub(m.id)
  row.append(jumpBtn,save)
 }else row.append(hubIcon('file'),body,save)
 return row
}

// The browser works exclusively against the unlocked local history, including
// rows that haven't been mounted in the conversation. Never index a cover.
const hub=$('hub'),hubResults=$('hubResults'),hubInput=$('hubInput')
const hubTabs=[...$('hubTabs').querySelectorAll('button')]
let hubTab='media',hubTimer,hubRun=0,hubNoticeTimer
const fold=s=>s.toLowerCase().replace(/ё/g,'е')
const dayFormat=new Intl.DateTimeFormat('ru',{day:'numeric',month:'short',year:'numeric'})
const monthFormat=new Intl.DateTimeFormat('ru',{month:'long',year:'numeric'})
function itemInfo(m){
 return (m.mine?'Вы':displayName(state.peerName))+' · '+dayFormat.format(m.time)+' · '+messageStamp(m)
}
function reportItem(str){
 if(!hub.open)return warn(str)
 const notice=$('hubNotice')
 notice.textContent=str;notice.hidden=false;clearTimeout(hubNoticeTimer)
 hubNoticeTimer=setTimeout(()=>{notice.hidden=true},2900)
}
function fitSheets(){
 if(actions.open)positionMenu()
 if(!hub.open&&!editSheet.open)return
 const v=window.visualViewport,h=v?.height||innerHeight,y=v?.offsetTop||0
 if(hub.open){
  const gap=h<400?8:Math.max(10,chatHeader.getBoundingClientRect().bottom+7-y)
  hub.style.top=(y+gap)+'px'
  hub.style.maxHeight=Math.min(546,Math.max(132,h-gap-16))+'px'
 }
 if(editSheet.open){
  editSheet.style.top=(y+h/2)+'px'
  editSheet.style.maxHeight=(h-14)+'px'
 }
}
window.visualViewport?.addEventListener('resize',fitSheets)
window.visualViewport?.addEventListener('scroll',fitSheets)
window.addEventListener('resize',fitSheets)
function jumpFromHub(id){
 if($('viewer').open)$('viewer').close()
 hubInput.blur();hub.close()
 requestAnimationFrame(()=>jump(id).catch(warn))
}
$('viewerJump').onclick=()=>jumpFromHub($('viewer').dataset.id)
$('hubButton').onclick=()=>{
 if(rec||chatStream.hidden||hub.open)return
 $('line').blur()
 quiet();playEpoch++
 for(const v of visibleRounds)v.pause()
 hub.showModal()
 $('hubButton').setAttribute('aria-expanded','true')
 fitSheets();setHubTab('media')
}
function setHubTab(tab){
 hubTab=tab
 for(const el of hubTabs)el.setAttribute('aria-pressed',String(tab===el.dataset.tab))
 $('hubQuery').hidden=tab!=='search'
 if(tab==='search')hubInput.focus({preventScroll:true})
 else hubInput.blur()
 renderHub()
}
for(const btn of hubTabs)btn.onclick=()=>setHubTab(btn.dataset.tab)
hubInput.oninput=()=>{
 clearTimeout(hubTimer)
 hubTimer=setTimeout(()=>renderHub(),85)
}
hubInput.onkeydown=e=>{
 if(e.key==='Enter'&&!e.isComposing){e.preventDefault();renderHub();hubInput.blur()}
}
hub.onclose=()=>{
 hubRun++;clearTimeout(hubTimer)
 clearThumbs();hubResults.replaceChildren();hubInput.value=''
 $('hubNotice').hidden=true
 $('hubButton').setAttribute('aria-expanded','false')
 resumeRounds()
}
// clip is a regular video. The video kind is reserved for round messages.
const isHubMedia=kind=>kind==='photo'||kind==='clip'
function refreshHub(changed){
 if(viewer.open&&(!changed||isHubMedia(changed.kind)))refreshViewer()
 if(!hub.open)return
 if(changed){
  const kind=changed.kind
  if(hubTab==='media'?!isHubMedia(kind):hubTab==='files'?kind!=='document':kind!=='text')return
 }
 clearTimeout(hubTimer)
 hubTimer=setTimeout(()=>renderHub(true),130)
}
function linkRow(m,{href,label}){
 const row=node('div','linkRow'),a=node('a','itemText'),jumpBtn=node('button','linkJump')
 a.href=href;a.target='_blank';a.rel='noopener noreferrer'
 a.append(node('b','',label),node('span','itemDetail',itemInfo(m)))
 jumpBtn.setAttribute('aria-label','Перейти к сообщению')
 jumpBtn.append(hubIcon('jump'));jumpBtn.onclick=()=>jumpFromHub(m.id)
 row.append(hubIcon('link'),a,jumpBtn)
 return row
}
function matchRow(m,index,length){
 const row=node('button','matchRow'),snippet=node('span','snippet')
 const start=Math.max(0,index-33),end=Math.min(m.value.length,index+length+80)
 snippet.append((start?'…':'')+m.value.slice(start,index),node('mark','',m.value.slice(index,index+length)),
  m.value.slice(index+length,end)+(end<m.value.length?'…':''))
 row.append(node('span','itemDetail',itemInfo(m)),snippet)
 row.onclick=()=>jumpFromHub(m.id)
 return row
}
function emptyHub(title,icon){
 const box=node('div','hubEmpty')
 box.append(hubIcon(icon),node('span','',title))
 hubResults.append(box)
}
function* matches(tab,query){
 const all=tab==='media'?galleryItems():Array.from(messages.values())
 for(let i=all.length-1;i>=0;i--){
  const m=all[i]
  if(m.expiry&&m.expiry<=Date.now())continue
  if(tab==='media'){
   if(isHubMedia(m.kind))yield {m}
  }else if(tab==='files'){
   if(m.kind==='document')yield {m}
  }else if(m.kind==='text'&&!concealed(m)){
   if(tab==='links'){
    for(const link of textLinks(m.value))yield {m,link}
   }else{
    const index=fold(m.value).indexOf(query)
    if(index>=0)yield {m,index}
   }
  }
  if(i%150===0)yield null
 }
}
function renderHub(retain=false){
 clearTimeout(hubTimer)
 if(!hub.open)return
 const run=++hubRun,tab=hubTab,query=fold(hubInput.value.trim()),top=retain?hubResults.scrollTop:0
 const batchSize=tab==='media'?36:24
 const initial=retain?Math.max(batchSize,hubResults.querySelectorAll('[data-msg]').length):batchSize
 clearThumbs();hubResults.replaceChildren()
 hubResults.dataset.mode=tab
 hubResults.onscroll=null
 if(tab==='search'&&!query)return emptyHub('Введите слово или фразу','search')
 const it=matches(tab,query)
 let month='',grid,count=0,limit=initial,busy=false,done=false
 function more(){
  if(!busy&&!done&&run===hubRun&&hubResults.scrollHeight-hubResults.scrollTop-hubResults.clientHeight<240){
   limit+=batchSize;batch()
  }
 }
 function batch(){
  if(!hub.open||run!==hubRun)return
  busy=true
  const t=performance.now()
  while(count<limit){
   const next=it.next()
   if(next.done){done=true;break}
   const item=next.value
   if(item&&messages.has(item.m.id)){
    const {m}=item
    let row
    if(tab==='media'){
     const date=monthFormat.format(m.time)
     if(date!==month){
      month=date;grid=node('div','thumbGrid')
      hubResults.append(node('div','groupTitle',month),grid)
     }
     row=mediaTile(m);grid.append(row)
    }else{
     row=tab==='files'?documentRow(m,true):tab==='links'?linkRow(m,item.link):matchRow(m,item.index,query.length)
     hubResults.append(row)
    }
    row.dataset.msg=m.id;count++
   }
   if(performance.now()-t>7){requestAnimationFrame(batch);return}
  }
  if(!count){
   const empty={media:['Пока нет фото и видео','photo'],files:['Пока нет файлов','file'],links:['Пока нет ссылок','link'],search:['Ничего не найдено','search']}
   emptyHub(...empty[tab])
  }
  if(limit===initial)hubResults.scrollTop=top
  busy=false
  if(!done)requestAnimationFrame(more)
 }
 hubResults.onscroll=more
 batch()
}

// Limit reads to two visible or nearly visible tiles. Release the large
// original as soon as the small preview is drawn. No autoplay in the grid.
const thumbQueue=new Set(),tiles=new WeakMap()
let thumbJobs=0
const tileObserver=new IntersectionObserver(entries=>{
 for(const {target,isIntersecting} of entries){
  const item=tiles.get(target)
  if(!item||!target.isConnected||!hub.open)continue
  item.near=isIntersecting
  if(isIntersecting&&!item.loading&&!target.querySelector('canvas'))thumbQueue.add(target)
  else if(!isIntersecting){
   thumbQueue.delete(target)
   target.querySelector('canvas')?.remove()
  }
 }
 pumpThumbs()
},{root:hubResults,rootMargin:'125px 0px'})
function clearThumbs(){tileObserver.disconnect();thumbQueue.clear()}
function pumpThumbs(){
 while(thumbJobs<2&&thumbQueue.size){
  const [tile]=thumbQueue
  thumbQueue.delete(tile)
  const item=tiles.get(tile)
  if(!hub.open||!tile.isConnected||!item?.near||item.loading)continue
  item.loading=true;thumbJobs++
  drawThumb(tile,item).catch(()=>{}).finally(()=>{
   item.loading=false;thumbJobs--;pumpThumbs()
  })
 }
}
async function drawThumb(tile,item){
 const m=item.m
 if(m.needsFilm||concealed(m)||!messages.has(m.id))return
 const photo=m.kind==='photo'
 const src=node(photo?'img':'video')
 if(!photo){src.muted=true;src.playsInline=true;src.preload='auto'}
 const blob=await attachmentBlob(m)
 if(!tile.isConnected||!item.near||!hub.open)return
 // WebKit can paint a transparent frame for a detached video, even
 // after loadeddata. Attach it just for decoding, without starting playback.
 if(!photo){src.className='thumbSource';src.setAttribute('aria-hidden','true');tile.append(src)}
 const url=URL.createObjectURL(blob)
 try{
  await new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>reject(Error()),3500)
   src.onerror=()=>{clearTimeout(timer);reject(Error())}
   src[photo?'onload':'onloadeddata']=()=>{clearTimeout(timer);resolve()}
   src.src=url
  })
  if(!item.near||!tile.isConnected||!hub.open)return
  const canvas=node('canvas')
  const w=photo?src.naturalWidth:src.videoWidth,h=photo?src.naturalHeight:src.videoHeight,d=Math.min(w,h)
  if(!d)return
  canvas.width=canvas.height=Math.min(300,d)
  const ctx=canvas.getContext('2d')
  ctx.drawImage(src,(w-d)/2,(h-d)/2,d,d,0,0,canvas.width,canvas.height)
  tile.prepend(canvas)
 }finally{
  src.onerror=src.onload=src.onloadeddata=null
  src.removeAttribute('src');if(!photo){src.load();src.remove()}
  URL.revokeObjectURL(url)
 }
}
function mediaTile(m){
 const sealed=concealed(m)
 const tile=node('button','mediaTile')
 tile.setAttribute('aria-label',excerpt(m)+' · '+itemInfo(m))
 tile.append(hubIcon(sealed?'mist':'photo'))
 if(m.kind!=='photo'){
  const badge=node('span','playBadge');badge.append(hubIcon('play'));tile.append(badge)
 }
 if(!sealed){tiles.set(tile,{m});tileObserver.observe(tile)}
 tile.onclick=async()=>{
  if(!messages.has(m.id))return
  if(sealed||m.needsFilm)return jumpFromHub(m.id)
  if(tile.disabled)return
  tile.disabled=true
  try{
   const blob=await attachmentBlob(m)
   if(hub.open&&tile.isConnected)inspect(m,blob)
  }catch{reportItem('Не удалось открыть вложение')}
  finally{tile.disabled=false}
 }
 return tile
}
