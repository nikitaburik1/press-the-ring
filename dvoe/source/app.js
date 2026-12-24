const API='https://dvoe-relay-j8m3q.crispember64.chatgpt.site'
import * as P from '@wireapp/proteus'
import * as db from 'idb-keyval'
const storage=db.createStore('dvoe-chat-v1','vault')
const get=k=>db.get(k,storage),set=(k,v)=>db.set(k,v,storage),setMany=rows=>db.setMany(rows,storage),entries=()=>db.entries(storage),del=k=>db.del(k,storage)
const $=id=>document.getElementById(id),enc=new TextEncoder(),dec=new TextDecoder(),sub=crypto.subtle
const {IdentityKeyPair,PreKey,PreKeyBundle}=P.keys,{Session}=P.session
function b64(bytes){const a=new Uint8Array(bytes);let s='';for(let i=0;i<a.length;i+=16384)s+=String.fromCharCode(...a.subarray(i,i+16384));return btoa(s)}
const raw=s=>Uint8Array.from(atob(s),x=>x.charCodeAt(0)).buffer
const random=n=>crypto.getRandomValues(new Uint8Array(n))
let token,slot,key,state,identity,profile,peer,session,exclusive,toast,busy=false,active=false
function warn(e){$('error').hidden=false;$('error').textContent=e.message||String(e);clearTimeout(toast);toast=setTimeout(()=>$('error').hidden=true,6000)}
async function api(path,data={}){
 const r=await fetch(API+'/'+path,{credentials:'omit',redirect:'error',method:'POST',headers:{'Content-Type':'application/json','X-Duo':token||''},body:JSON.stringify(data),signal:AbortSignal.timeout(30000)})
 if(r.status===401)location.reload()
 if(!r.headers.get('content-type')?.includes('application/json'))throw Error('Сервер сообщений недоступен')
 const v=await r.json();if(!r.ok)throw Object.assign(Error('Сервер отклонил запрос'),{status:r.status});return v
}
async function seal(id,value){
 const iv=random(12)
 return [id,{iv,c:await sub.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(id)},key,enc.encode(JSON.stringify(value)))}]
}
async function open(id,{iv,c}){return JSON.parse(dec.decode(await sub.decrypt({name:'AES-GCM',iv,additionalData:enc.encode(id)},key,c)))}
async function commit(msg){
 state.session=session?b64(session.serialise()):null
 const rows=[await seal('state',state)]
 if(msg)rows.push(await seal('msg'+msg.id,msg))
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
 $('password').autocomplete=register?'new-password':'current-password'
 if(!register)$('info').textContent=profile.pending?'Проверим, завершилась ли регистрация с этим ключом. Код не нужен.':'Ключ сохранён здесь. Для входа нужен только пароль.'
}
$('register').onclick=()=>form(true)
$('copyLink').onclick=async()=>{
 const url=new URL('./',location.href).href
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
 profile=await get('profile')
 if(profile){
 if(profile.pending&&(navigator.standalone||matchMedia('(display-mode: standalone)').matches)){
 offerAccess('Регистрация не подтверждена','Если уже входил в Safari, скопируй адрес и открой его в обычной вкладке Safari. История и ключ остались там.')
 $('register').textContent='Продолжить регистрацию'
 const retry=document.createElement('button')
 retry.textContent='Проверить ключ этой иконки'
 retry.onclick=()=>form(false)
 $('access').append(retry)
 }else form(false)
 return
 }
 const standalone=navigator.standalone||matchMedia('(display-mode: standalone)').matches
 offerAccess(standalone?'Вход с иконки':'Вход в чат',standalone?
 'Здесь нет ключа Safari. Если уже регистрировался, скопируй адрес и вставь его в обычную вкладку Safari. Повторно вводить код не нужно.':
 'В этом браузере нет ключа. Если аккаунт уже создан, открой чат там, где регистрировался. Для нового аккаунта понадобится приглашение.')
}
start().catch(e=>{ $('accessTitle').textContent='Не удалось открыть хранилище';$('accessHint').textContent=e.message })
$('auth').onsubmit=async e=>{
 e.preventDefault();if(!exclusive)return
 $('enter').disabled=true
 try{
 if(!$('extra').hidden&&!/^[A-Za-z0-9_-]{32}$/.test($('invite').value.trim()))throw Error('Вставь один полный код приглашения')
 const name=$('login').value.toLowerCase(),password=$('password').value
 if(profile&&profile.name!==name)throw Error('Используй логин, с которым начал регистрацию на этом устройстве')
 const salt=profile?.salt||random(24)
 const base=await sub.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits'])
 const bits=await sub.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},base,512)
 key=await sub.importKey('raw',bits.slice(0,32),'AES-GCM',false,['encrypt','decrypt'])
 if(!profile){
 identity=new IdentityKeyPair();const pre=new PreKey(1)
 state={identity:b64(identity.serialise()),pre:b64(pre.serialise()),device:b64(random(32)),out:[],seen:[]}
 const p={name,salt,bundle:b64(PreKeyBundle.signed(identity,pre).serialise()),pending:true}
 await setMany([['profile',p],await seal('state',state)]);profile=p
 }else{
 try{state=await open('state',await get('state'))}catch{throw Error('Неверный пароль или повреждены данные')}
 identity=IdentityKeyPair.deserialise(raw(state.identity))
 }
 const registering=!$('extra').hidden
 let response
 try{
  response=await api('auth',{slot:profile.slot||(!registering?1:undefined),name,pass:b64(bits.slice(32)),device:state.device,bundle:profile.bundle,invite:registering?$('invite').value.trim():''})
 }catch(e){
  if(e.status!==403)throw e
  if(!profile.pending)throw Error('Сервер не подтвердил ключ устройства. Не очищай данные браузера.')
  $('password').value=''
  offerAccess('Вход не подтверждён','Если уже общался в Safari, открой тот же адрес в Safari. Использованное приглашение не переносит ключ. Если регистрация ещё не состоялась, проверь код и логин.')
  $('register').textContent='Продолжить регистрацию'
  return
 }
 token=response.token;slot=response.slot;profile.slot=slot;profile.pending=false;await set('profile',profile)
 $('password').value=$('invite').value=''
 if(state.session)session=Session.deserialise(identity,raw(state.session))
 const history=[]
 for(const [id,v] of await entries())if(id.startsWith('msg'))history.push(await open(id,v))
 history.sort((a,b)=>a.time-b.time).forEach(show)
 $('gate').hidden=true;$('chat').hidden=false;active=true;await sync()
 }catch(err){warn(err)}finally{$('enter').disabled=false}
}
function lock(){
 if(!active)return
 active=false;$('chat').hidden=true
 fetch(API+'/exit',{credentials:'omit',redirect:'error',method:'POST',headers:{'X-Duo':token,'Content-Type':'application/json'},body:'{}',keepalive:true}).catch(()=>{})
 location.reload()
}
$('leave').onclick=lock
document.addEventListener('visibilitychange',()=>{if(document.hidden)lock()})
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()})
function show(m){
 if(m.expiry&&m.expiry<=Date.now()){del('msg'+m.id);return}
 const el=document.createElement('div');el.className='msg'+(m.mine?' mine':'');el.dataset.expiry=m.expiry;el.id=m.id
 if(m.kind==='text')el.textContent=m.value
 else{
 const media=document.createElement(m.kind==='video'?'video':'audio')
 media.src=URL.createObjectURL(new Blob([raw(m.value)],{type:m.mime}));media.controls=true;media.playsInline=true;media.preload='metadata';el.append(media)
 }
 const detail=document.createElement('small');detail.textContent=new Date(m.time).toLocaleTimeString('ru',{hour:'2-digit',minute:'2-digit'})+(m.expiry?' · до '+new Date(m.expiry).toLocaleString('ru',{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'}):'')
 el.append(detail);$('stream').append(el);bottom()
}
function bottom(){const s=$('stream');s.scrollTop=s.scrollHeight}
setInterval(()=>{for(const el of [...$('stream').children])if(+el.dataset.expiry&&+el.dataset.expiry<=Date.now()){
 const media=el.querySelector('audio,video');if(media){media.pause();URL.revokeObjectURL(media.src)}
 del('msg'+el.id);el.remove()
}},500)
async function queue(kind,value='',mime=''){
 const time=Date.now(),ttl=kind==='hello'?0:+$('timer').value
 const m={kind,value,mime,time,expiry:ttl?time+ttl*1000:0,id:slot+':'+crypto.randomUUID()}
 const body=b64(Session.encrypt(session,enc.encode(JSON.stringify(m))).serialise())
 state.out.push({id:m.id,body,expiry:m.expiry})
 await commit(kind==='hello'?null:{...m,mine:true})
}
async function receive(item){
 if(!state.seen.includes(item.id)){
 const env=P.message.Envelope.deserialise(raw(item.body))
 const store={load_prekey:async id=>id===1&&state.pre?PreKey.deserialise(raw(state.pre)):undefined,delete_prekey:async id=>id}
 let data,next
 if(!session){[next,data]=await Session.init_from_message(identity,store,env)}
 else{next=Session.deserialise(identity,session.serialise());data=await next.decrypt(store,env)}
 if(next.remote_identity.fingerprint()!==PreKeyBundle.deserialise(raw(peer.bundle)).identity_key.fingerprint())throw Error('Ключ не совпадает')
 const m=JSON.parse(dec.decode(data))
 if(m.id!==item.id||!['hello','text','audio','video'].includes(m.kind))throw Error('Ошибка проверки конверта')
 session=next;state.pre=null;state.seen.push(item.id);state.seen=state.seen.slice(-512)
 await commit(m.kind==='hello'?null:{...m,mine:false})
 }
 await api('ack',{id:item.id})
}
async function sync(verify=false){
 if(!active||busy)return
 busy=true
 try{
 const r=await api('poll')
 if(state.pin&&r.peer?.bundle!==state.pin)throw Error('Ключ изменился. Обмен остановлен.')
 if(!r.peer){$('status').textContent='Ожидание регистрации';return}
 if(peer&&peer.bundle!==r.peer.bundle)throw Error('Ключ изменился. Закройте чат.')
 peer=r.peer;$('who').textContent='@'+peer.name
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
 if(r.item)await receive(r.item)
 if(state.out.length){
 const packet=state.out[0]
 if(!packet.expiry||packet.expiry>Date.now())await api('send',packet)
 state.out.shift();await commit()
 }
 if(session){
 if(!$('pair').hidden){$('pair').hidden=true;$('stream').hidden=false;$('bar').hidden=false;bottom()}
 $('status').textContent=state.out.length?'В очереди · '+state.out.length:'Сквозное шифрование'
 }else{$('verify').hidden=true;$('digits').textContent='';$('heading').textContent='Код подтверждён';$('hint').textContent='Ждём подтверждения на первом iPhone.'}
 }catch(e){$('status').textContent='Обмен приостановлен';warn(e)}
 finally{busy=false}
}
$('verify').onclick=()=>sync(true)
setInterval(()=>sync(),3300)
async function send(...args){
 while(busy)await new Promise(r=>setTimeout(r,60))
 if(!active||!session)return
 busy=true
 try{await queue(...args);$('timer').value='0'}finally{busy=false}
 sync()
}
$('line').oninput=()=>{$('send').hidden=!$('line').value.trim();$('mic').hidden=$('camera').hidden=!$('send').hidden}
$('compose').onsubmit=async e=>{
 e.preventDefault();const v=$('line').value.trim();if(!v)return
 $('line').value='';$('line').oninput()
 try{await send('text',v)}catch(err){warn(err)}
}
let rec
async function record(video){
 if(rec)return
 let stream,tick,discard=false
 try{
 rec=true;stream=await navigator.mediaDevices.getUserMedia({audio:true,video:video?{facingMode:'user',width:480,height:480}:false})
 const recorder=new MediaRecorder(stream,{videoBitsPerSecond:650000,audioBitsPerSecond:64000})
 const chunks=[],start=Date.now()
 recorder.ondataavailable=e=>chunks.push(e.data)
 function stop(cancel){discard=cancel;clearInterval(tick);if(recorder.state!=='inactive')recorder.stop()}
 recorder.onstop=async()=>{
 clearInterval(tick);stream.getTracks().forEach(t=>t.stop());$('preview').srcObject=null;rec=false;$('record').hidden=true;$('bar').hidden=false
 if(discard)return
 try{
 const blob=new Blob(chunks)
 if(!blob.size||blob.size>8000000)throw Error('Запись должна быть от 1 байта до 8 МБ')
 await send(video?'video':'audio',b64(await blob.arrayBuffer()),chunks[0].type||recorder.mimeType)
 }catch(e){warn(e)}
 }
 $('preview').hidden=!video;if(video)$('preview').srcObject=stream
 $('finish').onclick=()=>stop(false);$('cancel').onclick=()=>stop(true)
 recorder.start();$('bar').hidden=true;$('record').hidden=false;$('seconds').textContent='● 0 с · до 60 с'
 tick=setInterval(()=>{const s=Math.floor((Date.now()-start)/1000);$('seconds').textContent='● '+s+' с · до 60 с';if(s>=60)stop(false)},250)
 }catch(e){rec=false;stream?.getTracks().forEach(t=>t.stop());warn('Не удалось начать запись. Проверьте разрешения Safari.')}
}
$('mic').onclick=()=>record(false);$('camera').onclick=()=>record(true)

// iOS may pan the visual viewport without resizing the document.
function revealField(){
 const el=document.activeElement
 if(!el?.matches('#auth input'))return
 const vv=window.visualViewport
 const target=(vv?.offsetTop||0)+Math.max(48,Math.min(110,((vv?.height||innerHeight)-175)/2))
 const dy=el.getBoundingClientRect().top-target
 if(Math.abs(dy)>3)window.scrollBy(0,dy)
}
let settle
function followKeyboard(){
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
