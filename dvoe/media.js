// Transfers operate on ciphertext; the relay never receives the file key.
const encoder=new TextEncoder()
self.onmessage=async({data:{job,op,bytes,secret,id,n}})=>{
 try{
  let result
  if(op==='decode'){
   const s=atob(bytes),v=new Uint8Array(s.length)
   for(let i=0;i<s.length;i++)v[i]=s.charCodeAt(i)
   result=v.buffer
  }else{
   const key=await crypto.subtle.importKey('raw',secret,'AES-GCM',false,[op])
   const iv=op==='encrypt'?crypto.getRandomValues(new Uint8Array(12)):new Uint8Array(bytes,0,12)
   const params={name:'AES-GCM',iv,additionalData:encoder.encode('both.round.1/'+id+'/'+n)}
   if(op==='encrypt'){
    const c=await crypto.subtle.encrypt(params,key,bytes)
    const v=new Uint8Array(12+c.byteLength);v.set(iv);v.set(new Uint8Array(c),12);result=v.buffer
   }else result=await crypto.subtle.decrypt(params,key,new Uint8Array(bytes,12))
  }
  self.postMessage({job,result},[result])
 }catch{self.postMessage({job,error:true})}
}
