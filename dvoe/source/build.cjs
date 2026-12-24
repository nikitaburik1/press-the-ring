const fs = require('node:fs')
const esbuild = require('esbuild')
// 8,000,000 bytes expand to 10,666,668 bytes in the encrypted JSON.
// Configure only the two envelope readers (outer message and inner ciphertext).
// Leave all other decoder limits, authentication and session handling unchanged.
esbuild.build({
 entryPoints:['app.js'], bundle:true, external:['crypto'], minify:true,
 outfile:process.argv[2]||'../app.js',
 plugins:[{name:'envelope-size',setup(build){
  let loaded=false
  build.onLoad({filter:/[\\/]@wireapp[\\/]proteus[\\/]src[\\/]message[\\/]Envelope\.js$/},args=>{
   const code=fs.readFileSync(args.path,'utf8')
   const pattern='new cbor_1.Decoder(buf)'
   if(code.split(pattern).length!==3)throw Error('Check envelope decoder configuration after dependency upgrade')
   loaded=true
   return {contents:code.replaceAll(pattern,'new cbor_1.Decoder(buf, {max_bytes_length: 11_000_000, max_array_length: 1000, max_nesting: 16, max_object_size: 1000, max_text_length: 5 * 1024 * 1024})')}
  })
  build.onEnd(()=>{if(!loaded)throw Error('Envelope decoder was not configured')})
 }}]
}).catch(e=>{console.error(e);process.exitCode=1})
