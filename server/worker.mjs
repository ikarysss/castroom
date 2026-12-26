const origin='https://ikarysss.github.io'
const headers={'Content-Type':'application/json','Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Access-Control-Allow-Origin':origin,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'Content-Type','Vary':'Origin'}
function reply(x,status=200){return new Response(JSON.stringify(x),{status,headers})}
const key='zain/current.json'
export default {async fetch(req,env){
 if(req.method==='OPTIONS')return new Response(null,{headers,status:204})
 if(new URL(req.url).pathname!=='/sync'||req.method!=='POST')return reply({locked:true},403)
 if(req.headers.get('Origin')!==origin)return reply({locked:true},403)
 if(+req.headers.get('content-length')>25000000)return reply({error:'size'},413)
 try{
 const payload=await req.json()
 if(payload.intake&&JSON.stringify(payload).length>6000)return reply({},413)
 if(payload.intake&&!payload.token)return await intake(env.BUCKET,payload,false)
 const {token,revision,project,check,remember,revoke}=payload
 if(typeof token!=='string'||!/^(?:device-)?[a-f0-9]{64}$/.test(token)||!env.AUTH_HASH)return reply({locked:true},401)
 const hex=bytes=>Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('')
 const digest=async value=>hex(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))))
 const bucket=env.BUCKET
 const devicePath=async t=>'sessions/'+await digest(env.AUTH_HASH+':'+t)
 if(token.startsWith('device-')){
   const path=await devicePath(token)
   if(revoke){await bucket.delete(path);return reply({revoked:true})}
   const record=await bucket.get(path)
   if(!record)return reply({locked:true},401)
   if(!((await record.json()).expires>Date.now())){await bucket.delete(path);return reply({locked:true},401)}
   if(remember)return reply({locked:true},403)
 }else{
   if(await digest(token)!==env.AUTH_HASH)return reply({locked:true},401)
   if(remember){
     const device='device-'+hex(crypto.getRandomValues(new Uint8Array(32)))
     const expires=Date.now()+90*86400000
     await bucket.put(await devicePath(device),JSON.stringify({expires}))
     return reply({device,expires})
   }
 }
 if(payload.intake)return await intake(bucket,payload,true)
 if(check)return reply({ok:true})
 if(project!==undefined){
 if(!revision||!Array.isArray(project.members)||project.title!=='Zain Commercial'||project.members.some(m=>!m||!(/^[a-z0-9-]+$/i.test(String(m.id)))||typeof m.name!=='string'||m.photo&&!/^data:image\/jpeg;base64,[a-zA-Z0-9+/=]+$/.test(m.photo)))return reply({error:'invalid'},400)
 const value=JSON.stringify(project)
 if(value.length>24000000)return reply({error:'size'},413)
 const result=await bucket.put(key,value,{onlyIf:revision==='initial'?{etagDoesNotMatch:'*'}:{etagMatches:revision}})
 return result?reply({revision:result.etag}):reply({conflict:true},409)
 }
 const head=await bucket.head(key)
 if(revision===(head?.etag||'initial'))return reply({revision})
 if(!head)return reply({revision:'initial',project:await initial(env)})
 const obj=await bucket.get(key)
 return reply({revision:obj.etag,project:await obj.json()})
 }catch{return reply({error:'Service unavailable'},503)}
}}

const defaultId='c620b818-e713-417f-98b6-f56cb184c9fd'
const validId=x=>typeof x==='string'&&/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)
async function intake(bucket,p,admin){
 const {action,id,rowId,data}=p
 const prefix='intake/v1/'
 const error=(message,status=400)=>reply({error:message},status)
 if(!admin&&!['info','submit'].includes(action))return error('Locked',401)
 if(action==='list'){
   const forms={[defaultId]:'Cast details'}
   let cursor
   do{
     const list=await bucket.list({prefix,include:['customMetadata'],cursor})
     for(const obj of list.objects)forms[obj.key.slice(prefix.length)]=decodeURIComponent(obj.customMetadata.title)
     cursor=list.truncated?list.cursor:null
   }while(cursor)
   return reply({forms})
 }
 if(!validId(id))return error('Invalid link')
 const path=prefix+id
 for(let attempt=0;attempt<7;attempt++){
  const obj=await bucket.get(path)
  if(!obj&&id!==defaultId&&action!=='create')return error('Link unavailable',404)
  const form=obj?await obj.json():{title:'Cast details',open:true,rows:[]}
  if(action==='info')return reply({title:form.title,open:form.open})
  if(action==='read')return reply(form)
  if(action==='create'){
   if(obj||typeof p.title!=='string'||!p.title.trim()||p.title.length>80)return error('Invalid production')
   form.title=p.title.trim()
  }else if(action==='toggle'&&typeof p.open==='boolean')form.open=p.open
  else if(action==='remove'&&validId(rowId))form.rows=form.rows.filter(x=>x.id!==rowId)
  else if(action==='submit'){
   if(!form.open)return error('Closed',410)
   if(!validId(rowId)||!data)return error('Invalid entry')
   const row={id:rowId,received:new Date().toISOString()}
   for(const k of 'name phone age nationality role height top pants shoes available contact group sneakers dress weight notes'.split(' ')){
    const v=data[k]??''
    if(typeof v!=='string'||v.length>(['available','notes'].includes(k)?600:100))return error('Invalid field')
    row[k]=v.trim()
   }
   if(['name','phone','age','nationality','role','height','top','pants','shoes','available'].some(k=>!row[k])||!/^\+?[0-9 ()-]+$/.test(row.phone)||!/^\d{7,15}$/.test(row.phone.replace(/\D/g,'')))return error('Check required fields')
   if(form.rows.some(x=>x.id===rowId))return reply({ok:true})
   if(form.rows.length>=500)return error('Full',409)
   form.rows.unshift(row)
  }else return error('Unknown action')
  const result=await bucket.put(path,JSON.stringify(form),{onlyIf:obj?{etagMatches:obj.etag}:{etagDoesNotMatch:'*'},customMetadata:{title:encodeURIComponent(form.title)}})
  if(result)return reply({ok:true})
  await new Promise(resolve=>setTimeout(resolve,80+Math.random()*220))
 }
 return error('Retry',503)
}

// Private Zain seed data is deliberately excluded from source control.
async function initial(){return {title:'Zain Commercial',members:[]}}
