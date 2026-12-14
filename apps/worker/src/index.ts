interface Env { DB: D1Database; MEDIA: R2Bucket; APP_ENV: string; PUBLIC_APP_ORIGIN: string; ADMIN_SETUP_KEY?: string }
type User = { id:string; email:string; name:string|null; role:string };
const H = {'content-type':'application/json; charset=utf-8','x-content-type-options':'nosniff','cache-control':'no-store'};
const json=(data:unknown,status=200,origin?:string)=>new Response(JSON.stringify(data),{status,headers:{...H,...(origin?{'access-control-allow-origin':origin,'access-control-allow-credentials':'true','vary':'Origin'}:{})}});
const uid=()=>crypto.randomUUID(), enc=new TextEncoder();
const b64=(b:Uint8Array)=>btoa(String.fromCharCode(...b)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const randomToken=(n=32)=>{const b=new Uint8Array(n);crypto.getRandomValues(b);return b64(b)};
async function digest(s:string){return b64(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s))))}
async function passwordHash(password:string){const salt=randomToken(16);const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:100000,hash:'SHA-256'},key,256);return 'pbkdf2$100000$'+salt+'$'+b64(new Uint8Array(bits))}
async function verifyPassword(password:string,stored:string){const [alg,it,salt,hash]=stored.split('$');if(alg!=='pbkdf2'||!salt||!hash)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:Number(it),hash:'SHA-256'},key,256);return b64(new Uint8Array(bits))===hash}
function cookie(req:Request,name:string){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)}
function cookieHeader(value:string,maxAge:number,secure:boolean){return 'esm_session='+value+'; HttpOnly; SameSite='+(secure?'None':'Lax')+'; Path=/; Max-Age='+maxAge+(secure?'; Secure':'')}
async function body(req:Request){try{return await req.json() as Record<string,unknown>}catch{return null}}
const str=(v:unknown,n:number)=>typeof v==='string'&&v.trim().length>0&&v.trim().length<=n;
const iso=()=>new Date().toISOString();
async function currentUser(req:Request,env:Env):Promise<User|null>{const token=cookie(req,'esm_session');if(!token)return null;return await env.DB.prepare('SELECT u.id,u.email,u.name,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=? AND s.expires_at>?').bind(await digest(token),iso()).first<User>()}
function withCookie(data:unknown,token:string,secure:boolean,origin:string){return new Response(JSON.stringify(data),{status:200,headers:{...H,'access-control-allow-origin':origin,'access-control-allow-credentials':'true','vary':'Origin','set-cookie':cookieHeader(token,604800,secure)}})}
function noCookie(origin:string,secure:boolean){return new Response(JSON.stringify({ok:true}),{status:200,headers:{...H,'access-control-allow-origin':origin,'access-control-allow-credentials':'true','vary':'Origin','set-cookie':cookieHeader('',0,secure)}})}
const eventStatus=(s:unknown)=>s==='published'?'publicado':s==='archived'?'arquivado':s==='draft'||s==='preview'?'rascunho':s;
const eventStatusOut=(s:string)=>s==='publicado'?'published':s==='arquivado'?'archived':'draft';
const rsvpStatus=(s:unknown)=>s==='confirmed'?'confirmado':s==='declined'?'recusado':s;
export default { async fetch(req:Request,env:Env) {
 const u=new URL(req.url),secure=u.protocol==='https:';
 const origin=req.headers.get('origin');
 const allowedOrigins=new Set([env.PUBLIC_APP_ORIGIN,'https://eventos-studio-mario-web.miguelmaio132.workers.dev'].filter(Boolean));
 const corsOrigin=origin&&allowedOrigins.has(origin)?origin:env.PUBLIC_APP_ORIGIN;
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':corsOrigin,'access-control-allow-methods':'GET,POST,PUT,PATCH,DELETE,OPTIONS','access-control-allow-headers':'content-type, authorization','access-control-allow-credentials':'true','vary':'Origin'}});
 if(origin&&!allowedOrigins.has(origin))return json({error:'Origem não autorizada.'},403);
 const reply=(data:unknown,status=200)=>json(data,status,corsOrigin);
 if(u.pathname==='/api/health'&&req.method==='GET'){try{await env.DB.prepare('SELECT 1').first();return reply({status:'ok',database:'connected',environment:env.APP_ENV})}catch{return reply({status:'degraded',database:'unavailable'},503)}}
 if(u.pathname==='/api/setup'&&req.method==='POST'){
  if(!env.ADMIN_SETUP_KEY)return reply({error:'Configuração inicial desativada: falta ADMIN_SETUP_KEY.'},503);
  const b=await body(req);if(!b||b.setupKey!==env.ADMIN_SETUP_KEY||!str(b.email,254)||!str(b.password,200)||String(b.password).length<12||!str(b.name,120))return reply({error:'Dados inválidos ou chave incorreta. A palavra-passe deve ter pelo menos 12 caracteres.'},422);
  const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first<{n:number}>();if((count?.n||0)>0)return reply({error:'Já existem utilizadores. A configuração inicial está bloqueada.'},409);
  const id=uid();await env.DB.prepare('INSERT INTO users(id,email,password_hash,role,name) VALUES(?,?,?,?,?)').bind(id,String(b.email).toLowerCase(),await passwordHash(String(b.password)),'admin',String(b.name)).run();return reply({created:true},201)
 }
 if(u.pathname==='/api/auth/login'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.email,254)||!str(b.password,200))return reply({error:'Email e palavra-passe são obrigatórios.'},422);
  const user=await env.DB.prepare('SELECT id,email,password_hash,name,role FROM users WHERE email=?').bind(String(b.email).toLowerCase()).first<User&{password_hash:string}>();if(!user||!await verifyPassword(String(b.password),user.password_hash))return reply({error:'Credenciais inválidas.'},401);
  const token=randomToken();await env.DB.prepare('INSERT INTO sessions(id,user_id,expires_at) VALUES(?,?,?)').bind(await digest(token),user.id,new Date(Date.now()+604800000).toISOString()).run();return withCookie({user:{id:user.id,email:user.email,name:user.name,role:user.role}},token,secure,env.PUBLIC_APP_ORIGIN)
 }
 if(u.pathname==='/api/auth/logout'&&req.method==='POST'){const token=cookie(req,'esm_session');if(token)await env.DB.prepare('DELETE FROM sessions WHERE id=?').bind(await digest(token)).run();return noCookie(env.PUBLIC_APP_ORIGIN,secure)}
 if(u.pathname==='/api/auth/me'&&req.method==='GET'){const user=await currentUser(req,env);return user?reply({user}):reply({error:'Não autenticado.'},401)}
 if(u.pathname==='/api/requests'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.name,120)||!str(b.phone,30)||!str(b.category,80))return reply({error:'Preencha nome, telefone e categoria.'},422);
  const clientId=uid(),orderId=uid();await env.DB.batch([
   env.DB.prepare('INSERT INTO clients(id,name,phone,email,notes) VALUES(?,?,?,?,?)').bind(clientId,String(b.name).trim(),String(b.phone).trim(),typeof b.email==='string'?b.email:null,null),
   env.DB.prepare('INSERT INTO orders(id,client_id,category,status,details) VALUES(?,?,?,?,?)').bind(orderId,clientId,String(b.category).trim(),'recebido',typeof b.details==='string'?b.details.slice(0,2000):'')
  ]);return reply({id:orderId,status:'recebido'},201)
 }
 const publicMusicMatch=u.pathname.match(/^\/media\/music\/([a-f0-9-]+)\/([A-Za-z0-9._-]+)$/);
 if(publicMusicMatch&&req.method==='GET'){
  const event=await env.DB.prepare("SELECT info_json FROM events WHERE id=? AND status='publicado'").bind(publicMusicMatch[1]).first<{info_json:string|null}>();
  if(!event)return reply({error:'Música não encontrada.'},404);
  let settings:Record<string,unknown>={};try{settings=JSON.parse(event.info_json||'{}')}catch{}
  const key='events/'+publicMusicMatch[1]+'/music/'+publicMusicMatch[2];
  if(settings.musicKey!==key)return reply({error:'Música não encontrada.'},404);
  const object=await env.MEDIA.get(key);if(!object)return reply({error:'Ficheiro de música não encontrado.'},404);
  return new Response(object.body,{headers:{'content-type':object.httpMetadata?.contentType||'audio/mpeg','content-disposition':'inline','cache-control':'public, max-age=3600','x-content-type-options':'nosniff','etag':object.httpEtag}})
 }
 const mediaMatch=u.pathname.match(/^\/media\/(.+)$/);
 if(mediaMatch&&req.method==='GET'){
  let key='';try{key=decodeURIComponent(mediaMatch[1])}catch{return reply({error:'Endereço de ficheiro inválido.'},400)}
  const photo=await env.DB.prepare('SELECT mime FROM photos WHERE r2_key=? AND approved=1').bind(key).first<{mime:string}>();
  if(!photo)return reply({error:'Imagem não encontrada.'},404);
  const object=await env.MEDIA.get(key);if(!object)return reply({error:'Imagem não encontrada.'},404);
  return new Response(object.body,{headers:{'content-type':photo.mime,'cache-control':'public, max-age=3600','x-content-type-options':'nosniff','etag':object.httpEtag}})
 }
 const publicPhotos=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)\/photos$/);
 if(publicPhotos&&req.method==='GET'){
  const rows=await env.DB.prepare("SELECT p.id,p.r2_key,p.mime,p.created_at FROM photos p JOIN events e ON e.id=p.event_id WHERE e.slug=? AND e.status='publicado' AND p.approved=1 ORDER BY p.created_at DESC LIMIT 100").bind(publicPhotos[1]).all<{id:string;r2_key:string;mime:string;created_at:string}>();
  return reply(rows.results.map(p=>({id:p.id,url:'/media/'+encodeURIComponent(p.r2_key),mime:p.mime,created_at:p.created_at})))
 }
 const adminPhotos=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/photos$/);
 if(adminPhotos&&req.method==='GET'){
  const photoUser=await currentUser(req,env);if(!photoUser)return reply({error:'Autenticação necessária.'},401);if(!['admin','staff'].includes(photoUser.role))return reply({error:'Sem permissão para gerir fotografias.'},403);
  const rows=await env.DB.prepare('SELECT id,r2_key,mime,size,approved,created_at FROM photos WHERE event_id=? ORDER BY created_at DESC LIMIT 200').bind(adminPhotos[1]).all();
  return reply(rows.results.map((p:any)=>({...p,url:'/media/'+encodeURIComponent(p.r2_key)})))
 }
 if(adminPhotos&&req.method==='GET'){
  if(!await currentUser(req,env))return reply({error:'Autenticação necessária.'},401);
  const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(adminPhotos[1]).first();
  if(!event)return reply({error:'Evento não encontrado.'},404);
  const rows=await env.DB.prepare('SELECT id,r2_key FROM photos WHERE event_id=? ORDER BY created_at DESC LIMIT 200').bind(adminPhotos[1]).all<{id:string;r2_key:string}>();
  return reply(rows.results.map(p=>({id:p.id,url:'/media/'+encodeURIComponent(p.r2_key)})))
 }
 if(adminPhotos&&req.method==='POST'){
  if(!await currentUser(req,env))return reply({error:'Autenticação necessária.'},401);
  const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(adminPhotos[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  let form:FormData;try{form=await req.formData()}catch{return reply({error:'Envie uma imagem em formato multipart/form-data.'},400)}
  const file=form.get('file') as unknown as File|null;if(!file)return reply({error:'Selecione uma imagem.'},422);
  const allowed=['image/jpeg','image/png','image/webp'];if(!allowed.includes(file.type))return reply({error:'Formato não permitido. Use JPG, PNG ou WebP.'},415);
  if(file.size<1||file.size>8*1024*1024)return reply({error:'A imagem deve ter até 8 MB.'},413);
  let gallery=await env.DB.prepare('SELECT id FROM galleries WHERE event_id=? ORDER BY rowid LIMIT 1').bind(adminPhotos[1]).first<{id:string}>();
  if(!gallery){const gid=uid();await env.DB.prepare('INSERT INTO galleries(id,event_id,name,collaborative) VALUES(?,?,?,?)').bind(gid,adminPhotos[1],'Galeria do evento',0).run();gallery={id:gid}}
  const ext=file.type==='image/jpeg'?'jpg':file.type==='image/png'?'png':'webp',key='events/'+adminPhotos[1]+'/'+uid()+'.'+ext;
  await env.MEDIA.put(key,file.stream(),{httpMetadata:{contentType:file.type,cacheControl:'public, max-age=3600'}});
  try{const id=uid();await env.DB.prepare('INSERT INTO photos(id,event_id,gallery_id,r2_key,mime,size,approved) VALUES(?,?,?,?,?,?,?)').bind(id,adminPhotos[1],gallery.id,key,file.type,file.size,1).run();return reply({uploaded:true,id,url:'/media/'+encodeURIComponent(key),size:file.size},201)}
  catch(e){await env.MEDIA.delete(key);return reply({error:'Não foi possível registar a imagem.'},500)}
 }
 if(adminPhotos&&req.method==='DELETE'){
  const photoUser=await currentUser(req,env);if(!photoUser)return reply({error:'Autenticação necessária.'},401);if(!['admin','staff'].includes(photoUser.role))return reply({error:'Sem permissão para gerir fotografias.'},403);
  const photoId=u.searchParams.get('photoId');if(!str(photoId,64))return reply({error:'Fotografia inválida.'},422);
  const photo=await env.DB.prepare('SELECT id,r2_key FROM photos WHERE id=? AND event_id=?').bind(photoId,adminPhotos[1]).first<{id:string;r2_key:string}>();
  if(!photo)return reply({error:'Fotografia não encontrada.'},404);
  await env.DB.prepare('DELETE FROM photos WHERE id=? AND event_id=?').bind(photoId,adminPhotos[1]).run();
  await env.MEDIA.delete(photo.r2_key);
  return reply({deleted:true})
 }
 const musicAdmin=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/music$/);
 if(musicAdmin&&(req.method==='POST'||req.method==='DELETE')){
  const musicUser=await currentUser(req,env);if(!musicUser)return reply({error:'Autenticação necessária.'},401);if(!['admin','staff'].includes(musicUser.role))return reply({error:'Sem permissão para gerir música.'},403);
  const current=await env.DB.prepare('SELECT info_json FROM events WHERE id=?').bind(musicAdmin[1]).first<{info_json:string|null}>();if(!current)return reply({error:'Evento não encontrado.'},404);
  let settings:Record<string,unknown>={};try{settings=JSON.parse(current.info_json||'{}')}catch{}
  if(req.method==='DELETE'){
   if(typeof settings.musicKey==='string')await env.MEDIA.delete(settings.musicKey);
   delete settings.musicKey;delete settings.musicUrl;delete settings.musicName;
   await env.DB.prepare('UPDATE events SET info_json=?,updated_at=? WHERE id=?').bind(JSON.stringify(settings),iso(),musicAdmin[1]).run();
   return reply({deleted:true})
  }
  let form:FormData;try{form=await req.formData()}catch{return reply({error:'Envie um ficheiro de áudio em multipart/form-data.'},400)}
  const file=form.get('file') as unknown as File|null;if(!file)return reply({error:'Selecione um ficheiro de música.'},422);
  const mimeMap:Record<string,string>={'audio/mpeg':'mp3','audio/mp3':'mp3','audio/mp4':'m4a','audio/x-m4a':'m4a','audio/aac':'aac','audio/wav':'wav','audio/x-wav':'wav','audio/ogg':'ogg','audio/webm':'webm'};
  const ext=mimeMap[file.type];if(!ext)return reply({error:'Formato não permitido. Utilize MP3, M4A, AAC, WAV, OGG ou WebM.'},415);
  if(file.size<1||file.size>20*1024*1024)return reply({error:'A música deve ter até 20 MB.'},413);
  const key='events/'+musicAdmin[1]+'/music/'+uid()+'.'+ext;
  await env.MEDIA.put(key,file.stream(),{httpMetadata:{contentType:file.type,cacheControl:'public, max-age=3600'}});
  const url='/media/music/'+musicAdmin[1]+'/'+key.split('/').pop();
  const oldKey=typeof settings.musicKey==='string'?settings.musicKey:null;
  settings.musicKey=key;settings.musicUrl=url;settings.musicName=file.name.slice(0,180);
  try{await env.DB.prepare('UPDATE events SET info_json=?,updated_at=? WHERE id=?').bind(JSON.stringify(settings),iso(),musicAdmin[1]).run();if(oldKey&&oldKey!==key)await env.MEDIA.delete(oldKey);return reply({uploaded:true,musicKey:key,musicUrl:url,musicName:settings.musicName},201)}
  catch(error){await env.MEDIA.delete(key);console.error('Music upload error:',error);return reply({error:'Não foi possível guardar a música do evento.'},500)}
 }
 const publicEvent=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)$/);
 if(publicEvent&&req.method==='GET'){const event=await env.DB.prepare("SELECT id,slug,name AS title,category AS category_slug,subtitle,description,hosts,honorees,message,substr(starts_at,1,10) AS event_date,CASE WHEN instr(starts_at,'T')>0 THEN substr(starts_at,12,5) ELSE NULL END AS start_time,CASE WHEN instr(ends_at,'T')>0 THEN substr(ends_at,12,5) ELSE NULL END AS end_time,timezone,venue_name,address,city,province,country,lat AS latitude,lng AS longitude,map_url,info_json AS settings_json FROM events WHERE slug=? AND status='publicado'").bind(publicEvent[1]).first<Record<string,unknown>>();if(!event)return reply({error:'Convite não encontrado.'},404);let envelopeTheme=null;try{const settings=JSON.parse(String(event.settings_json||'{}'));if(typeof settings.envelopeStyle==='string'){const row=await env.DB.prepare('SELECT id,name,category,description,design_json FROM envelope_themes WHERE id=? AND active=1').bind(settings.envelopeStyle).first<Record<string,unknown>>();if(row){let design={};try{design=JSON.parse(String(row.design_json||'{}'))}catch{}envelopeTheme={...row,...design}}}}catch{}const sections=await env.DB.prepare('SELECT kind AS section_type,content_json,position AS sort_order,enabled AS is_enabled FROM event_sections WHERE event_id=? AND enabled=1 ORDER BY position').bind(event.id).all<{section_type:string;content_json:string;sort_order:number;is_enabled:number}>();const mapped=sections.results.map(s=>{let content:Record<string,unknown>={};try{content=JSON.parse(s.content_json||'{}')}catch{}return {...s,title:typeof content.title==='string'?content.title:'',content_json:JSON.stringify(content)}});return reply({event,sections:mapped,envelope_theme:envelopeTheme})}
 const user=await currentUser(req,env);
 if(u.pathname.startsWith('/api/admin/')&&!user)return reply({error:'Autenticação necessária.'},401);
 if(u.pathname.startsWith('/api/admin/')&&user&&!['admin','staff'].includes(user.role))return reply({error:'Sem permissão para aceder à administração.'},403);
 if(u.pathname==='/api/admin/galleries'&&req.method==='GET'){
  const rows=await env.DB.prepare('SELECT g.id,g.event_id,g.name,g.collaborative,e.name AS event_name,COUNT(p.id) AS photos_count FROM galleries g JOIN events e ON e.id=g.event_id LEFT JOIN photos p ON p.gallery_id=g.id GROUP BY g.id ORDER BY g.rowid DESC LIMIT 300').all();
  return reply(rows.results)
 }
 if(u.pathname==='/api/admin/galleries'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.eventId,64)||!str(b.name,100))return reply({error:'Selecione um evento e indique o nome da galeria.'},422);
  const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(b.eventId).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  const id=uid();await env.DB.prepare('INSERT INTO galleries(id,event_id,name,collaborative) VALUES(?,?,?,?)').bind(id,b.eventId,String(b.name).trim(),b.collaborative?1:0).run();
  return reply({created:true,id},201)
 }
 const galleryId=u.pathname.startsWith('/api/admin/galleries/')?u.pathname.slice('/api/admin/galleries/'.length):'';
 if(galleryId&&req.method==='PATCH'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);
  if(b.name!==undefined&&!str(b.name,100))return reply({error:'Nome inválido.'},422);
  if(b.collaborative!==undefined&&typeof b.collaborative!=='boolean')return reply({error:'Estado colaborativo inválido.'},422);
  const exists=await env.DB.prepare('SELECT id FROM galleries WHERE id=?').bind(galleryId).first();if(!exists)return reply({error:'Galeria não encontrada.'},404);
  await env.DB.prepare('UPDATE galleries SET name=COALESCE(?,name),collaborative=COALESCE(?,collaborative) WHERE id=?').bind(b.name===undefined?null:String(b.name).trim(),b.collaborative===undefined?null:(b.collaborative?1:0),galleryId).run();
  return reply({updated:true})
 }
 if(u.pathname==='/api/admin/clients'&&req.method==='GET'){
  const rows=await env.DB.prepare("SELECT c.id,c.name,c.phone,c.email,c.notes,c.created_at,COUNT(o.id) AS orders_count,SUM(CASE WHEN o.status NOT IN('concluido','cancelado') THEN 1 ELSE 0 END) AS active_orders,MAX(o.created_at) AS last_order_at FROM clients c LEFT JOIN orders o ON o.client_id=c.id GROUP BY c.id ORDER BY COALESCE(MAX(o.created_at),c.created_at) DESC LIMIT 500").all();
  return reply(rows.results)
 }
 const clientMatch=u.pathname.match(/^\/api\/admin\/clients\/([a-f0-9-]+)$/);
 if(clientMatch&&req.method==='GET'){
  const client=await env.DB.prepare('SELECT id,name,phone,email,notes,created_at FROM clients WHERE id=?').bind(clientMatch[1]).first();
  if(!client)return reply({error:'Cliente não encontrado.'},404);
  const orders=await env.DB.prepare('SELECT id,category,status,details,created_at,updated_at FROM orders WHERE client_id=? ORDER BY created_at DESC LIMIT 100').bind(clientMatch[1]).all();
  return reply({client,orders:orders.results})
 }
 if(clientMatch&&req.method==='PATCH'){
  const b=await body(req);
  if(!b||!str(b.name,120)||!str(b.phone,30)||!(b.email===null||b.email===''||str(b.email,254))||!(b.notes===null||b.notes===''||str(b.notes,2000)))return reply({error:'Nome, telefone, email ou notas inválidos.'},422);
  const exists=await env.DB.prepare('SELECT id FROM clients WHERE id=?').bind(clientMatch[1]).first();
  if(!exists)return reply({error:'Cliente não encontrado.'},404);
  await env.DB.prepare('UPDATE clients SET name=?,phone=?,email=?,notes=? WHERE id=?').bind(String(b.name).trim(),String(b.phone).trim(),b.email?String(b.email).trim():null,b.notes?String(b.notes).trim():null,clientMatch[1]).run();
  return reply({updated:true})
 }
 if(u.pathname==='/api/admin/reports'&&req.method==='GET'){
  const rows=await env.DB.prepare(`SELECT e.id,e.name AS event_name,e.category,e.status,substr(e.starts_at,1,10) AS event_date,
   (SELECT COUNT(*) FROM guests g WHERE g.event_id=e.id) AS invited,
   (SELECT COUNT(*) FROM rsvps r WHERE r.event_id=e.id AND r.status='confirmado') AS confirmed,
   (SELECT COUNT(*) FROM rsvps r WHERE r.event_id=e.id AND r.status='recusado') AS declined,
   (SELECT COUNT(*) FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.event_id=e.id AND r.id IS NULL) AS pending,
   (SELECT COALESCE(SUM(r.companions),0) FROM rsvps r WHERE r.event_id=e.id AND r.status='confirmado') AS companions,
   (SELECT COUNT(*) FROM checkins c WHERE c.event_id=e.id) AS checkins,
   (SELECT COALESCE(SUM(c.people),0) FROM checkins c WHERE c.event_id=e.id) AS people_checked_in
   FROM events e ORDER BY e.created_at DESC LIMIT 300`).all();
  return reply(rows.results)
 }
 if(u.pathname.startsWith('/api/admin/envelope-themes')){
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS envelope_themes (id TEXT PRIMARY KEY,name TEXT NOT NULL,category TEXT NOT NULL,description TEXT NOT NULL,design_json TEXT NOT NULL DEFAULT '{}',active INTEGER NOT NULL DEFAULT 1,position INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)").run();
  if(u.pathname==='/api/admin/envelope-themes'&&req.method==='GET'){
   const photoThemes=[{id:'photo-champagne-gold',name:'Marfim e Ouro Champagne',category:'Casamentos',description:'Envelope fotográfico marfim com fita champagne e lacre dourado.',design:{imageUrl:'/envelopes/envelope-ivory-champagne-gold-4k.webp',paper:'#eee5d5',dark:'#9a7844',accent:'#fff4df',wax:'#8f4d3c',ornament:'royal',shape:'classic'}},{id:'photo-gold-royal',name:'Marfim e Ouro Real',category:'Casamentos',description:'Envelope fotográfico marfim com ornamentação dourada e selo real.',design:{imageUrl:'/envelopes/envelope-ivory-gold-royal-4k.webp',paper:'#eee5d5',dark:'#9a7844',accent:'#fff4df',wax:'#9b5a32',ornament:'royal',shape:'classic'}}];
   for(let i=0;i<photoThemes.length;i++){const t=photoThemes[i];await env.DB.prepare('INSERT OR IGNORE INTO envelope_themes(id,name,category,description,design_json,active,position,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(t.id,t.name,t.category,t.description,JSON.stringify(t.design),1,38+i,iso(),iso()).run()}
   const rows=await env.DB.prepare('SELECT id,name,category,description,design_json,active,position,created_at,updated_at FROM envelope_themes ORDER BY position,name').all();
   return reply(rows.results.map((row:any)=>{let design={};try{design=JSON.parse(String(row.design_json||'{}'))}catch{}return {...row,...design,active:Boolean(row.active)}}));
  }
  if(u.pathname==='/api/admin/envelope-themes'&&req.method==='POST'){
   const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);
   const input=Array.isArray(b.themes)?b.themes:[b];if(input.length<1||input.length>100)return reply({error:'Envie entre 1 e 100 modelos.'},422);
   const existing=await env.DB.prepare('SELECT COUNT(*) AS n FROM envelope_themes').first<{n:number}>();
   if(Array.isArray(b.themes)&&Number(existing?.n||0)>0)return reply({error:'A biblioteca já contém modelos.'},409);
   const statements=[];
   for(let i=0;i<input.length;i++){const t=input[i] as Record<string,unknown>;if(!t||!str(t.id,80)||!str(t.name,120)||!str(t.category,60)||!str(t.description,500))return reply({error:'Cada modelo precisa de identificador, nome, categoria e descrição.'},422);const design={paper:typeof t.paper==='string'?t.paper:'#eee4d4',dark:typeof t.dark==='string'?t.dark:'#6c5845',accent:typeof t.accent==='string'?t.accent:'#f7e9ce',wax:typeof t.wax==='string'?t.wax:'#9b4b43',ornament:typeof t.ornament==='string'?t.ornament:'minimal',shape:typeof t.shape==='string'?t.shape:'classic',...(typeof t.imageUrl==='string'?{imageUrl:t.imageUrl}:{})};statements.push(env.DB.prepare('INSERT INTO envelope_themes(id,name,category,description,design_json,active,position,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(String(t.id),String(t.name).trim(),String(t.category),String(t.description).trim(),JSON.stringify(design),t.active===false?0:1,Number.isInteger(t.position)?Number(t.position):i,iso(),iso()))}
   await env.DB.batch(statements);return reply({created:statements.length},201);
  }
  const themeMatch=u.pathname.match(/^\/api\/admin\/envelope-themes\/([a-zA-Z0-9_-]+)$/);
  if(themeMatch&&req.method==='PATCH'){
   const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);
   const current=await env.DB.prepare('SELECT * FROM envelope_themes WHERE id=?').bind(themeMatch[1]).first<any>();if(!current)return reply({error:'Modelo não encontrado.'},404);
   for(const k of ['name','category','description'])if(b[k]!==undefined&&!str(b[k],k==='description'?500:120))return reply({error:'Campo '+k+' inválido.'},422);
   const design:Record<string,unknown>={};try{Object.assign(design,JSON.parse(String(current.design_json||'{}')))}catch{}for(const k of ['paper','dark','accent','wax','ornament','shape','imageUrl'])if(typeof b[k]==='string')design[k]=b[k];
   const active=b.active===undefined?Number(current.active):(b.active?1:0);
   await env.DB.prepare('UPDATE envelope_themes SET name=?,category=?,description=?,design_json=?,active=?,updated_at=? WHERE id=?').bind(b.name===undefined?current.name:String(b.name).trim(),b.category===undefined?current.category:String(b.category),b.description===undefined?current.description:String(b.description).trim(),JSON.stringify(design),active,iso(),themeMatch[1]).run();return reply({updated:true});
  }
  if(themeMatch&&req.method==='DELETE'){const result=await env.DB.prepare('DELETE FROM envelope_themes WHERE id=?').bind(themeMatch[1]).run();if(!result.meta.changes)return reply({error:'Modelo não encontrado.'},404);return reply({deleted:true})}
  return reply({error:'Operação da biblioteca não permitida.'},405);
 }
 if(u.pathname==='/api/admin/overview'&&req.method==='GET'){
  const [events,orders,guests,rsvp,checkins]=await Promise.all([
   env.DB.prepare('SELECT COUNT(*) n FROM events').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM orders WHERE status NOT IN('concluido','cancelado')").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM guests').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM rsvps WHERE status='confirmado'").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM checkins').first<{n:number}>()]);
  return reply({events:events?.n||0,activeRequests:orders?.n||0,guests:guests?.n||0,confirmed:rsvp?.n||0,checkins:checkins?.n||0})
 }
 const requestDetail=u.pathname.match(/^\/api\/admin\/requests\/([a-f0-9-]+)$/);
 if(requestDetail&&req.method==='GET'){
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS order_activity (id TEXT PRIMARY KEY,order_id TEXT NOT NULL,actor_user_id TEXT,activity_type TEXT NOT NULL,from_status TEXT,to_status TEXT,note TEXT,created_at TEXT NOT NULL)").run();
  const order=await env.DB.prepare('SELECT o.id,o.client_id,o.category,o.status,o.details,o.created_at,o.updated_at,c.name AS customer_name,c.phone,c.email FROM orders o JOIN clients c ON c.id=o.client_id WHERE o.id=?').bind(requestDetail[1]).first();
  if(!order)return reply({error:'Encomenda não encontrada.'},404);
  const activity=await env.DB.prepare('SELECT a.id,a.activity_type,a.from_status,a.to_status,a.note,a.created_at,u.name AS actor_name FROM order_activity a LEFT JOIN users u ON u.id=a.actor_user_id WHERE a.order_id=? ORDER BY a.created_at DESC LIMIT 100').bind(requestDetail[1]).all();
  return reply({order,activity:activity.results})
 }
 const requestNotes=u.pathname.match(/^\/api\/admin\/requests\/([a-f0-9-]+)\/notes$/);
 if(requestNotes&&req.method==='POST'){
  if(!user)return reply({error:'Autenticação necessária.'},401);
  const b=await body(req);if(!b||!str(b.note,2000))return reply({error:'Escreva uma nota com até 2000 caracteres.'},422);
  const exists=await env.DB.prepare('SELECT id FROM orders WHERE id=?').bind(requestNotes[1]).first();if(!exists)return reply({error:'Encomenda não encontrada.'},404);
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS order_activity (id TEXT PRIMARY KEY,order_id TEXT NOT NULL,actor_user_id TEXT,activity_type TEXT NOT NULL,from_status TEXT,to_status TEXT,note TEXT,created_at TEXT NOT NULL)").run();
  await env.DB.prepare("INSERT INTO order_activity(id,order_id,actor_user_id,activity_type,note,created_at) VALUES(?,?,?,'note',?,?)").bind(uid(),requestNotes[1],user.id,String(b.note).trim(),iso()).run();
  return reply({saved:true},201)
 }
 if(u.pathname==='/api/admin/requests'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT o.id,o.category,o.status,o.details,o.created_at,c.name AS customer_name,c.phone,c.email FROM orders o JOIN clients c ON c.id=o.client_id ORDER BY o.created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/requests'&&req.method==='PATCH'){ if(!user)return reply({error:'Autenticação necessária.'},401); const b=await body(req);const map:Record<string,string>={received:'recebido',reviewing:'em_analise',awaiting_info:'aguardando_informacoes',preparing:'em_preparacao',customizing:'em_personalizacao',awaiting_approval:'aguardando_aprovacao',approved:'aprovado',published:'publicado',completed:'concluido',cancelled:'cancelado'}; if(!b||!str(b.id,64)||!map[String(b.status)])return reply({error:'Pedido ou estado inválido.'},422); const before=await env.DB.prepare('SELECT status FROM orders WHERE id=?').bind(b.id).first<{status:string}>();if(!before)return reply({error:'Encomenda não encontrada.'},404); const next=map[String(b.status)]; await env.DB.prepare("CREATE TABLE IF NOT EXISTS order_activity (id TEXT PRIMARY KEY,order_id TEXT NOT NULL,actor_user_id TEXT,activity_type TEXT NOT NULL,from_status TEXT,to_status TEXT,note TEXT,created_at TEXT NOT NULL)").run(); const statements=[env.DB.prepare('UPDATE orders SET status=?,updated_at=? WHERE id=?').bind(next,iso(),b.id)]; if(before.status!==next)statements.push(env.DB.prepare("INSERT INTO order_activity(id,order_id,actor_user_id,activity_type,from_status,to_status,created_at) VALUES(?,?,?,'status',?,?,?)").bind(uid(),b.id,user.id,before.status,next,iso())); await env.DB.batch(statements);return reply({updated:true})}
 if(u.pathname==='/api/admin/events'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,slug,name AS title,category AS category_slug,status,substr(starts_at,1,10) AS event_date,created_at,updated_at FROM events ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results.map((r:any)=>({...r,status:eventStatusOut(String(r.status))})))}
 if(u.pathname==='/api/admin/events'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.title,180)||!str(b.category,80))return reply({error:'Título e categoria são obrigatórios.'},422);
  const base=(str(b.slug,100)?String(b.slug):String(b.title)).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,80);const slug=base+'-'+randomToken(4).toLowerCase(),id=uid();
  await env.DB.prepare('INSERT INTO events(id,slug,name,category,subtitle,description,starts_at,ends_at,timezone,venue_name,address,city,province,country,status,info_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,slug,String(b.title),String(b.category),typeof b.subtitle==='string'?b.subtitle:null,typeof b.description==='string'?b.description:null,typeof b.date==='string'?b.date:null,typeof b.endTime==='string'?b.endTime:null,typeof b.timezone==='string'?b.timezone:'Africa/Luanda',typeof b.venue==='string'?b.venue:null,typeof b.address==='string'?b.address:null,typeof b.city==='string'?b.city:null,typeof b.province==='string'?b.province:null,'Angola','rascunho','{}').run();
  return reply({id,slug,status:'draft'},201)
 }

 const seatingMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/tables(?:\/([a-f0-9-]+))?(?:\/assignments(?:\/([a-f0-9-]+))?)?$/);
 if(seatingMatch){
  try {
  const eventId=seatingMatch[1],tableId=seatingMatch[2],assignmentId=seatingMatch[3];
  const event=await env.DB.prepare('SELECT id,category FROM events WHERE id=?').bind(eventId).first<{id:string;category:string}>();
  if(!event)return reply({error:'Evento não encontrado.'},404);
  const normalized=String(event.category||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().trim();
  if(normalized!=='casamentos'&&normalized!=='casamento')return reply({error:'A organização de mesas está disponível apenas para eventos da categoria Casamentos.'},403);
  // Cria apenas as duas tabelas desta funcionalidade caso ainda não existam.
  // Operação idempotente: não altera nem apaga dados das restantes tabelas.
  await env.DB.batch([
   env.DB.prepare('CREATE TABLE IF NOT EXISTS event_tables (id TEXT PRIMARY KEY,event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,name TEXT NOT NULL,capacity INTEGER NOT NULL CHECK(capacity>0),created_at TEXT NOT NULL)'),
   env.DB.prepare('CREATE TABLE IF NOT EXISTS table_assignments (id TEXT PRIMARY KEY,event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,table_id TEXT NOT NULL REFERENCES event_tables(id) ON DELETE CASCADE,guest_id TEXT NOT NULL REFERENCES guests(id) ON DELETE CASCADE,seat_label TEXT,UNIQUE(event_id,guest_id))')
  ]);
  if(req.method==='GET'&&!tableId){
   const rows=await env.DB.prepare('SELECT t.id,t.name,t.capacity,t.created_at,COUNT(a.id) AS occupied FROM event_tables t LEFT JOIN table_assignments a ON a.table_id=t.id AND a.event_id=t.event_id WHERE t.event_id=? GROUP BY t.id ORDER BY t.created_at,t.name').bind(eventId).all();
   const assignments=await env.DB.prepare('SELECT a.id,a.table_id,a.guest_id,a.seat_label,g.name AS guest_name FROM table_assignments a JOIN guests g ON g.id=a.guest_id WHERE a.event_id=? ORDER BY a.table_id,a.seat_label,g.name').bind(eventId).all();
   const guests=await env.DB.prepare("SELECT g.id,g.name,r.status AS response FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id WHERE g.event_id=? ORDER BY g.name").bind(eventId).all();
   return reply({tables:rows.results,assignments:assignments.results,guests:guests.results});
  }
  if(req.method==='POST'&&!tableId){
   const b=await body(req);if(!b||!str(b.name,80)||!Number.isInteger(Number(b.capacity))||Number(b.capacity)<1||Number(b.capacity)>30)return reply({error:'Indique o nome da mesa e uma capacidade entre 1 e 30 lugares.'},422);
   const id=uid();await env.DB.prepare('INSERT INTO event_tables(id,event_id,name,capacity,created_at) VALUES(?,?,?,?,?)').bind(id,eventId,String(b.name).trim(),Number(b.capacity),iso()).run();return reply({created:true,id},201);
  }
  if(tableId&&req.method==='PATCH'&&!assignmentId){
   const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);
   const current=await env.DB.prepare('SELECT id FROM event_tables WHERE id=? AND event_id=?').bind(tableId,eventId).first();if(!current)return reply({error:'Mesa não encontrada.'},404);
   const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM table_assignments WHERE table_id=? AND event_id=?').bind(tableId,eventId).first<{n:number}>();
   const capacity=b.capacity===undefined?null:Number(b.capacity);
   if(capacity!==null&&(!Number.isInteger(capacity)||capacity<1||capacity>30||capacity<(count?.n||0)))return reply({error:'A capacidade não pode ser inferior aos lugares já ocupados (máximo 30).'},409);
   if(b.name!==undefined&&!str(b.name,80))return reply({error:'Nome da mesa inválido.'},422);
   if(b.name===undefined&&capacity===null)return reply({error:'Nenhuma alteração indicada.'},422);
   await env.DB.prepare('UPDATE event_tables SET name=COALESCE(?,name),capacity=COALESCE(?,capacity) WHERE id=? AND event_id=?').bind(b.name===undefined?null:String(b.name).trim(),capacity,tableId,eventId).run();return reply({updated:true});
  }
  if(tableId&&req.method==='DELETE'&&!assignmentId){
   const result=await env.DB.prepare('DELETE FROM event_tables WHERE id=? AND event_id=?').bind(tableId,eventId).run();if(!result.meta.changes)return reply({error:'Mesa não encontrada.'},404);return reply({deleted:true});
  }
  if(tableId&&req.method==='POST'&&!assignmentId){
   const b=await body(req);if(!b||!str(b.guestId,64))return reply({error:'Selecione um convidado.'},422);
   const seat=typeof b.seatLabel==='string'&&b.seatLabel.trim()?b.seatLabel.trim().slice(0,30):null;
   const result=await env.DB.prepare("INSERT INTO table_assignments(id,event_id,table_id,guest_id,seat_label) SELECT ?,?,?,g.id,? FROM guests g JOIN event_tables t ON t.id=? AND t.event_id=? WHERE g.id=? AND g.event_id=? AND (SELECT COUNT(*) FROM table_assignments a WHERE a.table_id=t.id AND a.event_id=t.event_id)<t.capacity AND NOT EXISTS(SELECT 1 FROM table_assignments a WHERE a.event_id=? AND a.guest_id=g.id)").bind(uid(),eventId,tableId,seat,tableId,eventId,b.guestId,eventId,eventId).run();
   if(!result.meta.changes)return reply({error:'Não foi possível atribuir: confirme se o convidado pertence ao evento, se ainda não tem mesa e se há lugares disponíveis.'},409);
   return reply({assigned:true},201);
  }
  if(tableId&&assignmentId&&req.method==='DELETE'){
   const result=await env.DB.prepare('DELETE FROM table_assignments WHERE id=? AND event_id=? AND table_id=?').bind(assignmentId,eventId,tableId).run();if(!result.meta.changes)return reply({error:'Atribuição não encontrada.'},404);return reply({removed:true});
  }
  return reply({error:'Operação de mesas não permitida.'},405);
  } catch(error) {
   console.error('Wedding seating API error:',error);
   return reply({error:'A API recebeu o pedido, mas ocorreu um erro ao consultar ou guardar as mesas.',detail:error instanceof Error?error.message:String(error)},500);
  }
 }
 const eventMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)$/);
 if(eventMatch&&req.method==='GET'){const row=await env.DB.prepare('SELECT * FROM events WHERE id=?').bind(eventMatch[1]).first<Record<string,unknown>>();if(!row)return reply({error:'Evento não encontrado.'},404);const sections=await env.DB.prepare('SELECT id,kind AS type,enabled,position,content_json AS content FROM event_sections WHERE event_id=? ORDER BY position').bind(eventMatch[1]).all();const starts=typeof row.starts_at==='string'?row.starts_at:'';const ends=typeof row.ends_at==='string'?row.ends_at:'';return reply({event:{...row,title:row.name,category_slug:row.category,status:eventStatusOut(String(row.status)),event_date:starts.slice(0,10),start_time:starts.includes('T')?starts.slice(11,16):'',end_time:ends.includes('T')?ends.slice(11,16):'',latitude:row.lat,longitude:row.lng,settings_json:row.info_json},sections:sections.results})}
 if(eventMatch&&req.method==='PATCH'){const b=await body(req);if(!b)return reply({error:'JSON inválido.'},400);const current=await env.DB.prepare('SELECT starts_at,ends_at FROM events WHERE id=?').bind(eventMatch[1]).first<{starts_at:string|null;ends_at:string|null}>();if(!current)return reply({error:'Evento não encontrado.'},404);const combine=(dateValue:unknown,timeValue:unknown,fallback:string|null)=>{const date=typeof dateValue==='string'&&dateValue?dateValue.slice(0,10):(fallback?fallback.slice(0,10):'');const time=typeof timeValue==='string'&&timeValue?timeValue.slice(0,5):(fallback&&fallback.includes('T')?fallback.slice(11,16):'00:00');return date?date+'T'+time:null};const values:Record<string,unknown>={};const map:Record<string,string>={title:'name',category:'category',subtitle:'subtitle',description:'description',venue_name:'venue_name',address:'address',city:'city',province:'province',country:'country',map_url:'map_url',status:'status',settings_json:'info_json'};for(const [key,column] of Object.entries(map))if(b[key]!==undefined)values[column]=key==='status'?eventStatus(b[key]):key==='settings_json'?String(b[key]):b[key];if(b.event_date!==undefined||b.start_time!==undefined)values.starts_at=combine(b.event_date,b.start_time,current.starts_at);if(b.end_time!==undefined)values.ends_at=combine(b.event_date,b.end_time,current.ends_at||current.starts_at);const keys=Object.keys(values);if(!keys.length)return reply({error:'Nenhum campo editável enviado.'},422);await env.DB.prepare('UPDATE events SET '+keys.map(k=>k+'=?').join(',')+',updated_at=? WHERE id=?').bind(...keys.map(k=>values[k]),iso(),eventMatch[1]).run();return reply({updated:true})}
 const sectionMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/sections$/);
 if(sectionMatch&&(req.method==='PUT'||req.method==='GET')){
  const exists=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(sectionMatch[1]).first();if(!exists)return reply({error:'Evento não encontrado.'},404);
  if(req.method==='GET'){const rows=await env.DB.prepare('SELECT id,kind AS type,enabled,position,content_json AS content FROM event_sections WHERE event_id=? ORDER BY position').bind(sectionMatch[1]).all();return reply(rows.results)}
  const b=await body(req);if(!b||!Array.isArray(b.sections)||b.sections.length>30)return reply({error:'Lista de secções inválida (máximo 30).'},422);
  const statements=[];for(let i=0;i<b.sections.length;i++){const s=b.sections[i] as Record<string,unknown>;if(!s||!str(s.type,60))return reply({error:'Uma secção contém dados inválidos.'},422);statements.push(env.DB.prepare('INSERT INTO event_sections(id,event_id,kind,enabled,position,content_json) VALUES(?,?,?,?,?,?)').bind(uid(),sectionMatch[1],String(s.type),s.enabled===false?0:1,i,JSON.stringify({title:typeof s.title==='string'?s.title:'',...(typeof s.content==='object'&&s.content?s.content as object:{})})))}
  await env.DB.batch([env.DB.prepare('DELETE FROM event_sections WHERE event_id=?').bind(sectionMatch[1]),...statements]);return reply({saved:true,count:b.sections.length})
 }
 const guestEvent=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/guests$/);
 if(guestEvent&&req.method==='GET'){const rows=await env.DB.prepare("SELECT g.id,g.name AS full_name,g.phone,g.email,g.token AS invitation_token,g.max_companions AS plus_one_limit,g.is_vip,CASE WHEN r.status='confirmado' THEN 'confirmed' WHEN r.status='recusado' THEN 'declined' ELSE r.status END AS response,r.companions AS plus_ones,r.responded_at,c.checked_at AS checked_in_at FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id LEFT JOIN checkins c ON c.guest_id=g.id AND c.event_id=g.event_id WHERE g.event_id=? ORDER BY g.name").bind(guestEvent[1]).all();return reply(rows.results)}
 if(guestEvent&&req.method==='POST'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(guestEvent[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  const input=Array.isArray(b.guests)?b.guests:[b];if(input.length<1||input.length>200)return reply({error:'Adicione entre 1 e 200 convidados.'},422);
  const created:{id:string;name:string;token:string}[]=[],statements=[];
  for(const raw of input){const g=raw as Record<string,unknown>;if(!g||!str(g.name,160))continue;const id=uid(),token=randomToken(24);created.push({id,name:String(g.name),token});statements.push(env.DB.prepare('INSERT INTO guests(id,event_id,name,phone,email,token,max_companions,is_vip) VALUES(?,?,?,?,?,?,?,?)').bind(id,guestEvent[1],String(g.name),typeof g.phone==='string'?g.phone:null,typeof g.email==='string'?g.email:null,token,Math.max(0,Math.min(10,Number(g.plusOneLimit)||0)),g.vip?1:0))}
  if(!created.length)return reply({error:'Não foram encontrados nomes válidos.'},422);await env.DB.batch(statements);const result=created.map(g=>({id:g.id,name:g.name,invitationToken:g.token,token:g.token}));return Array.isArray(b.guests)?reply({created:result},201):reply(result[0],201)
 }
 const rsvpPublic=u.pathname.match(/^\/api\/public\/rsvp\/([A-Za-z0-9_-]+)$/);
 if(rsvpPublic&&req.method==='GET'){const guest=await env.DB.prepare("SELECT g.id AS guest_id,g.name AS full_name,g.max_companions AS plus_one_limit,g.is_vip,r.status AS rsvp_status,r.companions AS rsvp_companions,r.dietary AS rsvp_dietary,r.note AS rsvp_note,e.id AS event_id,e.slug,e.name AS title,e.category AS category_slug,e.subtitle,e.description,substr(e.starts_at,1,10) AS event_date,CASE WHEN instr(e.starts_at,'T')>0 THEN substr(e.starts_at,12,5) ELSE NULL END AS start_time,CASE WHEN instr(e.ends_at,'T')>0 THEN substr(e.ends_at,12,5) ELSE NULL END AS end_time,e.venue_name,e.address,e.city,e.map_url,e.info_json AS settings_json FROM guests g JOIN events e ON e.id=g.event_id LEFT JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first<Record<string,unknown>>();if(!guest)return reply({error:'Convite individual inválido ou ainda não publicado.'},404);const sections=await env.DB.prepare('SELECT kind AS section_type,content_json,position AS sort_order,enabled AS is_enabled FROM event_sections WHERE event_id=? AND enabled=1 ORDER BY position').bind(guest.event_id).all<{section_type:string;content_json:string;sort_order:number;is_enabled:number}>();const mapped=sections.results.map(s=>{let content:Record<string,unknown>={};try{content=JSON.parse(s.content_json||'{}')}catch{}return {...s,title:typeof content.title==='string'?content.title:'',content_json:JSON.stringify(content)}});const response=guest.rsvp_status==='confirmado'?'confirmed':guest.rsvp_status==='recusado'?'declined':guest.rsvp_status;return reply({guest:{...guest,response,plus_ones:guest.rsvp_companions},event:{...guest},sections:mapped})}
 if(rsvpPublic&&req.method==='POST'){const b=await body(req);if(!b||!['confirmed','declined','confirmado','recusado'].includes(String(b.response)))return reply({error:'Resposta RSVP inválida.'},422);const guest=await env.DB.prepare("SELECT g.id,g.event_id,g.max_companions FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first<{id:string;event_id:string;max_companions:number}>();if(!guest)return reply({error:'Link inválido ou evento não publicado.'},404);const companions=Math.max(0,Math.min(guest.max_companions,Number(b.plusOnes)||0)),status=rsvpStatus(b.response) as string;await env.DB.prepare('INSERT INTO rsvps(id,event_id,guest_id,status,companions,dietary,answers_json,note) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(guest_id) DO UPDATE SET status=excluded.status,companions=excluded.companions,dietary=excluded.dietary,answers_json=excluded.answers_json,note=excluded.note,responded_at=CURRENT_TIMESTAMP').bind(uid(),guest.event_id,guest.id,status,companions,typeof b.dietaryNotes==='string'?b.dietaryNotes.slice(0,500):null,JSON.stringify(b.answers||{}),typeof b.message==='string'?b.message.slice(0,1000):null).run();return reply({saved:true,response:status==='confirmado'?'confirmed':'declined',plusOnes:companions})}
 const rsvpStats=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/rsvp$/);
 if(rsvpStats&&req.method==='GET'){const rows=await env.DB.prepare('SELECT status AS response,COUNT(*) AS guests,COALESCE(SUM(companions),0) AS plus_ones FROM rsvps WHERE event_id=? GROUP BY status').bind(rsvpStats[1]).all();const pending=await env.DB.prepare('SELECT COUNT(*) AS n FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id WHERE g.event_id=? AND r.id IS NULL').bind(rsvpStats[1]).first<{n:number}>();return reply({responses:rows.results.map((r:any)=>({...r,response:r.response==='confirmado'?'confirmed':'declined'})),pending:pending?.n||0})}
 const checkinMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/checkin$/);
 if(checkinMatch&&req.method==='POST'){const b=await body(req);if(!b||(!str(b.guestId,64)&&!str(b.token,128)))return reply({error:'Convidado ou QR Code inválido.'},422);const guest=typeof b.token==='string'?await env.DB.prepare("SELECT g.id FROM guests g JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.token=? AND g.event_id=? AND r.status='confirmado'").bind(b.token,checkinMatch[1]).first<{id:string}>():await env.DB.prepare("SELECT g.id FROM guests g JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.id=? AND g.event_id=? AND r.status='confirmado'").bind(b.guestId,checkinMatch[1]).first<{id:string}>();if(!guest)return reply({error:'Só é permitido registar a entrada de convidados confirmados deste evento.'},409);try{await env.DB.prepare('INSERT INTO checkins(id,event_id,guest_id,people,method,by_user) VALUES(?,?,?,?,?,?)').bind(uid(),checkinMatch[1],guest.id,1,typeof b.token==='string'?'qr':'manual',user!.id).run();return reply({checkedIn:true,method:typeof b.token==='string'?'qr':'manual'},201)}catch{return reply({error:'Entrada já registada ou convidado/evento inválido.'},409)}}
 return reply({error:'Rota não encontrada.'},404)
}};
