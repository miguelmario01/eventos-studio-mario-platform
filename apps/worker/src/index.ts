interface Env { DB: D1Database; MEDIA: R2Bucket; APP_ENV: string; PUBLIC_APP_ORIGIN: string; ADMIN_SETUP_KEY?: string }
type User = { id:string; email:string; name:string|null; role:string };
const H = {'content-type':'application/json; charset=utf-8','x-content-type-options':'nosniff','cache-control':'no-store'};
const json=(data:unknown,status=200,origin?:string)=>new Response(JSON.stringify(data),{status,headers:{...H,...(origin?{'access-control-allow-origin':origin,'access-control-allow-credentials':'true','vary':'Origin'}:{})}});
const uid=()=>crypto.randomUUID(), enc=new TextEncoder();
const b64=(b:Uint8Array)=>btoa(String.fromCharCode(...b)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const randomToken=(n=32)=>{const b=new Uint8Array(n);crypto.getRandomValues(b);return b64(b)};
async function digest(s:string){return b64(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s))))}
async function passwordHash(password:string){const salt=randomToken(16);const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:100000,hash:'SHA-256'},key,256);return ['pbkdf2','100000',salt,b64(new Uint8Array(bits))].join(String.fromCharCode(36))}
async function verifyPassword(password:string,stored:string){const [alg,it,salt,hash]=stored.split(String.fromCharCode(36));if(alg!=='pbkdf2'||!salt||!hash)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:Number(it),hash:'SHA-256'},key,256);return b64(new Uint8Array(bits))===hash}
function cookie(req:Request,name:string){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)}
function cookieHeader(value:string,maxAge:number,secure:boolean){return 'esm_session='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+maxAge+(secure?'; Secure':'')}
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
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':env.PUBLIC_APP_ORIGIN,'access-control-allow-methods':'GET,POST,PUT,PATCH,DELETE,OPTIONS','access-control-allow-headers':'content-type','access-control-allow-credentials':'true','vary':'Origin'}});
 const origin=req.headers.get('origin');if(origin&&origin!==env.PUBLIC_APP_ORIGIN)return json({error:'Origem não autorizada.'},403);
 const reply=(data:unknown,status=200)=>json(data,status,env.PUBLIC_APP_ORIGIN);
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
 const publicEvent=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)$/);
 if(publicEvent&&req.method==='GET'){const event=await env.DB.prepare("SELECT id,slug,name AS title,category AS category_slug,subtitle,description,hosts,honorees,message,substr(starts_at,1,10) AS event_date,CASE WHEN instr(starts_at,'T')>0 THEN substr(starts_at,12,5) ELSE NULL END AS start_time,CASE WHEN instr(ends_at,'T')>0 THEN substr(ends_at,12,5) ELSE NULL END AS end_time,timezone,venue_name,address,city,province,country,lat AS latitude,lng AS longitude,map_url,info_json AS settings_json FROM events WHERE slug=? AND status='publicado'").bind(publicEvent[1]).first<Record<string,unknown>>();if(!event)return reply({error:'Convite não encontrado.'},404);const sections=await env.DB.prepare('SELECT kind AS section_type,content_json,position AS sort_order,enabled AS is_enabled FROM event_sections WHERE event_id=? AND enabled=1 ORDER BY position').bind(event.id).all<{section_type:string;content_json:string;sort_order:number;is_enabled:number}>();const mapped=sections.results.map(s=>{let content:Record<string,unknown>={};try{content=JSON.parse(s.content_json||'{}')}catch{}return {...s,title:typeof content.title==='string'?content.title:'',content_json:JSON.stringify(content)}});return reply({event,sections:mapped})}
 const user=await currentUser(req,env);
 if(u.pathname.startsWith('/api/admin/')&&!user)return reply({error:'Autenticação necessária.'},401);
 if(u.pathname.startsWith('/api/admin/')&&user&&!['admin','staff'].includes(user.role))return reply({error:'Sem permissão para aceder à administração.'},403);
 if(u.pathname==='/api/admin/overview'&&req.method==='GET'){
  const [events,orders,guests,rsvp,checkins]=await Promise.all([
   env.DB.prepare('SELECT COUNT(*) n FROM events').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM orders WHERE status NOT IN('concluido','cancelado')").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM guests').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM rsvps WHERE status='confirmado'").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM checkins').first<{n:number}>()]);
  return reply({events:events?.n||0,activeRequests:orders?.n||0,guests:guests?.n||0,confirmed:rsvp?.n||0,checkins:checkins?.n||0})
 }
 if(u.pathname==='/api/admin/requests'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT o.id,o.category,o.status,o.details,o.created_at,c.name AS customer_name,c.phone,c.email FROM orders o JOIN clients c ON c.id=o.client_id ORDER BY o.created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/requests'&&req.method==='PATCH'){const b=await body(req);const map:Record<string,string>={received:'recebido',reviewing:'em_analise',awaiting_info:'aguardando_informacoes',preparing:'em_preparacao',customizing:'em_personalizacao',awaiting_approval:'aguardando_aprovacao',approved:'aprovado',published:'publicado',completed:'concluido',cancelled:'cancelado'};if(!b||!str(b.id,64)||!map[String(b.status)])return reply({error:'Pedido ou estado inválido.'},422);await env.DB.prepare('UPDATE orders SET status=?,updated_at=? WHERE id=?').bind(map[String(b.status)],iso(),b.id).run();return reply({updated:true})}
 if(u.pathname==='/api/admin/events'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,slug,name AS title,category AS category_slug,status,substr(starts_at,1,10) AS event_date,created_at,updated_at FROM events ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results.map((r:any)=>({...r,status:eventStatusOut(String(r.status))})))}
 if(u.pathname==='/api/admin/events'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.title,180)||!str(b.category,80))return reply({error:'Título e categoria são obrigatórios.'},422);
  const base=(str(b.slug,100)?String(b.slug):String(b.title)).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,80);const slug=base+'-'+randomToken(4).toLowerCase(),id=uid();
  await env.DB.prepare('INSERT INTO events(id,slug,name,category,subtitle,description,starts_at,ends_at,timezone,venue_name,address,city,province,country,status,info_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,slug,String(b.title),String(b.category),typeof b.subtitle==='string'?b.subtitle:null,typeof b.description==='string'?b.description:null,typeof b.date==='string'?b.date:null,typeof b.endTime==='string'?b.endTime:null,typeof b.timezone==='string'?b.timezone:'Africa/Luanda',typeof b.venue==='string'?b.venue:null,typeof b.address==='string'?b.address:null,typeof b.city==='string'?b.city:null,typeof b.province==='string'?b.province:null,'Angola','rascunho','{}').run();
  return reply({id,slug,status:'draft'},201)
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
 if(guestEvent&&req.method==='GET'){const rows=await env.DB.prepare('SELECT g.id,g.name AS full_name,g.phone,g.email,g.max_companions AS plus_one_limit,g.is_vip,r.status AS response,r.companions AS plus_ones,r.responded_at,c.checked_at AS checked_in_at FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id LEFT JOIN checkins c ON c.guest_id=g.id AND c.event_id=g.event_id WHERE g.event_id=? ORDER BY g.name').bind(guestEvent[1]).all();return reply(rows.results)}
 if(guestEvent&&req.method==='POST'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(guestEvent[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  const input=Array.isArray(b.guests)?b.guests:[b];if(input.length<1||input.length>200)return reply({error:'Adicione entre 1 e 200 convidados.'},422);
  const created:{id:string;name:string;token:string}[]=[],statements=[];
  for(const raw of input){const g=raw as Record<string,unknown>;if(!g||!str(g.name,160))continue;const id=uid(),token=randomToken(24);created.push({id,name:String(g.name),token});statements.push(env.DB.prepare('INSERT INTO guests(id,event_id,name,phone,email,token,max_companions,is_vip) VALUES(?,?,?,?,?,?,?,?)').bind(id,guestEvent[1],String(g.name),typeof g.phone==='string'?g.phone:null,typeof g.email==='string'?g.email:null,token,Math.max(0,Math.min(10,Number(g.plusOneLimit)||0)),g.vip?1:0))}
  if(!created.length)return reply({error:'Não foram encontrados nomes válidos.'},422);await env.DB.batch(statements);const result=created.map(g=>({id:g.id,name:g.name,invitationToken:g.token,token:g.token}));return Array.isArray(b.guests)?reply({created:result},201):reply(result[0],201)
 }
 const rsvpPublic=u.pathname.match(/^\/api\/public\/rsvp\/([A-Za-z0-9_-]+)$/);
 if(rsvpPublic&&req.method==='GET'){const guest=await env.DB.prepare("SELECT g.name AS full_name,g.max_companions AS plus_one_limit,g.is_vip,e.name AS title,e.starts_at AS event_date,e.venue_name,e.city FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first();if(!guest)return reply({error:'Convite individual inválido ou ainda não publicado.'},404);return reply({guest})}
 if(rsvpPublic&&req.method==='POST'){const b=await body(req);if(!b||!['confirmed','declined','confirmado','recusado'].includes(String(b.response)))return reply({error:'Resposta RSVP inválida.'},422);const guest=await env.DB.prepare("SELECT g.id,g.event_id,g.max_companions FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first<{id:string;event_id:string;max_companions:number}>();if(!guest)return reply({error:'Link inválido ou evento não publicado.'},404);const companions=Math.max(0,Math.min(guest.max_companions,Number(b.plusOnes)||0)),status=rsvpStatus(b.response) as string;await env.DB.prepare('INSERT INTO rsvps(id,event_id,guest_id,status,companions,dietary,answers_json,note) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(guest_id) DO UPDATE SET status=excluded.status,companions=excluded.companions,dietary=excluded.dietary,answers_json=excluded.answers_json,note=excluded.note,responded_at=CURRENT_TIMESTAMP').bind(uid(),guest.event_id,guest.id,status,companions,typeof b.dietaryNotes==='string'?b.dietaryNotes.slice(0,500):null,JSON.stringify(b.answers||{}),typeof b.message==='string'?b.message.slice(0,1000):null).run();return reply({saved:true,response:status==='confirmado'?'confirmed':'declined',plusOnes:companions})}
 const rsvpStats=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/rsvp$/);
 if(rsvpStats&&req.method==='GET'){const rows=await env.DB.prepare('SELECT status AS response,COUNT(*) AS guests,COALESCE(SUM(companions),0) AS plus_ones FROM rsvps WHERE event_id=? GROUP BY status').bind(rsvpStats[1]).all();const pending=await env.DB.prepare('SELECT COUNT(*) AS n FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id WHERE g.event_id=? AND r.id IS NULL').bind(rsvpStats[1]).first<{n:number}>();return reply({responses:rows.results.map((r:any)=>({...r,response:r.response==='confirmado'?'confirmed':'declined'})),pending:pending?.n||0})}
 const checkinMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/checkin$/);
 if(checkinMatch&&req.method==='POST'){const b=await body(req);if(!b||!str(b.guestId,64))return reply({error:'Convidado inválido.'},422);const guest=await env.DB.prepare("SELECT g.id FROM guests g JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.id=? AND g.event_id=? AND r.status='confirmado'").bind(b.guestId,checkinMatch[1]).first();if(!guest)return reply({error:'Só é permitido registar a entrada de convidados confirmados deste evento.'},409);try{await env.DB.prepare('INSERT INTO checkins(id,event_id,guest_id,people,method,by_user) VALUES(?,?,?,?,?,?)').bind(uid(),checkinMatch[1],b.guestId,1,'manual',user!.id).run();return reply({checkedIn:true},201)}catch{return reply({error:'Entrada já registada ou convidado/evento inválido.'},409)}}
 return reply({error:'Rota não encontrada.'},404)
}};
+salt+'$'+b64(new Uint8Array(bits))}
async function verifyPassword(password:string,stored:string){const [alg,it,salt,hash]=stored.split('$');if(alg!=='pbkdf2'||!salt||!hash)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:Number(it),hash:'SHA-256'},key,256);return b64(new Uint8Array(bits))===hash}
function cookie(req:Request,name:string){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)}
function cookieHeader(value:string,maxAge:number,secure:boolean){return 'esm_session='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+maxAge+(secure?'; Secure':'')}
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
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':env.PUBLIC_APP_ORIGIN,'access-control-allow-methods':'GET,POST,PUT,PATCH,DELETE,OPTIONS','access-control-allow-headers':'content-type','access-control-allow-credentials':'true','vary':'Origin'}});
 const origin=req.headers.get('origin');if(origin&&origin!==env.PUBLIC_APP_ORIGIN)return json({error:'Origem não autorizada.'},403);
 const reply=(data:unknown,status=200)=>json(data,status,env.PUBLIC_APP_ORIGIN);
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
 const publicEvent=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)$/);
 if(publicEvent&&req.method==='GET'){const event=await env.DB.prepare("SELECT id,slug,name AS title,category AS category_slug,subtitle,description,hosts,honorees,message,substr(starts_at,1,10) AS event_date,CASE WHEN instr(starts_at,'T')>0 THEN substr(starts_at,12,5) ELSE NULL END AS start_time,CASE WHEN instr(ends_at,'T')>0 THEN substr(ends_at,12,5) ELSE NULL END AS end_time,timezone,venue_name,address,city,province,country,lat AS latitude,lng AS longitude,map_url,info_json AS settings_json FROM events WHERE slug=? AND status='publicado'").bind(publicEvent[1]).first<Record<string,unknown>>();if(!event)return reply({error:'Convite não encontrado.'},404);const sections=await env.DB.prepare('SELECT kind AS section_type,content_json,position AS sort_order,enabled AS is_enabled FROM event_sections WHERE event_id=? AND enabled=1 ORDER BY position').bind(event.id).all<{section_type:string;content_json:string;sort_order:number;is_enabled:number}>();const mapped=sections.results.map(s=>{let content:Record<string,unknown>={};try{content=JSON.parse(s.content_json||'{}')}catch{}return {...s,title:typeof content.title==='string'?content.title:'',content_json:JSON.stringify(content)}});return reply({event,sections:mapped})}
 const user=await currentUser(req,env);
 if(u.pathname.startsWith('/api/admin/')&&!user)return reply({error:'Autenticação necessária.'},401);
 if(u.pathname.startsWith('/api/admin/')&&user&&!['admin','staff'].includes(user.role))return reply({error:'Sem permissão para aceder à administração.'},403);
 if(u.pathname==='/api/admin/overview'&&req.method==='GET'){
  const [events,orders,guests,rsvp,checkins]=await Promise.all([
   env.DB.prepare('SELECT COUNT(*) n FROM events').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM orders WHERE status NOT IN('concluido','cancelado')").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM guests').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM rsvps WHERE status='confirmado'").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM checkins').first<{n:number}>()]);
  return reply({events:events?.n||0,activeRequests:orders?.n||0,guests:guests?.n||0,confirmed:rsvp?.n||0,checkins:checkins?.n||0})
 }
 if(u.pathname==='/api/admin/requests'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT o.id,o.category,o.status,o.details,o.created_at,c.name AS customer_name,c.phone,c.email FROM orders o JOIN clients c ON c.id=o.client_id ORDER BY o.created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/requests'&&req.method==='PATCH'){const b=await body(req);const map:Record<string,string>={received:'recebido',reviewing:'em_analise',awaiting_info:'aguardando_informacoes',preparing:'em_preparacao',customizing:'em_personalizacao',awaiting_approval:'aguardando_aprovacao',approved:'aprovado',published:'publicado',completed:'concluido',cancelled:'cancelado'};if(!b||!str(b.id,64)||!map[String(b.status)])return reply({error:'Pedido ou estado inválido.'},422);await env.DB.prepare('UPDATE orders SET status=?,updated_at=? WHERE id=?').bind(map[String(b.status)],iso(),b.id).run();return reply({updated:true})}
 if(u.pathname==='/api/admin/events'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,slug,name AS title,category AS category_slug,status,substr(starts_at,1,10) AS event_date,created_at,updated_at FROM events ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results.map((r:any)=>({...r,status:eventStatusOut(String(r.status))})))}
 if(u.pathname==='/api/admin/events'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.title,180)||!str(b.category,80))return reply({error:'Título e categoria são obrigatórios.'},422);
  const base=(str(b.slug,100)?String(b.slug):String(b.title)).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,80);const slug=base+'-'+randomToken(4).toLowerCase(),id=uid();
  await env.DB.prepare('INSERT INTO events(id,slug,name,category,subtitle,description,starts_at,ends_at,timezone,venue_name,address,city,province,country,status,info_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,slug,String(b.title),String(b.category),typeof b.subtitle==='string'?b.subtitle:null,typeof b.description==='string'?b.description:null,typeof b.date==='string'?b.date:null,typeof b.endTime==='string'?b.endTime:null,typeof b.timezone==='string'?b.timezone:'Africa/Luanda',typeof b.venue==='string'?b.venue:null,typeof b.address==='string'?b.address:null,typeof b.city==='string'?b.city:null,typeof b.province==='string'?b.province:null,'Angola','rascunho','{}').run();
  return reply({id,slug,status:'draft'},201)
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
 if(guestEvent&&req.method==='GET'){const rows=await env.DB.prepare('SELECT g.id,g.name AS full_name,g.phone,g.email,g.max_companions AS plus_one_limit,g.is_vip,r.status AS response,r.companions AS plus_ones,r.responded_at,c.checked_at AS checked_in_at FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id LEFT JOIN checkins c ON c.guest_id=g.id AND c.event_id=g.event_id WHERE g.event_id=? ORDER BY g.name').bind(guestEvent[1]).all();return reply(rows.results)}
 if(guestEvent&&req.method==='POST'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(guestEvent[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  const input=Array.isArray(b.guests)?b.guests:[b];if(input.length<1||input.length>200)return reply({error:'Adicione entre 1 e 200 convidados.'},422);
  const created:{id:string;name:string;token:string}[]=[],statements=[];
  for(const raw of input){const g=raw as Record<string,unknown>;if(!g||!str(g.name,160))continue;const id=uid(),token=randomToken(24);created.push({id,name:String(g.name),token});statements.push(env.DB.prepare('INSERT INTO guests(id,event_id,name,phone,email,token,max_companions,is_vip) VALUES(?,?,?,?,?,?,?,?)').bind(id,guestEvent[1],String(g.name),typeof g.phone==='string'?g.phone:null,typeof g.email==='string'?g.email:null,token,Math.max(0,Math.min(10,Number(g.plusOneLimit)||0)),g.vip?1:0))}
  if(!created.length)return reply({error:'Não foram encontrados nomes válidos.'},422);await env.DB.batch(statements);const result=created.map(g=>({id:g.id,name:g.name,invitationToken:g.token,token:g.token}));return Array.isArray(b.guests)?reply({created:result},201):reply(result[0],201)
 }
 const rsvpPublic=u.pathname.match(/^\/api\/public\/rsvp\/([A-Za-z0-9_-]+)$/);
 if(rsvpPublic&&req.method==='GET'){const guest=await env.DB.prepare("SELECT g.name AS full_name,g.max_companions AS plus_one_limit,g.is_vip,e.name AS title,e.starts_at AS event_date,e.venue_name,e.city FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first();if(!guest)return reply({error:'Convite individual inválido ou ainda não publicado.'},404);return reply({guest})}
 if(rsvpPublic&&req.method==='POST'){const b=await body(req);if(!b||!['confirmed','declined','confirmado','recusado'].includes(String(b.response)))return reply({error:'Resposta RSVP inválida.'},422);const guest=await env.DB.prepare("SELECT g.id,g.event_id,g.max_companions FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first<{id:string;event_id:string;max_companions:number}>();if(!guest)return reply({error:'Link inválido ou evento não publicado.'},404);const companions=Math.max(0,Math.min(guest.max_companions,Number(b.plusOnes)||0)),status=rsvpStatus(b.response) as string;await env.DB.prepare('INSERT INTO rsvps(id,event_id,guest_id,status,companions,dietary,answers_json,note) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(guest_id) DO UPDATE SET status=excluded.status,companions=excluded.companions,dietary=excluded.dietary,answers_json=excluded.answers_json,note=excluded.note,responded_at=CURRENT_TIMESTAMP').bind(uid(),guest.event_id,guest.id,status,companions,typeof b.dietaryNotes==='string'?b.dietaryNotes.slice(0,500):null,JSON.stringify(b.answers||{}),typeof b.message==='string'?b.message.slice(0,1000):null).run();return reply({saved:true,response:status==='confirmado'?'confirmed':'declined',plusOnes:companions})}
 const rsvpStats=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/rsvp$/);
 if(rsvpStats&&req.method==='GET'){const rows=await env.DB.prepare('SELECT status AS response,COUNT(*) AS guests,COALESCE(SUM(companions),0) AS plus_ones FROM rsvps WHERE event_id=? GROUP BY status').bind(rsvpStats[1]).all();const pending=await env.DB.prepare('SELECT COUNT(*) AS n FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id WHERE g.event_id=? AND r.id IS NULL').bind(rsvpStats[1]).first<{n:number}>();return reply({responses:rows.results.map((r:any)=>({...r,response:r.response==='confirmado'?'confirmed':'declined'})),pending:pending?.n||0})}
 const checkinMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/checkin$/);
 if(checkinMatch&&req.method==='POST'){const b=await body(req);if(!b||!str(b.guestId,64))return reply({error:'Convidado inválido.'},422);const guest=await env.DB.prepare("SELECT g.id FROM guests g JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.id=? AND g.event_id=? AND r.status='confirmado'").bind(b.guestId,checkinMatch[1]).first();if(!guest)return reply({error:'Só é permitido registar a entrada de convidados confirmados deste evento.'},409);try{await env.DB.prepare('INSERT INTO checkins(id,event_id,guest_id,people,method,by_user) VALUES(?,?,?,?,?,?)').bind(uid(),checkinMatch[1],b.guestId,1,'manual',user!.id).run();return reply({checkedIn:true},201)}catch{return reply({error:'Entrada já registada ou convidado/evento inválido.'},409)}}
 return reply({error:'Rota não encontrada.'},404)
}};
+salt+'
async function verifyPassword(password:string,stored:string){const [alg,it,salt,hash]=stored.split('$');if(alg!=='pbkdf2'||!salt||!hash)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:Number(it),hash:'SHA-256'},key,256);return b64(new Uint8Array(bits))===hash}
function cookie(req:Request,name:string){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)}
function cookieHeader(value:string,maxAge:number,secure:boolean){return 'esm_session='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+maxAge+(secure?'; Secure':'')}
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
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':env.PUBLIC_APP_ORIGIN,'access-control-allow-methods':'GET,POST,PUT,PATCH,DELETE,OPTIONS','access-control-allow-headers':'content-type','access-control-allow-credentials':'true','vary':'Origin'}});
 const origin=req.headers.get('origin');if(origin&&origin!==env.PUBLIC_APP_ORIGIN)return json({error:'Origem não autorizada.'},403);
 const reply=(data:unknown,status=200)=>json(data,status,env.PUBLIC_APP_ORIGIN);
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
 const publicEvent=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)$/);
 if(publicEvent&&req.method==='GET'){const event=await env.DB.prepare("SELECT id,slug,name AS title,category AS category_slug,subtitle,description,hosts,honorees,message,substr(starts_at,1,10) AS event_date,CASE WHEN instr(starts_at,'T')>0 THEN substr(starts_at,12,5) ELSE NULL END AS start_time,CASE WHEN instr(ends_at,'T')>0 THEN substr(ends_at,12,5) ELSE NULL END AS end_time,timezone,venue_name,address,city,province,country,lat AS latitude,lng AS longitude,map_url,info_json AS settings_json FROM events WHERE slug=? AND status='publicado'").bind(publicEvent[1]).first<Record<string,unknown>>();if(!event)return reply({error:'Convite não encontrado.'},404);const sections=await env.DB.prepare('SELECT kind AS section_type,content_json,position AS sort_order,enabled AS is_enabled FROM event_sections WHERE event_id=? AND enabled=1 ORDER BY position').bind(event.id).all<{section_type:string;content_json:string;sort_order:number;is_enabled:number}>();const mapped=sections.results.map(s=>{let content:Record<string,unknown>={};try{content=JSON.parse(s.content_json||'{}')}catch{}return {...s,title:typeof content.title==='string'?content.title:'',content_json:JSON.stringify(content)}});return reply({event,sections:mapped})}
 const user=await currentUser(req,env);
 if(u.pathname.startsWith('/api/admin/')&&!user)return reply({error:'Autenticação necessária.'},401);
 if(u.pathname.startsWith('/api/admin/')&&user&&!['admin','staff'].includes(user.role))return reply({error:'Sem permissão para aceder à administração.'},403);
 if(u.pathname==='/api/admin/overview'&&req.method==='GET'){
  const [events,orders,guests,rsvp,checkins]=await Promise.all([
   env.DB.prepare('SELECT COUNT(*) n FROM events').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM orders WHERE status NOT IN('concluido','cancelado')").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM guests').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM rsvps WHERE status='confirmado'").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM checkins').first<{n:number}>()]);
  return reply({events:events?.n||0,activeRequests:orders?.n||0,guests:guests?.n||0,confirmed:rsvp?.n||0,checkins:checkins?.n||0})
 }
 if(u.pathname==='/api/admin/requests'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT o.id,o.category,o.status,o.details,o.created_at,c.name AS customer_name,c.phone,c.email FROM orders o JOIN clients c ON c.id=o.client_id ORDER BY o.created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/requests'&&req.method==='PATCH'){const b=await body(req);const map:Record<string,string>={received:'recebido',reviewing:'em_analise',awaiting_info:'aguardando_informacoes',preparing:'em_preparacao',customizing:'em_personalizacao',awaiting_approval:'aguardando_aprovacao',approved:'aprovado',published:'publicado',completed:'concluido',cancelled:'cancelado'};if(!b||!str(b.id,64)||!map[String(b.status)])return reply({error:'Pedido ou estado inválido.'},422);await env.DB.prepare('UPDATE orders SET status=?,updated_at=? WHERE id=?').bind(map[String(b.status)],iso(),b.id).run();return reply({updated:true})}
 if(u.pathname==='/api/admin/events'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,slug,name AS title,category AS category_slug,status,substr(starts_at,1,10) AS event_date,created_at,updated_at FROM events ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results.map((r:any)=>({...r,status:eventStatusOut(String(r.status))})))}
 if(u.pathname==='/api/admin/events'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.title,180)||!str(b.category,80))return reply({error:'Título e categoria são obrigatórios.'},422);
  const base=(str(b.slug,100)?String(b.slug):String(b.title)).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,80);const slug=base+'-'+randomToken(4).toLowerCase(),id=uid();
  await env.DB.prepare('INSERT INTO events(id,slug,name,category,subtitle,description,starts_at,ends_at,timezone,venue_name,address,city,province,country,status,info_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,slug,String(b.title),String(b.category),typeof b.subtitle==='string'?b.subtitle:null,typeof b.description==='string'?b.description:null,typeof b.date==='string'?b.date:null,typeof b.endTime==='string'?b.endTime:null,typeof b.timezone==='string'?b.timezone:'Africa/Luanda',typeof b.venue==='string'?b.venue:null,typeof b.address==='string'?b.address:null,typeof b.city==='string'?b.city:null,typeof b.province==='string'?b.province:null,'Angola','rascunho','{}').run();
  return reply({id,slug,status:'draft'},201)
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
 if(guestEvent&&req.method==='GET'){const rows=await env.DB.prepare('SELECT g.id,g.name AS full_name,g.phone,g.email,g.max_companions AS plus_one_limit,g.is_vip,r.status AS response,r.companions AS plus_ones,r.responded_at,c.checked_at AS checked_in_at FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id LEFT JOIN checkins c ON c.guest_id=g.id AND c.event_id=g.event_id WHERE g.event_id=? ORDER BY g.name').bind(guestEvent[1]).all();return reply(rows.results)}
 if(guestEvent&&req.method==='POST'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(guestEvent[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  const input=Array.isArray(b.guests)?b.guests:[b];if(input.length<1||input.length>200)return reply({error:'Adicione entre 1 e 200 convidados.'},422);
  const created:{id:string;name:string;token:string}[]=[],statements=[];
  for(const raw of input){const g=raw as Record<string,unknown>;if(!g||!str(g.name,160))continue;const id=uid(),token=randomToken(24);created.push({id,name:String(g.name),token});statements.push(env.DB.prepare('INSERT INTO guests(id,event_id,name,phone,email,token,max_companions,is_vip) VALUES(?,?,?,?,?,?,?,?)').bind(id,guestEvent[1],String(g.name),typeof g.phone==='string'?g.phone:null,typeof g.email==='string'?g.email:null,token,Math.max(0,Math.min(10,Number(g.plusOneLimit)||0)),g.vip?1:0))}
  if(!created.length)return reply({error:'Não foram encontrados nomes válidos.'},422);await env.DB.batch(statements);const result=created.map(g=>({id:g.id,name:g.name,invitationToken:g.token,token:g.token}));return Array.isArray(b.guests)?reply({created:result},201):reply(result[0],201)
 }
 const rsvpPublic=u.pathname.match(/^\/api\/public\/rsvp\/([A-Za-z0-9_-]+)$/);
 if(rsvpPublic&&req.method==='GET'){const guest=await env.DB.prepare("SELECT g.name AS full_name,g.max_companions AS plus_one_limit,g.is_vip,e.name AS title,e.starts_at AS event_date,e.venue_name,e.city FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first();if(!guest)return reply({error:'Convite individual inválido ou ainda não publicado.'},404);return reply({guest})}
 if(rsvpPublic&&req.method==='POST'){const b=await body(req);if(!b||!['confirmed','declined','confirmado','recusado'].includes(String(b.response)))return reply({error:'Resposta RSVP inválida.'},422);const guest=await env.DB.prepare("SELECT g.id,g.event_id,g.max_companions FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first<{id:string;event_id:string;max_companions:number}>();if(!guest)return reply({error:'Link inválido ou evento não publicado.'},404);const companions=Math.max(0,Math.min(guest.max_companions,Number(b.plusOnes)||0)),status=rsvpStatus(b.response) as string;await env.DB.prepare('INSERT INTO rsvps(id,event_id,guest_id,status,companions,dietary,answers_json,note) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(guest_id) DO UPDATE SET status=excluded.status,companions=excluded.companions,dietary=excluded.dietary,answers_json=excluded.answers_json,note=excluded.note,responded_at=CURRENT_TIMESTAMP').bind(uid(),guest.event_id,guest.id,status,companions,typeof b.dietaryNotes==='string'?b.dietaryNotes.slice(0,500):null,JSON.stringify(b.answers||{}),typeof b.message==='string'?b.message.slice(0,1000):null).run();return reply({saved:true,response:status==='confirmado'?'confirmed':'declined',plusOnes:companions})}
 const rsvpStats=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/rsvp$/);
 if(rsvpStats&&req.method==='GET'){const rows=await env.DB.prepare('SELECT status AS response,COUNT(*) AS guests,COALESCE(SUM(companions),0) AS plus_ones FROM rsvps WHERE event_id=? GROUP BY status').bind(rsvpStats[1]).all();const pending=await env.DB.prepare('SELECT COUNT(*) AS n FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id WHERE g.event_id=? AND r.id IS NULL').bind(rsvpStats[1]).first<{n:number}>();return reply({responses:rows.results.map((r:any)=>({...r,response:r.response==='confirmado'?'confirmed':'declined'})),pending:pending?.n||0})}
 const checkinMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/checkin$/);
 if(checkinMatch&&req.method==='POST'){const b=await body(req);if(!b||!str(b.guestId,64))return reply({error:'Convidado inválido.'},422);const guest=await env.DB.prepare("SELECT g.id FROM guests g JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.id=? AND g.event_id=? AND r.status='confirmado'").bind(b.guestId,checkinMatch[1]).first();if(!guest)return reply({error:'Só é permitido registar a entrada de convidados confirmados deste evento.'},409);try{await env.DB.prepare('INSERT INTO checkins(id,event_id,guest_id,people,method,by_user) VALUES(?,?,?,?,?,?)').bind(uid(),checkinMatch[1],b.guestId,1,'manual',user!.id).run();return reply({checkedIn:true},201)}catch{return reply({error:'Entrada já registada ou convidado/evento inválido.'},409)}}
 return reply({error:'Rota não encontrada.'},404)
}};
+salt+'$'+b64(new Uint8Array(bits))}
async function verifyPassword(password:string,stored:string){const [alg,it,salt,hash]=stored.split('$');if(alg!=='pbkdf2'||!salt||!hash)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:Number(it),hash:'SHA-256'},key,256);return b64(new Uint8Array(bits))===hash}
function cookie(req:Request,name:string){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)}
function cookieHeader(value:string,maxAge:number,secure:boolean){return 'esm_session='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+maxAge+(secure?'; Secure':'')}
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
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':env.PUBLIC_APP_ORIGIN,'access-control-allow-methods':'GET,POST,PUT,PATCH,DELETE,OPTIONS','access-control-allow-headers':'content-type','access-control-allow-credentials':'true','vary':'Origin'}});
 const origin=req.headers.get('origin');if(origin&&origin!==env.PUBLIC_APP_ORIGIN)return json({error:'Origem não autorizada.'},403);
 const reply=(data:unknown,status=200)=>json(data,status,env.PUBLIC_APP_ORIGIN);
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
 const publicEvent=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)$/);
 if(publicEvent&&req.method==='GET'){const event=await env.DB.prepare("SELECT id,slug,name AS title,category AS category_slug,subtitle,description,hosts,honorees,message,substr(starts_at,1,10) AS event_date,CASE WHEN instr(starts_at,'T')>0 THEN substr(starts_at,12,5) ELSE NULL END AS start_time,CASE WHEN instr(ends_at,'T')>0 THEN substr(ends_at,12,5) ELSE NULL END AS end_time,timezone,venue_name,address,city,province,country,lat AS latitude,lng AS longitude,map_url,info_json AS settings_json FROM events WHERE slug=? AND status='publicado'").bind(publicEvent[1]).first<Record<string,unknown>>();if(!event)return reply({error:'Convite não encontrado.'},404);const sections=await env.DB.prepare('SELECT kind AS section_type,content_json,position AS sort_order,enabled AS is_enabled FROM event_sections WHERE event_id=? AND enabled=1 ORDER BY position').bind(event.id).all<{section_type:string;content_json:string;sort_order:number;is_enabled:number}>();const mapped=sections.results.map(s=>{let content:Record<string,unknown>={};try{content=JSON.parse(s.content_json||'{}')}catch{}return {...s,title:typeof content.title==='string'?content.title:'',content_json:JSON.stringify(content)}});return reply({event,sections:mapped})}
 const user=await currentUser(req,env);
 if(u.pathname.startsWith('/api/admin/')&&!user)return reply({error:'Autenticação necessária.'},401);
 if(u.pathname.startsWith('/api/admin/')&&user&&!['admin','staff'].includes(user.role))return reply({error:'Sem permissão para aceder à administração.'},403);
 if(u.pathname==='/api/admin/overview'&&req.method==='GET'){
  const [events,orders,guests,rsvp,checkins]=await Promise.all([
   env.DB.prepare('SELECT COUNT(*) n FROM events').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM orders WHERE status NOT IN('concluido','cancelado')").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM guests').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM rsvps WHERE status='confirmado'").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM checkins').first<{n:number}>()]);
  return reply({events:events?.n||0,activeRequests:orders?.n||0,guests:guests?.n||0,confirmed:rsvp?.n||0,checkins:checkins?.n||0})
 }
 if(u.pathname==='/api/admin/requests'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT o.id,o.category,o.status,o.details,o.created_at,c.name AS customer_name,c.phone,c.email FROM orders o JOIN clients c ON c.id=o.client_id ORDER BY o.created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/requests'&&req.method==='PATCH'){const b=await body(req);const map:Record<string,string>={received:'recebido',reviewing:'em_analise',awaiting_info:'aguardando_informacoes',preparing:'em_preparacao',customizing:'em_personalizacao',awaiting_approval:'aguardando_aprovacao',approved:'aprovado',published:'publicado',completed:'concluido',cancelled:'cancelado'};if(!b||!str(b.id,64)||!map[String(b.status)])return reply({error:'Pedido ou estado inválido.'},422);await env.DB.prepare('UPDATE orders SET status=?,updated_at=? WHERE id=?').bind(map[String(b.status)],iso(),b.id).run();return reply({updated:true})}
 if(u.pathname==='/api/admin/events'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,slug,name AS title,category AS category_slug,status,substr(starts_at,1,10) AS event_date,created_at,updated_at FROM events ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results.map((r:any)=>({...r,status:eventStatusOut(String(r.status))})))}
 if(u.pathname==='/api/admin/events'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.title,180)||!str(b.category,80))return reply({error:'Título e categoria são obrigatórios.'},422);
  const base=(str(b.slug,100)?String(b.slug):String(b.title)).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,80);const slug=base+'-'+randomToken(4).toLowerCase(),id=uid();
  await env.DB.prepare('INSERT INTO events(id,slug,name,category,subtitle,description,starts_at,ends_at,timezone,venue_name,address,city,province,country,status,info_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,slug,String(b.title),String(b.category),typeof b.subtitle==='string'?b.subtitle:null,typeof b.description==='string'?b.description:null,typeof b.date==='string'?b.date:null,typeof b.endTime==='string'?b.endTime:null,typeof b.timezone==='string'?b.timezone:'Africa/Luanda',typeof b.venue==='string'?b.venue:null,typeof b.address==='string'?b.address:null,typeof b.city==='string'?b.city:null,typeof b.province==='string'?b.province:null,'Angola','rascunho','{}').run();
  return reply({id,slug,status:'draft'},201)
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
 if(guestEvent&&req.method==='GET'){const rows=await env.DB.prepare('SELECT g.id,g.name AS full_name,g.phone,g.email,g.max_companions AS plus_one_limit,g.is_vip,r.status AS response,r.companions AS plus_ones,r.responded_at,c.checked_at AS checked_in_at FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id LEFT JOIN checkins c ON c.guest_id=g.id AND c.event_id=g.event_id WHERE g.event_id=? ORDER BY g.name').bind(guestEvent[1]).all();return reply(rows.results)}
 if(guestEvent&&req.method==='POST'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(guestEvent[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  const input=Array.isArray(b.guests)?b.guests:[b];if(input.length<1||input.length>200)return reply({error:'Adicione entre 1 e 200 convidados.'},422);
  const created:{id:string;name:string;token:string}[]=[],statements=[];
  for(const raw of input){const g=raw as Record<string,unknown>;if(!g||!str(g.name,160))continue;const id=uid(),token=randomToken(24);created.push({id,name:String(g.name),token});statements.push(env.DB.prepare('INSERT INTO guests(id,event_id,name,phone,email,token,max_companions,is_vip) VALUES(?,?,?,?,?,?,?,?)').bind(id,guestEvent[1],String(g.name),typeof g.phone==='string'?g.phone:null,typeof g.email==='string'?g.email:null,token,Math.max(0,Math.min(10,Number(g.plusOneLimit)||0)),g.vip?1:0))}
  if(!created.length)return reply({error:'Não foram encontrados nomes válidos.'},422);await env.DB.batch(statements);const result=created.map(g=>({id:g.id,name:g.name,invitationToken:g.token,token:g.token}));return Array.isArray(b.guests)?reply({created:result},201):reply(result[0],201)
 }
 const rsvpPublic=u.pathname.match(/^\/api\/public\/rsvp\/([A-Za-z0-9_-]+)$/);
 if(rsvpPublic&&req.method==='GET'){const guest=await env.DB.prepare("SELECT g.name AS full_name,g.max_companions AS plus_one_limit,g.is_vip,e.name AS title,e.starts_at AS event_date,e.venue_name,e.city FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first();if(!guest)return reply({error:'Convite individual inválido ou ainda não publicado.'},404);return reply({guest})}
 if(rsvpPublic&&req.method==='POST'){const b=await body(req);if(!b||!['confirmed','declined','confirmado','recusado'].includes(String(b.response)))return reply({error:'Resposta RSVP inválida.'},422);const guest=await env.DB.prepare("SELECT g.id,g.event_id,g.max_companions FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first<{id:string;event_id:string;max_companions:number}>();if(!guest)return reply({error:'Link inválido ou evento não publicado.'},404);const companions=Math.max(0,Math.min(guest.max_companions,Number(b.plusOnes)||0)),status=rsvpStatus(b.response) as string;await env.DB.prepare('INSERT INTO rsvps(id,event_id,guest_id,status,companions,dietary,answers_json,note) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(guest_id) DO UPDATE SET status=excluded.status,companions=excluded.companions,dietary=excluded.dietary,answers_json=excluded.answers_json,note=excluded.note,responded_at=CURRENT_TIMESTAMP').bind(uid(),guest.event_id,guest.id,status,companions,typeof b.dietaryNotes==='string'?b.dietaryNotes.slice(0,500):null,JSON.stringify(b.answers||{}),typeof b.message==='string'?b.message.slice(0,1000):null).run();return reply({saved:true,response:status==='confirmado'?'confirmed':'declined',plusOnes:companions})}
 const rsvpStats=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/rsvp$/);
 if(rsvpStats&&req.method==='GET'){const rows=await env.DB.prepare('SELECT status AS response,COUNT(*) AS guests,COALESCE(SUM(companions),0) AS plus_ones FROM rsvps WHERE event_id=? GROUP BY status').bind(rsvpStats[1]).all();const pending=await env.DB.prepare('SELECT COUNT(*) AS n FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id WHERE g.event_id=? AND r.id IS NULL').bind(rsvpStats[1]).first<{n:number}>();return reply({responses:rows.results.map((r:any)=>({...r,response:r.response==='confirmado'?'confirmed':'declined'})),pending:pending?.n||0})}
 const checkinMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/checkin$/);
 if(checkinMatch&&req.method==='POST'){const b=await body(req);if(!b||!str(b.guestId,64))return reply({error:'Convidado inválido.'},422);const guest=await env.DB.prepare("SELECT g.id FROM guests g JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.id=? AND g.event_id=? AND r.status='confirmado'").bind(b.guestId,checkinMatch[1]).first();if(!guest)return reply({error:'Só é permitido registar a entrada de convidados confirmados deste evento.'},409);try{await env.DB.prepare('INSERT INTO checkins(id,event_id,guest_id,people,method,by_user) VALUES(?,?,?,?,?,?)').bind(uid(),checkinMatch[1],b.guestId,1,'manual',user!.id).run();return reply({checkedIn:true},201)}catch{return reply({error:'Entrada já registada ou convidado/evento inválido.'},409)}}
 return reply({error:'Rota não encontrada.'},404)
}};
+b64(new Uint8Array(bits))}
async function verifyPassword(password:string,stored:string){const [alg,it,salt,hash]=stored.split('$');if(alg!=='pbkdf2'||!salt||!hash)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:Number(it),hash:'SHA-256'},key,256);return b64(new Uint8Array(bits))===hash}
function cookie(req:Request,name:string){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)}
function cookieHeader(value:string,maxAge:number,secure:boolean){return 'esm_session='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+maxAge+(secure?'; Secure':'')}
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
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':env.PUBLIC_APP_ORIGIN,'access-control-allow-methods':'GET,POST,PUT,PATCH,DELETE,OPTIONS','access-control-allow-headers':'content-type','access-control-allow-credentials':'true','vary':'Origin'}});
 const origin=req.headers.get('origin');if(origin&&origin!==env.PUBLIC_APP_ORIGIN)return json({error:'Origem não autorizada.'},403);
 const reply=(data:unknown,status=200)=>json(data,status,env.PUBLIC_APP_ORIGIN);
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
 const publicEvent=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)$/);
 if(publicEvent&&req.method==='GET'){const event=await env.DB.prepare("SELECT id,slug,name AS title,category AS category_slug,subtitle,description,hosts,honorees,message,substr(starts_at,1,10) AS event_date,CASE WHEN instr(starts_at,'T')>0 THEN substr(starts_at,12,5) ELSE NULL END AS start_time,CASE WHEN instr(ends_at,'T')>0 THEN substr(ends_at,12,5) ELSE NULL END AS end_time,timezone,venue_name,address,city,province,country,lat AS latitude,lng AS longitude,map_url,info_json AS settings_json FROM events WHERE slug=? AND status='publicado'").bind(publicEvent[1]).first<Record<string,unknown>>();if(!event)return reply({error:'Convite não encontrado.'},404);const sections=await env.DB.prepare('SELECT kind AS section_type,content_json,position AS sort_order,enabled AS is_enabled FROM event_sections WHERE event_id=? AND enabled=1 ORDER BY position').bind(event.id).all<{section_type:string;content_json:string;sort_order:number;is_enabled:number}>();const mapped=sections.results.map(s=>{let content:Record<string,unknown>={};try{content=JSON.parse(s.content_json||'{}')}catch{}return {...s,title:typeof content.title==='string'?content.title:'',content_json:JSON.stringify(content)}});return reply({event,sections:mapped})}
 const user=await currentUser(req,env);
 if(u.pathname.startsWith('/api/admin/')&&!user)return reply({error:'Autenticação necessária.'},401);
 if(u.pathname.startsWith('/api/admin/')&&user&&!['admin','staff'].includes(user.role))return reply({error:'Sem permissão para aceder à administração.'},403);
 if(u.pathname==='/api/admin/overview'&&req.method==='GET'){
  const [events,orders,guests,rsvp,checkins]=await Promise.all([
   env.DB.prepare('SELECT COUNT(*) n FROM events').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM orders WHERE status NOT IN('concluido','cancelado')").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM guests').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM rsvps WHERE status='confirmado'").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM checkins').first<{n:number}>()]);
  return reply({events:events?.n||0,activeRequests:orders?.n||0,guests:guests?.n||0,confirmed:rsvp?.n||0,checkins:checkins?.n||0})
 }
 if(u.pathname==='/api/admin/requests'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT o.id,o.category,o.status,o.details,o.created_at,c.name AS customer_name,c.phone,c.email FROM orders o JOIN clients c ON c.id=o.client_id ORDER BY o.created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/requests'&&req.method==='PATCH'){const b=await body(req);const map:Record<string,string>={received:'recebido',reviewing:'em_analise',awaiting_info:'aguardando_informacoes',preparing:'em_preparacao',customizing:'em_personalizacao',awaiting_approval:'aguardando_aprovacao',approved:'aprovado',published:'publicado',completed:'concluido',cancelled:'cancelado'};if(!b||!str(b.id,64)||!map[String(b.status)])return reply({error:'Pedido ou estado inválido.'},422);await env.DB.prepare('UPDATE orders SET status=?,updated_at=? WHERE id=?').bind(map[String(b.status)],iso(),b.id).run();return reply({updated:true})}
 if(u.pathname==='/api/admin/events'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,slug,name AS title,category AS category_slug,status,substr(starts_at,1,10) AS event_date,created_at,updated_at FROM events ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results.map((r:any)=>({...r,status:eventStatusOut(String(r.status))})))}
 if(u.pathname==='/api/admin/events'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.title,180)||!str(b.category,80))return reply({error:'Título e categoria são obrigatórios.'},422);
  const base=(str(b.slug,100)?String(b.slug):String(b.title)).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,80);const slug=base+'-'+randomToken(4).toLowerCase(),id=uid();
  await env.DB.prepare('INSERT INTO events(id,slug,name,category,subtitle,description,starts_at,ends_at,timezone,venue_name,address,city,province,country,status,info_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,slug,String(b.title),String(b.category),typeof b.subtitle==='string'?b.subtitle:null,typeof b.description==='string'?b.description:null,typeof b.date==='string'?b.date:null,typeof b.endTime==='string'?b.endTime:null,typeof b.timezone==='string'?b.timezone:'Africa/Luanda',typeof b.venue==='string'?b.venue:null,typeof b.address==='string'?b.address:null,typeof b.city==='string'?b.city:null,typeof b.province==='string'?b.province:null,'Angola','rascunho','{}').run();
  return reply({id,slug,status:'draft'},201)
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
 if(guestEvent&&req.method==='GET'){const rows=await env.DB.prepare('SELECT g.id,g.name AS full_name,g.phone,g.email,g.max_companions AS plus_one_limit,g.is_vip,r.status AS response,r.companions AS plus_ones,r.responded_at,c.checked_at AS checked_in_at FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id LEFT JOIN checkins c ON c.guest_id=g.id AND c.event_id=g.event_id WHERE g.event_id=? ORDER BY g.name').bind(guestEvent[1]).all();return reply(rows.results)}
 if(guestEvent&&req.method==='POST'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(guestEvent[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  const input=Array.isArray(b.guests)?b.guests:[b];if(input.length<1||input.length>200)return reply({error:'Adicione entre 1 e 200 convidados.'},422);
  const created:{id:string;name:string;token:string}[]=[],statements=[];
  for(const raw of input){const g=raw as Record<string,unknown>;if(!g||!str(g.name,160))continue;const id=uid(),token=randomToken(24);created.push({id,name:String(g.name),token});statements.push(env.DB.prepare('INSERT INTO guests(id,event_id,name,phone,email,token,max_companions,is_vip) VALUES(?,?,?,?,?,?,?,?)').bind(id,guestEvent[1],String(g.name),typeof g.phone==='string'?g.phone:null,typeof g.email==='string'?g.email:null,token,Math.max(0,Math.min(10,Number(g.plusOneLimit)||0)),g.vip?1:0))}
  if(!created.length)return reply({error:'Não foram encontrados nomes válidos.'},422);await env.DB.batch(statements);const result=created.map(g=>({id:g.id,name:g.name,invitationToken:g.token,token:g.token}));return Array.isArray(b.guests)?reply({created:result},201):reply(result[0],201)
 }
 const rsvpPublic=u.pathname.match(/^\/api\/public\/rsvp\/([A-Za-z0-9_-]+)$/);
 if(rsvpPublic&&req.method==='GET'){const guest=await env.DB.prepare("SELECT g.name AS full_name,g.max_companions AS plus_one_limit,g.is_vip,e.name AS title,e.starts_at AS event_date,e.venue_name,e.city FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first();if(!guest)return reply({error:'Convite individual inválido ou ainda não publicado.'},404);return reply({guest})}
 if(rsvpPublic&&req.method==='POST'){const b=await body(req);if(!b||!['confirmed','declined','confirmado','recusado'].includes(String(b.response)))return reply({error:'Resposta RSVP inválida.'},422);const guest=await env.DB.prepare("SELECT g.id,g.event_id,g.max_companions FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first<{id:string;event_id:string;max_companions:number}>();if(!guest)return reply({error:'Link inválido ou evento não publicado.'},404);const companions=Math.max(0,Math.min(guest.max_companions,Number(b.plusOnes)||0)),status=rsvpStatus(b.response) as string;await env.DB.prepare('INSERT INTO rsvps(id,event_id,guest_id,status,companions,dietary,answers_json,note) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(guest_id) DO UPDATE SET status=excluded.status,companions=excluded.companions,dietary=excluded.dietary,answers_json=excluded.answers_json,note=excluded.note,responded_at=CURRENT_TIMESTAMP').bind(uid(),guest.event_id,guest.id,status,companions,typeof b.dietaryNotes==='string'?b.dietaryNotes.slice(0,500):null,JSON.stringify(b.answers||{}),typeof b.message==='string'?b.message.slice(0,1000):null).run();return reply({saved:true,response:status==='confirmado'?'confirmed':'declined',plusOnes:companions})}
 const rsvpStats=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/rsvp$/);
 if(rsvpStats&&req.method==='GET'){const rows=await env.DB.prepare('SELECT status AS response,COUNT(*) AS guests,COALESCE(SUM(companions),0) AS plus_ones FROM rsvps WHERE event_id=? GROUP BY status').bind(rsvpStats[1]).all();const pending=await env.DB.prepare('SELECT COUNT(*) AS n FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id WHERE g.event_id=? AND r.id IS NULL').bind(rsvpStats[1]).first<{n:number}>();return reply({responses:rows.results.map((r:any)=>({...r,response:r.response==='confirmado'?'confirmed':'declined'})),pending:pending?.n||0})}
 const checkinMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/checkin$/);
 if(checkinMatch&&req.method==='POST'){const b=await body(req);if(!b||!str(b.guestId,64))return reply({error:'Convidado inválido.'},422);const guest=await env.DB.prepare("SELECT g.id FROM guests g JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.id=? AND g.event_id=? AND r.status='confirmado'").bind(b.guestId,checkinMatch[1]).first();if(!guest)return reply({error:'Só é permitido registar a entrada de convidados confirmados deste evento.'},409);try{await env.DB.prepare('INSERT INTO checkins(id,event_id,guest_id,people,method,by_user) VALUES(?,?,?,?,?,?)').bind(uid(),checkinMatch[1],b.guestId,1,'manual',user!.id).run();return reply({checkedIn:true},201)}catch{return reply({error:'Entrada já registada ou convidado/evento inválido.'},409)}}
 return reply({error:'Rota não encontrada.'},404)
}};
+salt+'$'+b64(new Uint8Array(bits))}
async function verifyPassword(password:string,stored:string){const [alg,it,salt,hash]=stored.split('$');if(alg!=='pbkdf2'||!salt||!hash)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:Number(it),hash:'SHA-256'},key,256);return b64(new Uint8Array(bits))===hash}
function cookie(req:Request,name:string){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)}
function cookieHeader(value:string,maxAge:number,secure:boolean){return 'esm_session='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+maxAge+(secure?'; Secure':'')}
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
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':env.PUBLIC_APP_ORIGIN,'access-control-allow-methods':'GET,POST,PUT,PATCH,DELETE,OPTIONS','access-control-allow-headers':'content-type','access-control-allow-credentials':'true','vary':'Origin'}});
 const origin=req.headers.get('origin');if(origin&&origin!==env.PUBLIC_APP_ORIGIN)return json({error:'Origem não autorizada.'},403);
 const reply=(data:unknown,status=200)=>json(data,status,env.PUBLIC_APP_ORIGIN);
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
 const publicEvent=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)$/);
 if(publicEvent&&req.method==='GET'){const event=await env.DB.prepare("SELECT id,slug,name AS title,category AS category_slug,subtitle,description,hosts,honorees,message,substr(starts_at,1,10) AS event_date,CASE WHEN instr(starts_at,'T')>0 THEN substr(starts_at,12,5) ELSE NULL END AS start_time,CASE WHEN instr(ends_at,'T')>0 THEN substr(ends_at,12,5) ELSE NULL END AS end_time,timezone,venue_name,address,city,province,country,lat AS latitude,lng AS longitude,map_url,info_json AS settings_json FROM events WHERE slug=? AND status='publicado'").bind(publicEvent[1]).first<Record<string,unknown>>();if(!event)return reply({error:'Convite não encontrado.'},404);const sections=await env.DB.prepare('SELECT kind AS section_type,content_json,position AS sort_order,enabled AS is_enabled FROM event_sections WHERE event_id=? AND enabled=1 ORDER BY position').bind(event.id).all<{section_type:string;content_json:string;sort_order:number;is_enabled:number}>();const mapped=sections.results.map(s=>{let content:Record<string,unknown>={};try{content=JSON.parse(s.content_json||'{}')}catch{}return {...s,title:typeof content.title==='string'?content.title:'',content_json:JSON.stringify(content)}});return reply({event,sections:mapped})}
 const user=await currentUser(req,env);
 if(u.pathname.startsWith('/api/admin/')&&!user)return reply({error:'Autenticação necessária.'},401);
 if(u.pathname.startsWith('/api/admin/')&&user&&!['admin','staff'].includes(user.role))return reply({error:'Sem permissão para aceder à administração.'},403);
 if(u.pathname==='/api/admin/overview'&&req.method==='GET'){
  const [events,orders,guests,rsvp,checkins]=await Promise.all([
   env.DB.prepare('SELECT COUNT(*) n FROM events').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM orders WHERE status NOT IN('concluido','cancelado')").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM guests').first<{n:number}>(),env.DB.prepare("SELECT COUNT(*) n FROM rsvps WHERE status='confirmado'").first<{n:number}>(),env.DB.prepare('SELECT COUNT(*) n FROM checkins').first<{n:number}>()]);
  return reply({events:events?.n||0,activeRequests:orders?.n||0,guests:guests?.n||0,confirmed:rsvp?.n||0,checkins:checkins?.n||0})
 }
 if(u.pathname==='/api/admin/requests'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT o.id,o.category,o.status,o.details,o.created_at,c.name AS customer_name,c.phone,c.email FROM orders o JOIN clients c ON c.id=o.client_id ORDER BY o.created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/requests'&&req.method==='PATCH'){const b=await body(req);const map:Record<string,string>={received:'recebido',reviewing:'em_analise',awaiting_info:'aguardando_informacoes',preparing:'em_preparacao',customizing:'em_personalizacao',awaiting_approval:'aguardando_aprovacao',approved:'aprovado',published:'publicado',completed:'concluido',cancelled:'cancelado'};if(!b||!str(b.id,64)||!map[String(b.status)])return reply({error:'Pedido ou estado inválido.'},422);await env.DB.prepare('UPDATE orders SET status=?,updated_at=? WHERE id=?').bind(map[String(b.status)],iso(),b.id).run();return reply({updated:true})}
 if(u.pathname==='/api/admin/events'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,slug,name AS title,category AS category_slug,status,substr(starts_at,1,10) AS event_date,created_at,updated_at FROM events ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results.map((r:any)=>({...r,status:eventStatusOut(String(r.status))})))}
 if(u.pathname==='/api/admin/events'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.title,180)||!str(b.category,80))return reply({error:'Título e categoria são obrigatórios.'},422);
  const base=(str(b.slug,100)?String(b.slug):String(b.title)).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,80);const slug=base+'-'+randomToken(4).toLowerCase(),id=uid();
  await env.DB.prepare('INSERT INTO events(id,slug,name,category,subtitle,description,starts_at,ends_at,timezone,venue_name,address,city,province,country,status,info_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,slug,String(b.title),String(b.category),typeof b.subtitle==='string'?b.subtitle:null,typeof b.description==='string'?b.description:null,typeof b.date==='string'?b.date:null,typeof b.endTime==='string'?b.endTime:null,typeof b.timezone==='string'?b.timezone:'Africa/Luanda',typeof b.venue==='string'?b.venue:null,typeof b.address==='string'?b.address:null,typeof b.city==='string'?b.city:null,typeof b.province==='string'?b.province:null,'Angola','rascunho','{}').run();
  return reply({id,slug,status:'draft'},201)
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
 if(guestEvent&&req.method==='GET'){const rows=await env.DB.prepare('SELECT g.id,g.name AS full_name,g.phone,g.email,g.max_companions AS plus_one_limit,g.is_vip,r.status AS response,r.companions AS plus_ones,r.responded_at,c.checked_at AS checked_in_at FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id LEFT JOIN checkins c ON c.guest_id=g.id AND c.event_id=g.event_id WHERE g.event_id=? ORDER BY g.name').bind(guestEvent[1]).all();return reply(rows.results)}
 if(guestEvent&&req.method==='POST'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(guestEvent[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  const input=Array.isArray(b.guests)?b.guests:[b];if(input.length<1||input.length>200)return reply({error:'Adicione entre 1 e 200 convidados.'},422);
  const created:{id:string;name:string;token:string}[]=[],statements=[];
  for(const raw of input){const g=raw as Record<string,unknown>;if(!g||!str(g.name,160))continue;const id=uid(),token=randomToken(24);created.push({id,name:String(g.name),token});statements.push(env.DB.prepare('INSERT INTO guests(id,event_id,name,phone,email,token,max_companions,is_vip) VALUES(?,?,?,?,?,?,?,?)').bind(id,guestEvent[1],String(g.name),typeof g.phone==='string'?g.phone:null,typeof g.email==='string'?g.email:null,token,Math.max(0,Math.min(10,Number(g.plusOneLimit)||0)),g.vip?1:0))}
  if(!created.length)return reply({error:'Não foram encontrados nomes válidos.'},422);await env.DB.batch(statements);const result=created.map(g=>({id:g.id,name:g.name,invitationToken:g.token,token:g.token}));return Array.isArray(b.guests)?reply({created:result},201):reply(result[0],201)
 }
 const rsvpPublic=u.pathname.match(/^\/api\/public\/rsvp\/([A-Za-z0-9_-]+)$/);
 if(rsvpPublic&&req.method==='GET'){const guest=await env.DB.prepare("SELECT g.name AS full_name,g.max_companions AS plus_one_limit,g.is_vip,e.name AS title,e.starts_at AS event_date,e.venue_name,e.city FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first();if(!guest)return reply({error:'Convite individual inválido ou ainda não publicado.'},404);return reply({guest})}
 if(rsvpPublic&&req.method==='POST'){const b=await body(req);if(!b||!['confirmed','declined','confirmado','recusado'].includes(String(b.response)))return reply({error:'Resposta RSVP inválida.'},422);const guest=await env.DB.prepare("SELECT g.id,g.event_id,g.max_companions FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token=? AND e.status='publicado'").bind(rsvpPublic[1]).first<{id:string;event_id:string;max_companions:number}>();if(!guest)return reply({error:'Link inválido ou evento não publicado.'},404);const companions=Math.max(0,Math.min(guest.max_companions,Number(b.plusOnes)||0)),status=rsvpStatus(b.response) as string;await env.DB.prepare('INSERT INTO rsvps(id,event_id,guest_id,status,companions,dietary,answers_json,note) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(guest_id) DO UPDATE SET status=excluded.status,companions=excluded.companions,dietary=excluded.dietary,answers_json=excluded.answers_json,note=excluded.note,responded_at=CURRENT_TIMESTAMP').bind(uid(),guest.event_id,guest.id,status,companions,typeof b.dietaryNotes==='string'?b.dietaryNotes.slice(0,500):null,JSON.stringify(b.answers||{}),typeof b.message==='string'?b.message.slice(0,1000):null).run();return reply({saved:true,response:status==='confirmado'?'confirmed':'declined',plusOnes:companions})}
 const rsvpStats=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/rsvp$/);
 if(rsvpStats&&req.method==='GET'){const rows=await env.DB.prepare('SELECT status AS response,COUNT(*) AS guests,COALESCE(SUM(companions),0) AS plus_ones FROM rsvps WHERE event_id=? GROUP BY status').bind(rsvpStats[1]).all();const pending=await env.DB.prepare('SELECT COUNT(*) AS n FROM guests g LEFT JOIN rsvps r ON r.guest_id=g.id WHERE g.event_id=? AND r.id IS NULL').bind(rsvpStats[1]).first<{n:number}>();return reply({responses:rows.results.map((r:any)=>({...r,response:r.response==='confirmado'?'confirmed':'declined'})),pending:pending?.n||0})}
 const checkinMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/checkin$/);
 if(checkinMatch&&req.method==='POST'){const b=await body(req);if(!b||!str(b.guestId,64))return reply({error:'Convidado inválido.'},422);const guest=await env.DB.prepare("SELECT g.id FROM guests g JOIN rsvps r ON r.guest_id=g.id AND r.event_id=g.event_id WHERE g.id=? AND g.event_id=? AND r.status='confirmado'").bind(b.guestId,checkinMatch[1]).first();if(!guest)return reply({error:'Só é permitido registar a entrada de convidados confirmados deste evento.'},409);try{await env.DB.prepare('INSERT INTO checkins(id,event_id,guest_id,people,method,by_user) VALUES(?,?,?,?,?,?)').bind(uid(),checkinMatch[1],b.guestId,1,'manual',user!.id).run();return reply({checkedIn:true},201)}catch{return reply({error:'Entrada já registada ou convidado/evento inválido.'},409)}}
 return reply({error:'Rota não encontrada.'},404)
}};
