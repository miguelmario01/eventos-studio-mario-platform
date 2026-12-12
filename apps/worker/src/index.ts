interface Env{DB:D1Database;MEDIA:R2Bucket;APP_ENV:string;PUBLIC_APP_ORIGIN:string;ADMIN_SETUP_KEY?:string}
type User={id:string;email:string;display_name:string;role:string};
const H={'content-type':'application/json; charset=utf-8','x-content-type-options':'nosniff','cache-control':'no-store'};
const json=(data:unknown,status=200,origin?:string)=>new Response(JSON.stringify(data),{status,headers:{...H,...(origin?{'access-control-allow-origin':origin,'access-control-allow-credentials':'true','vary':'Origin'}:{})}});
const uid=()=>crypto.randomUUID();
const enc=new TextEncoder();
const b64=(b:Uint8Array)=>btoa(String.fromCharCode(...b)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const randomToken=(n=32)=>{const b=new Uint8Array(n);crypto.getRandomValues(b);return b64(b)};
async function digest(s:string){return b64(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s))))}
async function passwordHash(password:string){const salt=randomToken(16);const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:310000,hash:'SHA-256'},key,256);return 'pbkdf2$310000$'+salt+'$'+b64(new Uint8Array(bits))}
async function verifyPassword(password:string,stored:string){const [alg,it,salt,hash]=stored.split('$');if(alg!=='pbkdf2'||!salt||!hash)return false;const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:Number(it),hash:'SHA-256'},key,256);return b64(new Uint8Array(bits))===hash}
function cookie(req:Request,name:string){return (req.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)}
function cookieHeader(value:string,maxAge:number,secure:boolean){return 'esm_session='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+maxAge+(secure?'; Secure':'')}
async function body(req:Request){try{return await req.json() as Record<string,unknown>}catch{return null}}
const str=(v:unknown,n:number)=>typeof v==='string'&&v.trim().length>0&&v.trim().length<=n;
const iso=()=>new Date().toISOString();
async function currentUser(req:Request,env:Env):Promise<User|null>{const token=cookie(req,'esm_session');if(!token)return null;const row=await env.DB.prepare('SELECT u.id,u.email,u.display_name,u.role FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.is_active=1').bind(await digest(token),iso()).first<User>();return row||null}
function withCookie(data:unknown,token:string,secure:boolean,origin:string){return new Response(JSON.stringify(data),{status:200,headers:{...H,'access-control-allow-origin':origin,'access-control-allow-credentials':'true','vary':'Origin','set-cookie':cookieHeader(token,60*60*24*7,secure)}})}
function noCookie(origin:string,secure:boolean){return new Response(JSON.stringify({ok:true}),{status:200,headers:{...H,'access-control-allow-origin':origin,'access-control-allow-credentials':'true','vary':'Origin','set-cookie':cookieHeader('',0,secure)}})}
async function requireUser(req:Request,env:Env){return currentUser(req,env)}
export default {async fetch(req:Request,env:Env){
 const u=new URL(req.url),secure=u.protocol==='https:';
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':env.PUBLIC_APP_ORIGIN,'access-control-allow-methods':'GET,POST,PUT,PATCH,DELETE,OPTIONS','access-control-allow-headers':'content-type','access-control-allow-credentials':'true','vary':'Origin'});
 const origin=req.headers.get('origin');if(origin&&origin!==env.PUBLIC_APP_ORIGIN)return json({error:'Origem não autorizada.'},403);const reply=(data:unknown,status=200)=>json(data,status,env.PUBLIC_APP_ORIGIN);
 if(u.pathname==='/api/health'&&req.method==='GET'){try{await env.DB.prepare('SELECT 1').first();return reply({status:'ok',database:'connected',environment:env.APP_ENV})}catch{return reply({status:'degraded',database:'unavailable'},503)}}
 if(u.pathname==='/api/setup'&&req.method==='POST'){
  if(!env.ADMIN_SETUP_KEY)return reply({error:'Configuração inicial desativada: falta ADMIN_SETUP_KEY.'},503);
  const b=await body(req);if(!b||b.setupKey!==env.ADMIN_SETUP_KEY||!str(b.email,254)||!str(b.password,200)||String(b.password).length<12||!str(b.name,120))return reply({error:'Dados inválidos ou chave de configuração incorreta. A palavra-passe deve ter pelo menos 12 caracteres.'},422);
  const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM users').first<{n:number}>();if((count?.n||0)>0)return reply({error:'A configuração inicial já foi concluída.'},409);
  const id=uid();await env.DB.prepare('INSERT INTO users(id,email,password_hash,display_name,role,is_active,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)').bind(id,String(b.email).toLowerCase(),await passwordHash(String(b.password)),String(b.name),'owner',1,iso(),iso()).run();return reply({created:true},201)
 }
 if(u.pathname==='/api/auth/login'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.email,254)||!str(b.password,200))return reply({error:'Email e palavra-passe são obrigatórios.'},422);
  const user=await env.DB.prepare('SELECT id,email,password_hash,display_name,role FROM users WHERE email=? AND is_active=1').bind(String(b.email).toLowerCase()).first<User&{password_hash:string}>();if(!user||!await verifyPassword(String(b.password),user.password_hash))return reply({error:'Credenciais inválidas.'},401);
  const token=randomToken();await env.DB.prepare('INSERT INTO auth_sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)').bind(uid(),user.id,await digest(token),new Date(Date.now()+7*86400000).toISOString(),iso()).run();return withCookie({user:{id:user.id,email:user.email,name:user.display_name,role:user.role}},token,secure,env.PUBLIC_APP_ORIGIN)
 }
 if(u.pathname==='/api/auth/logout'&&req.method==='POST'){const token=cookie(req,'esm_session');if(token)await env.DB.prepare('DELETE FROM auth_sessions WHERE token_hash=?').bind(await digest(token)).run();return noCookie(env.PUBLIC_APP_ORIGIN,secure)}
 if(u.pathname==='/api/auth/me'&&req.method==='GET'){const user=await currentUser(req,env);return user?reply({user}):reply({error:'Não autenticado.'},401)}
 if(u.pathname==='/api/requests'&&req.method==='POST'){
  if(Number(req.headers.get('content-length')||0)>12000)return reply({error:'Pedido demasiado grande.'},413);const b=await body(req);if(!b||!str(b.name,120)||!str(b.phone,30)||!str(b.category,80))return reply({error:'Preencha nome, telefone e categoria.'},422);
  try{const id=uid();await env.DB.prepare('INSERT INTO service_requests(id,customer_name,phone,category,details,status,created_at) VALUES(?,?,?,?,?,?,?)').bind(id,String(b.name).trim(),String(b.phone).trim(),String(b.category).trim(),typeof b.details==='string'?b.details.slice(0,2000):'','received',iso()).run();return reply({id,status:'received'},201)}catch{return reply({error:'Não foi possível guardar o pedido.'},503)}
 }
 const publicEvent=u.pathname.match(/^\/api\/public\/events\/([a-z0-9-]+)$/);
 if(publicEvent&&req.method==='GET'){const event=await env.DB.prepare("SELECT id,slug,title,category_slug,subtitle,description,hosts_json,event_date,start_time,end_time,timezone,venue_name,address,city,province,country,latitude,longitude,map_url,settings_json FROM events WHERE slug=? AND status='published'").bind(publicEvent[1]).first();if(!event)return reply({error:'Convite não encontrado.'},404);const sections=await env.DB.prepare('SELECT section_type,title,content_json,sort_order FROM event_sections WHERE event_id=? AND is_enabled=1 ORDER BY sort_order').bind(event.id).all();return reply({event,sections:sections.results})}
 const user=await requireUser(req,env);
 if(u.pathname.startsWith('/api/admin/')&&!user)return reply({error:'Autenticação necessária.'},401);
 if(u.pathname==='/api/admin/overview'&&req.method==='GET'){
  const [events,requests,guests,rsvp,checkins]=await Promise.all([
   env.DB.prepare('SELECT COUNT(*) n FROM events').first(),env.DB.prepare("SELECT COUNT(*) n FROM service_requests WHERE status NOT IN('completed','cancelled')").first(),env.DB.prepare('SELECT COUNT(*) n FROM guests').first(),env.DB.prepare("SELECT COUNT(*) n FROM rsvp_responses WHERE response='confirmed'").first(),env.DB.prepare('SELECT COUNT(*) n FROM checkins').first()]);
  return reply({events:events?.n||0,activeRequests:requests?.n||0,guests:guests?.n||0,confirmed:rsvp?.n||0,checkins:checkins?.n||0})
 }
 if(u.pathname==='/api/admin/requests'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT * FROM service_requests ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/requests'&&req.method==='PATCH'){const b=await body(req);if(!b||!str(b.id,64)||!['received','reviewing','awaiting_info','preparing','customizing','awaiting_approval','approved','published','completed','cancelled'].includes(String(b.status)))return reply({error:'Pedido ou estado inválido.'},422);await env.DB.prepare('UPDATE service_requests SET status=?,updated_at=? WHERE id=?').bind(b.status,iso(),b.id).run();return reply({updated:true})}
 if(u.pathname==='/api/admin/events'&&req.method==='GET'){const rows=await env.DB.prepare('SELECT id,slug,title,category_slug,status,event_date,created_at,updated_at FROM events ORDER BY created_at DESC LIMIT 250').all();return reply(rows.results)}
 if(u.pathname==='/api/admin/events'&&req.method==='POST'){
  const b=await body(req);if(!b||!str(b.title,180)||!str(b.category,80))return reply({error:'Título e categoria são obrigatórios.'},422);
  const slug=(str(b.slug,100)?String(b.slug):String(b.title)).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'').slice(0,90)+'-'+randomToken(4).toLowerCase();const id=uid();
  await env.DB.prepare('INSERT INTO events(id,slug,title,category_slug,status,subtitle,description,event_date,start_time,end_time,timezone,venue_name,address,city,province,country,settings_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(id,slug,String(b.title),String(b.category).toLowerCase().replace(/\s+/g,'-'),'draft',typeof b.subtitle==='string'?b.subtitle:'',typeof b.description==='string'?b.description:'',typeof b.date==='string'?b.date:null,typeof b.startTime==='string'?b.startTime:null,typeof b.endTime==='string'?b.endTime:null,typeof b.timezone==='string'?b.timezone:'Africa/Luanda',typeof b.venue==='string'?b.venue:null,typeof b.address==='string'?b.address:null,typeof b.city==='string'?b.city:null,typeof b.province==='string'?b.province:null,'Angola','{}',iso(),iso()).run();
  return reply({id,slug,status:'draft'},201)
 }
 const eventMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)$/);
 if(eventMatch&&req.method==='GET'){const row=await env.DB.prepare('SELECT * FROM events WHERE id=?').bind(eventMatch[1]).first();if(!row)return reply({error:'Evento não encontrado.'},404);const sections=await env.DB.prepare('SELECT * FROM event_sections WHERE event_id=? ORDER BY sort_order').bind(eventMatch[1]).all();return reply({event:row,sections:sections.results})}
 if(eventMatch&&req.method==='PATCH'){const b=await body(req);if(!b)return reply({error:'JSON inválido.'},400);const allowed=['title','subtitle','description','event_date','start_time','end_time','venue_name','address','city','province','country','map_url','status','settings_json'];const fields=allowed.filter(k=>b[k]!==undefined);if(!fields.length)return reply({error:'Nenhum campo editável enviado.'},422);if(b.status!==undefined&&!['draft','preview','published','archived'].includes(String(b.status)))return reply({error:'Estado inválido.'},422);const sql='UPDATE events SET '+fields.map(k=>k+'=?').join(',')+',updated_at=? WHERE id=?';await env.DB.prepare(sql).bind(...fields.map(k=>b[k]),iso(),eventMatch[1]).run();return reply({updated:true})}
 const sectionMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/sections$/);
 if(sectionMatch&&(req.method==='PUT'||req.method==='GET')){
  const exists=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(sectionMatch[1]).first();if(!exists)return reply({error:'Evento não encontrado.'},404);
  if(req.method==='GET'){const rows=await env.DB.prepare('SELECT id,section_type,title,content_json,sort_order,is_enabled FROM event_sections WHERE event_id=? ORDER BY sort_order').bind(sectionMatch[1]).all();return reply(rows.results)}
  const b=await body(req);if(!b||!Array.isArray(b.sections)||b.sections.length>30)return reply({error:'Lista de secções inválida (máximo 30).'},422);
  const allowed=['welcome','story','gallery','schedule','location','dresscode','faq','rsvp','gifts','message','hosts','video','program'];const statements=[env.DB.prepare('DELETE FROM event_sections WHERE event_id=?').bind(sectionMatch[1])];
  for(let i=0;i<b.sections.length;i++){const s=b.sections[i] as Record<string,unknown>;if(!s||!allowed.includes(String(s.type))||typeof s.title!=='string'||s.title.length>160)return reply({error:'Uma secção contém dados inválidos.'},422);statements.push(env.DB.prepare('INSERT INTO event_sections(id,event_id,section_type,title,content_json,sort_order,is_enabled) VALUES(?,?,?,?,?,?,?)').bind(uid(),sectionMatch[1],String(s.type),String(s.title),JSON.stringify(s.content||{}),i,s.enabled===false?0:1))}
  await env.DB.batch(statements);return reply({saved:true,count:b.sections.length})
 }
 const guestEvent=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/guests$/);
 if(guestEvent&&req.method==='GET'){const rows=await env.DB.prepare('SELECT g.id,g.full_name,g.phone,g.email,g.plus_one_limit,g.is_vip,r.response,r.plus_ones,r.responded_at,c.checked_in_at FROM guests g LEFT JOIN rsvp_responses r ON r.guest_id=g.id LEFT JOIN checkins c ON c.guest_id=g.id AND c.event_id=g.event_id WHERE g.event_id=? ORDER BY g.full_name').bind(guestEvent[1]).all();return reply(rows.results)}
 if(guestEvent&&req.method==='POST'){
  const b=await body(req);if(!b)return reply({error:'Dados inválidos.'},422);
  const event=await env.DB.prepare('SELECT id FROM events WHERE id=?').bind(guestEvent[1]).first();if(!event)return reply({error:'Evento não encontrado.'},404);
  if(Array.isArray(b.guests)){
   if(b.guests.length<1||b.guests.length>200)return reply({error:'Importe entre 1 e 200 convidados por operação.'},422);
   const created:{id:string;name:string;token:string;raw:Record<string,unknown>}[]=[];
   for(const raw of b.guests){const g=raw as Record<string,unknown>;if(!g||!str(g.name,160))continue;const id=uid(),token=randomToken(24);created.push({id,name:String(g.name),token,raw:g});}
   if(!created.length)return reply({error:'Não foram encontrados nomes válidos.'},422);
   const statements=[];for(const g of created){const raw=g.raw;statements.push(env.DB.prepare('INSERT INTO guests(id,event_id,full_name,phone,email,token_hash,plus_one_limit,is_vip,created_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(g.id,guestEvent[1],g.name,typeof raw.phone==='string'?raw.phone:null,typeof raw.email==='string'?raw.email:null,await digest(g.token),Math.max(0,Math.min(10,Number(raw.plusOneLimit)||0)),raw.vip?1:0,iso()))}
   await env.DB.batch(statements);return reply({created:created.map(g=>({id:g.id,name:g.name,invitationToken:g.token}))},201)
  }
  if(!str(b.name,160))return reply({error:'Nome do convidado obrigatório.'},422);
  const id=uid(),token=randomToken(24);await env.DB.prepare('INSERT INTO guests(id,event_id,full_name,phone,email,token_hash,plus_one_limit,is_vip,created_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(id,guestEvent[1],String(b.name),typeof b.phone==='string'?b.phone:null,typeof b.email==='string'?b.email:null,await digest(token),Math.max(0,Math.min(10,Number(b.plusOneLimit)||0)),b.vip?1:0,iso()).run();return reply({id,invitationToken:token},201)
 }

 const rsvpPublicGet=u.pathname.match(/^\\/api\\/public\\/rsvp\\/([A-Za-z0-9_-]+)$/);
 if(rsvpPublicGet&&req.method==='GET'){const guest=await env.DB.prepare("SELECT g.full_name,g.plus_one_limit,g.is_vip,e.title,e.event_date,e.start_time,e.venue_name,e.city FROM guests g JOIN events e ON e.id=g.event_id WHERE g.token_hash=? AND e.status='published'").bind(await digest(rsvpPublicGet[1])).first();if(!guest)return reply({error:'Convite individual inválido ou ainda não publicado.'},404);return reply({guest})}
 const rsvpMatch=u.pathname.match(/^\/api\/public\/rsvp\/([A-Za-z0-9_-]+)$/);
 if(rsvpMatch&&req.method==='POST'){const b=await body(req);if(!b||!['confirmed','declined'].includes(String(b.response)))return reply({error:'Resposta RSVP inválida.'},422);const guest=await env.DB.prepare('SELECT id,event_id,plus_one_limit FROM guests WHERE token_hash=?').bind(await digest(rsvpMatch[1])).first<{id:string;event_id:string;plus_one_limit:number}>();if(!guest)return reply({error:'Link de convite inválido.'},404);const plus=Math.max(0,Math.min(guest.plus_one_limit,Number(b.plusOnes)||0));await env.DB.prepare('INSERT INTO rsvp_responses(id,event_id,guest_id,response,plus_ones,answers_json,dietary_notes,message,responded_at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(guest_id) DO UPDATE SET response=excluded.response,plus_ones=excluded.plus_ones,answers_json=excluded.answers_json,dietary_notes=excluded.dietary_notes,message=excluded.message,responded_at=excluded.responded_at').bind(uid(),guest.event_id,guest.id,b.response,plus,JSON.stringify(b.answers||{}),typeof b.dietaryNotes==='string'?b.dietaryNotes.slice(0,500):null,typeof b.message==='string'?b.message.slice(0,1000):null,iso()).run();return reply({saved:true,response:b.response,plusOnes:plus})}
 const rsvpStats=u.pathname.match(/^\\/api\\/admin\\/events\\/([a-f0-9-]+)\\/rsvp$/);
 if(rsvpStats&&req.method==='GET'){const rows=await env.DB.prepare('SELECT response,COUNT(*) AS guests,COALESCE(SUM(plus_ones),0) AS plus_ones FROM rsvp_responses WHERE event_id=? GROUP BY response').bind(rsvpStats[1]).all();const pending=await env.DB.prepare('SELECT COUNT(*) AS n FROM guests g LEFT JOIN rsvp_responses r ON r.guest_id=g.id WHERE g.event_id=? AND r.id IS NULL').bind(rsvpStats[1]).first<{n:number}>();return reply({responses:rows.results,pending:pending?.n||0})}
 const checkinMatch=u.pathname.match(/^\/api\/admin\/events\/([a-f0-9-]+)\/checkin$/);
 if(checkinMatch&&req.method==='POST'){const b=await body(req);if(!b||!str(b.guestId,64))return reply({error:'Convidado inválido.'},422);try{await env.DB.prepare('INSERT INTO checkins(id,event_id,guest_id,checked_in_by,checked_in_at) VALUES(?,?,?,?,?)').bind(uid(),checkinMatch[1],b.guestId,user!.id,iso()).run();return reply({checkedIn:true},201)}catch{return reply({error:'Entrada já registada ou convidado sem confirmação/evento inválido.'},409)}}
 return reply({error:'Rota não encontrada.'},404)
}};