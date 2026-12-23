
const CLIENT="jarvis-alice", REDIRECT="https://social.yandex.net/broker/redirect", DEVICE="pc", CAP="devices.capabilities.on_off";
const json=(v,s=200)=>new Response(JSON.stringify(v),{status:s,headers:{"content-type":"application/json","cache-control":"no-store","x-content-type-options":"nosniff"}});
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const html=(content,status=200)=>new Response('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Jarvis · Алиса</title><style>body{background:#12101b;color:#f4f1ff;font:16px system-ui;max-width:540px;margin:48px auto;padding:20px}input,button{box-sizing:border-box;font:inherit;width:100%;padding:14px;border:1px solid #625477;border-radius:10px;margin:8px 0;background:#21192f;color:#fff}button{background:#7049ba;font-weight:600}code{display:block;overflow-wrap:anywhere;padding:10px;background:#282135;border-radius:6px}label{color:#c7bae2}a{color:#c6a9ff}</style><main><h1>Jarvis · Алиса</h1>'+content+'</main></html>',{status,headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff","content-security-policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://social.yandex.net; frame-ancestors 'none'"}});
const rand=(n=32)=>Array.from(crypto.getRandomValues(new Uint8Array(n)),x=>x.toString(16).padStart(2,"0")).join("");
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),x=>x.toString(16).padStart(2,"0")).join("");
const requestId=req=>req.headers.get("X-Request-Id")||crypto.randomUUID();
const validRedirect=s=>s===REDIRECT;
function hidden(k,v){return '<input type="hidden" name="'+esc(k)+'" value="'+esc(v)+'">'}
async function fields(req){if(Number(req.headers.get("content-length")||0)>16384)throw Error("too large");const ct=req.headers.get("content-type")||"";if(ct.includes("multipart/form-data"))return req.formData();const raw=await req.text();if(raw.length>16384)throw Error("too large");if(ct.includes("application/json")||raw.trim().startsWith("{")){const obj=JSON.parse(raw);return new URLSearchParams(Object.entries(obj).map(([k,v])=>[k,String(v)]));}return new URLSearchParams(raw);}
async function diag(env,stage,detail=""){await env.DB.prepare("UPDATE alice_diagnostic SET stage=?,detail=?,updated_at=unixepoch() WHERE id=1").bind(stage,detail).run();}
async function sameCode(pair,state){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(pair),{name:"HMAC",hash:"SHA-256"},false,["sign"]);return Array.from(new Uint8Array(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(state))),x=>x.toString(16).padStart(2,"0")).join("");}
async function setup(req,env){
  if(req.method==="GET")return html('<p>Введи одноразовый код настройки, созданный при установке. Он не является ключом компьютера.</p><form method="post"><label>Код настройки</label><input name="code" type="password" required autocomplete="off"><button>Подготовить подключение</button></form>');
  if(req.method!=="POST")return json({error:"method"},405);
  const c=String((await fields(req)).get("code")||"");
  if(!/^[A-Za-z0-9_-]{32}$/.test(c))return html("<p>Неверный код.</p>",403);
  const secret=rand(),pair=rand(16);
  const r=await env.DB.prepare("UPDATE alice_link SET setup_done=1,client_hash=?,pair_hash=?,pair_expires=unixepoch()+86400 WHERE id=1 AND setup_done=0 AND setup_expires>unixepoch() AND setup_hash=? RETURNING id").bind(await hash(secret),await hash(pair),await hash(c)).first();
  if(!r)return html("<p>Код недействителен, просрочен или уже использован.</p>",403);
  return html('<p>Скопируй значения в консоль Яндекс Диалогов. Эта страница показывается один раз. Не публикуй секреты.</p><label>Идентификатор приложения</label><code>'+CLIENT+'</code><label>Секрет приложения</label><code>'+secret+'</code><label>Код привязки аккаунта — введи его позже при подключении</label><code>'+pair+'</code><p>Код привязки действует 24 часа и используется один раз.</p>');
}
function authParameters(p){return p.get("client_id")===CLIENT&&validRedirect(p.get("redirect_uri"))&&p.get("response_type")==="code"&&typeof p.get("state")==="string"&&p.get("state").length>0&&p.get("state").length<=1024;}
async function authorize(req,env,url){
  const p=req.method==="GET"?url.searchParams:req.method==="POST"?await fields(req):null;
  if(!p||!authParameters(p))return html("<p>Недействительный запрос авторизации.</p>",400);
  const form='<form method="post">'+["client_id","redirect_uri","response_type","scope","state"].map(k=>hidden(k,p.get(k)||"")).join("")+'<label>Код привязки Jarvis</label><input name="pair" required autocomplete="off" type="password"><button>Разрешить включение ПК</button></form>';
  if(req.method==="GET")return html("<p>Разреши Алисе отправлять только команду включения компьютера.</p>"+form);
  const pair=String(p.get("pair")||"");if(!/^[a-f0-9]{32}$/.test(pair))return html("<p>Неверный код.</p>"+form,403);
  const code=await sameCode(pair,p.get("state"));
  const r=await env.DB.prepare("UPDATE alice_link SET code_hash=?,code_expires=unixepoch()+300 WHERE id=1 AND setup_done=1 AND pair_hash=? AND pair_expires>unixepoch() AND access_hash IS NULL RETURNING id").bind(await hash(code),await hash(pair)).first();
  if(!r)return html("<p>Код уже использован или неверен.</p>"+form,403);
  await diag(env,"authorize_redirect");
  const dest=new URL(REDIRECT);dest.searchParams.set("code",code);dest.searchParams.set("state",p.get("state"));dest.searchParams.set("client_id",p.get("client_id"));dest.searchParams.set("scope",p.get("scope")||"");
  return new Response(null,{status:303,headers:{location:dest.toString(),"cache-control":"no-store","referrer-policy":"no-referrer"}});
}
async function token(req,env){
  await diag(env,"token_received",req.method);
  if(req.method!=="POST")return json({error:"invalid_request"},400);
  const p=await fields(req);let client=String(p.get("client_id")||""),secret=String(p.get("client_secret")||"");
  const a=req.headers.get("authorization")||"";
  if(a.startsWith("Basic ")){try{const raw=atob(a.slice(6)),i=raw.indexOf(":");client=decodeURIComponent(raw.slice(0,i));secret=decodeURIComponent(raw.slice(i+1));}catch(e){return json({error:"invalid_client"},401)}}
  if(client!==CLIENT||!/^[a-f0-9]{64}$/.test(secret)){await diag(env,"token_invalid_client",client!==CLIENT?"client_id":"secret_format");return json({error:"invalid_client"},401);}
  const clientHash=await hash(secret),grant=p.get("grant_type"),access=rand(),refresh=rand(),accessHash=await hash(access),refreshHash=await hash(refresh);
  const clientRow=await env.DB.prepare("SELECT id FROM alice_link WHERE id=1 AND client_hash=?").bind(clientHash).first();
  if(!clientRow){await diag(env,"token_invalid_client","secret_mismatch");return json({error:"invalid_client"},401);}
  let row;
  if(grant==="authorization_code"){
    const code=String(p.get("code")||"");if(!/^[a-f0-9]{64}$/.test(code)||(p.has("redirect_uri")&&!validRedirect(p.get("redirect_uri"))))return json({error:"invalid_grant"},400);
    row=await env.DB.prepare("UPDATE alice_link SET pair_hash=NULL,pair_expires=NULL,code_hash=NULL,code_expires=NULL,access_hash=?,access_expires=unixepoch()+86400,refresh_hash=?,refresh_expires=unixepoch()+7776000 WHERE id=1 AND client_hash=? AND code_hash=? AND code_expires>unixepoch() RETURNING id").bind(accessHash,refreshHash,clientHash,await hash(code)).first();
  }else if(grant==="refresh_token"){
    const old=String(p.get("refresh_token")||"");if(!/^[a-f0-9]{64}$/.test(old))return json({error:"invalid_grant"},400);
    row=await env.DB.prepare("UPDATE alice_link SET access_hash=?,access_expires=unixepoch()+86400,refresh_hash=?,refresh_expires=unixepoch()+7776000 WHERE id=1 AND client_hash=? AND refresh_hash=? AND refresh_expires>unixepoch() RETURNING id").bind(accessHash,refreshHash,clientHash,await hash(old)).first();
  }else return json({error:"unsupported_grant_type"},400);
  if(!row){await diag(env,"token_invalid_grant");return json({error:"invalid_grant"},400);}
  await diag(env,"token_success");
  return json({access_token:access,token_type:"Bearer",expires_in:86400,refresh_token:refresh});
}
async function access(req,env){
  const m=/^Bearer ([a-f0-9]{64})$/i.exec(req.headers.get("authorization")||"");
  if(!m)return null;const h=await hash(m[1]);
  return await env.DB.prepare("SELECT id,access_hash FROM alice_link WHERE id=1 AND access_hash=? AND access_expires>unixepoch()").bind(h).first();
}
async function wake(env){
  const row=await env.DB.prepare("UPDATE relay SET request_id=lower(hex(randomblob(16))),requested_at=unixepoch(),expires_at=unixepoch()+120,status='pending',ack_at=NULL WHERE id=1 AND last_seen>=unixepoch()-75 AND (status<>'pending' OR expires_at<=unixepoch()) AND (requested_at IS NULL OR requested_at<=unixepoch()-20) RETURNING request_id").first();
  if(row)return true;
  const state=await env.DB.prepare("SELECT status,unixepoch()-last_seen AS age,unixepoch()-requested_at AS request_age,expires_at,unixepoch() AS now FROM relay WHERE id=1").first();
  return !!(state&&state.age!==null&&state.age<=75&&((state.status==="pending"&&state.expires_at>state.now)||(state.request_age!==null&&state.request_age<20&&state.status==="sent")));
}
async function smart(req,env,path){
  const rid=requestId(req);if((path==="/v1.0/"||path==="/v1.0")&&req.method==="HEAD")return new Response(null,{status:200});
  const auth=await access(req,env);if(!auth)return json({request_id:rid,error_code:"INVALID_TOKEN"},401);
  const reply=payload=>json({request_id:rid,payload});
  if(path==="/v1.0/user/devices"&&req.method==="GET")return reply({user_id:"jarvis-owner",devices:[{id:DEVICE,name:"Компьютер",description:"Включение домашнего компьютера Wake-on-LAN",type:"devices.types.switch",capabilities:[{type:CAP,retrievable:false,reportable:false}],properties:[]}]});
  if(path==="/v1.0/user/unlink"&&req.method==="POST"){await env.DB.prepare("UPDATE alice_link SET access_hash=NULL,access_expires=NULL,refresh_hash=NULL,refresh_expires=NULL WHERE id=1 AND access_hash=?").bind(auth.access_hash).run();return json({request_id:rid});}
  if(req.method!=="POST")return json({request_id:rid,error_code:"INVALID_ACTION"},405);
  const body=await req.json(), devices=body.payload?.devices||body.devices;
  if(!Array.isArray(devices)||devices.length>20)return json({request_id:rid,error_code:"INVALID_ACTION"},400);
  if(path==="/v1.0/user/devices/query"){
    const row=await env.DB.prepare("SELECT unixepoch()-last_seen AS age FROM relay WHERE id=1").first();
    return reply({devices:devices.map(d=>d.id!==DEVICE?{id:d.id,error_code:"DEVICE_NOT_FOUND"}:!row||row.age===null||row.age>75?{id:DEVICE,error_code:"DEVICE_UNREACHABLE"}:{id:DEVICE,capabilities:[],properties:[]})});
  }
  if(path==="/v1.0/user/devices/action"){
    const out=[];
    for(const d of devices){
      if(d.id!==DEVICE){out.push({id:d.id,action_result:{status:"ERROR",error_code:"DEVICE_NOT_FOUND"}});continue;}
      const capabilities=[];
      for(const c of (Array.isArray(d.capabilities)?d.capabilities.slice(0,20):[])){
        let result;
        if(c.type!==CAP||c.state?.instance!=="on"||c.state?.value!==true)result={status:"ERROR",error_code:"NOT_SUPPORTED_IN_CURRENT_MODE",error_message:"Доступно только включение ПК."};
        else result=await wake(env)?{status:"DONE"}:{status:"ERROR",error_code:"DEVICE_UNREACHABLE"};
        capabilities.push({type:c.type,state:{instance:c.state?.instance||"on",action_result:result}});
      }
      out.push({id:DEVICE,capabilities});
    }
    return reply({devices:out});
  }
  return json({request_id:rid,error_code:"INVALID_ACTION"},404);
}
export default {async fetch(req,env){
  const url=new URL(req.url),p=url.pathname;
  try{
    if(p==="/setup")return await setup(req,env);
    if(p==="/oauth/authorize")return await authorize(req,env,url);
    if(p==="/oauth/token")return await token(req,env);
    if(p.startsWith("/v1.0"))return await smart(req,env,p);
    return json({error:"not_found"},404);
  }catch(e){if(p==="/oauth/token")try{await diag(env,"token_exception",e instanceof Error?e.name:"unknown")}catch(_){};console.error(JSON.stringify({event:"alice_error",type:e instanceof Error?e.name:"unknown"}));return json({error:"server_error"},500);}
}};
