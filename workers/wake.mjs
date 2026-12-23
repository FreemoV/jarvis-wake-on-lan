
const respond = (body, status=200) => new Response(body, {
  status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" }
});
async function auth(req, env) {
  const match = /^Bearer ([0-9a-f]{64})$/.exec(req.headers.get("authorization") || "");
  const hash = env.ROUTER_HASH || "";
  if (!match || !/^[0-9a-f]{64}$/.test(hash)) return false;
  const actual = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(match[1]));
  const expected = Uint8Array.from(hash.match(/../g), s=>parseInt(s,16));
  return crypto.subtle.timingSafeEqual(actual, expected);
}

const json = (body,status=200)=>new Response(JSON.stringify(body),{status,headers:{"content-type":"application/json","cache-control":"no-store","x-content-type-options":"nosniff"}});
async function phone(req,env,path){
  if(!await auth(req,{ROUTER_HASH:env.PHONE_HASH}))return json({status:"unauthorized"},401);
  if(path==="/status"){
    const state=await env.DB.prepare("SELECT last_seen,unixepoch()-last_seen AS seconds_ago,status,request_id,expires_at,ack_at FROM relay WHERE id=1").first();
    if(!state)return json({status:"unavailable"},503);
    return json({...state,online:state.seconds_ago!==null&&state.seconds_ago<=75,status:state.status==="pending"&&state.expires_at<=Math.floor(Date.now()/1000)?"expired":state.status});
  }
  const row=await env.DB.prepare("UPDATE relay SET request_id=lower(hex(randomblob(16))),requested_at=unixepoch(),expires_at=unixepoch()+120,status='pending',ack_at=NULL WHERE id=1 AND last_seen>=unixepoch()-75 AND (status<>'pending' OR expires_at<=unixepoch()) AND (requested_at IS NULL OR requested_at<=unixepoch()-20) RETURNING request_id,status,expires_at").first();
  if(row)return json(row,202);
  const state=await env.DB.prepare("SELECT status,request_id,expires_at,unixepoch()-last_seen AS seconds_ago FROM relay WHERE id=1").first();
  if(!state||state.seconds_ago===null||state.seconds_ago>75)return json({status:"router_offline"},503);
  return json({status:state.status,request_id:state.request_id,expires_at:state.expires_at},state.status==="pending"?202:200);
}

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname;
    if(req.method==="POST"&&(path==="/wake"||path==="/status")){try{return await phone(req,env,path)}catch(e){return json({status:"unavailable"},503)}}
    const ack = /^\/ack\/([a-f0-9]{32})\/(sent|reachable|failed)$/.exec(path);
    if(req.method!=="POST" || (path!=="/poll" && !ack)) return respond("NOT FOUND",404);
    try {
      if(!await auth(req, env)) return respond("UNAUTHORIZED",401);
      if(path==="/poll") {
        const row = await env.DB.prepare(
          "UPDATE relay SET last_seen=unixepoch(), status=CASE WHEN status='pending' AND expires_at<=unixepoch() THEN 'expired' ELSE status END WHERE id=1 RETURNING request_id,status,expires_at"
        ).first();
        if(!row) return respond("UNAVAILABLE",503);
        if(row.status==="pending" && /^[a-f0-9]{32}$/.test(row.request_id||"")) return respond("WAKE "+row.request_id);
        return respond("IDLE");
      }
      const [,id,status]=ack;
      const result = await env.DB.prepare(
        "UPDATE relay SET status=?, ack_at=unixepoch(), last_seen=unixepoch() WHERE id=1 AND request_id=? AND expires_at>unixepoch() AND (status='pending' OR (status='sent' AND ?='reachable'))"
      ).bind(status,id,status).run();
      return result.meta.changes===1?respond("OK"):respond("STALE",409);
    } catch (e) {
      console.error(JSON.stringify({event:"relay_error",route:path==="/poll"?"poll":"ack",type:e instanceof Error?e.name:"unknown"}));
      return respond("UNAVAILABLE",503);
    }
  }
};
