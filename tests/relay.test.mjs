import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {createHash,timingSafeEqual} from 'node:crypto';
import wake from '../workers/wake.mjs';
import alice from '../workers/alice.mjs';
if(!crypto.subtle.timingSafeEqual) crypto.subtle.timingSafeEqual=(a,b)=>timingSafeEqual(Buffer.from(a),Buffer.from(b));
const hash=t=>createHash('sha256').update(t).digest('hex');
const router='a'.repeat(64),phone='b'.repeat(64),setup='c'.repeat(32);
function env(){
  const db=new DatabaseSync(':memory:');
  db.exec(readFileSync(new URL('../schema.sql',import.meta.url),'utf8'));
  const DB={prepare(sql){const s=db.prepare(sql);function stmt(args=[]){return {first:async()=>s.get(...args),run:async()=>({meta:s.run(...args)}),bind:(...p)=>stmt(p)}}return stmt()}};
  return {DB,db,ROUTER_HASH:hash(router),PHONE_HASH:hash(phone)};
}
const invoke=(worker,e,path,token,method='POST',data)=>worker.fetch(new Request('https://example.test'+path,{method,headers:{...(token?{authorization:'Bearer '+token}:{}),...(data?{'content-type':'application/x-www-form-urlencoded'}:{})},...(data?{body:new URLSearchParams(data)}:{})}),e);
test('unauthorized and distinct client tokens',async()=>{
  const e=env();
  assert.equal((await invoke(wake,e,'/poll',phone)).status,401);
  assert.equal((await invoke(wake,e,'/wake',router)).status,401);
  assert.equal((await invoke(wake,e,'/wake',phone,'GET')).status,404);
});
test('offline rejects; online queues, delivers, deduplicates and ACKs',async()=>{
  const e=env();
  assert.equal((await invoke(wake,e,'/wake',phone)).status,503);
  assert.equal(await (await invoke(wake,e,'/poll',router)).text(),'IDLE');
  const r=await invoke(wake,e,'/wake',phone); assert.equal(r.status,202);
  const a=await r.json(); assert.equal(a.status,'pending');
  assert.equal((await (await invoke(wake,e,'/wake',phone)).json()).request_id,a.request_id);
  assert.equal(await (await invoke(wake,e,'/poll',router)).text(),'WAKE '+a.request_id);
  assert.equal((await invoke(wake,e,'/ack/'+'c'.repeat(32)+'/sent',router)).status,409);
  assert.equal((await invoke(wake,e,'/ack/'+a.request_id+'/sent',router)).status,200);
  assert.equal((await (await invoke(wake,e,'/status',phone)).json()).status,'sent');
  assert.equal(await (await invoke(wake,e,'/poll',router)).text(),'IDLE');
});
test('expired commands discarded',async()=>{
  const e=env(); await invoke(wake,e,'/poll',router); await invoke(wake,e,'/wake',phone);
  e.db.exec('UPDATE relay SET expires_at=unixepoch()-1');
  assert.equal(await (await invoke(wake,e,'/poll',router)).text(),'IDLE');
  assert.equal((await (await invoke(wake,e,'/status',phone)).json()).status,'expired');
});
test('Alice setup, OAuth token, discovery, wake, rejects off and unlink',async()=>{
  const e=env(); e.db.prepare('INSERT INTO alice_link (id,setup_hash,setup_expires) VALUES(1,?,unixepoch()+3600)').run(hash(setup));
  const result=await invoke(alice,e,'/setup',null,'POST',{code:setup});
  assert.equal(result.status,200); const page=await result.text();
  const secret=page.match(/<code>([0-9a-f]{64})<\/code>/)[1],pair=page.match(/<code>([0-9a-f]{32})<\/code>/)[1];
  assert.equal((await invoke(alice,e,'/setup',null,'POST',{code:setup})).status,403);
  const fields={client_id:'jarvis-alice',redirect_uri:'https://social.yandex.net/broker/redirect',response_type:'code',scope:'jarvis:wake',state:'test-state',pair};
  assert.equal((await invoke(alice,e,'/oauth/authorize',null,'POST',{...fields,redirect_uri:'https://evil.example'})).status,400);
  const auth=await invoke(alice,e,'/oauth/authorize',null,'POST',fields); assert.equal(auth.status,303);
  const code=new URL(auth.headers.get('location')).searchParams.get('code');
  const grant={client_id:'jarvis-alice',client_secret:secret,grant_type:'authorization_code',code};
  const credentials=await (await invoke(alice,e,'/oauth/token',null,'POST',grant)).json();
  assert.equal(credentials.access_token.length,64);
  assert.equal((await invoke(alice,e,'/oauth/token',null,'POST',grant)).status,400);
  const discovered=await (await invoke(alice,e,'/v1.0/user/devices',credentials.access_token,'GET')).json();
  assert.equal(discovered.payload.devices[0].id,'pc');
  await invoke(wake,e,'/poll',router);
  const action=async value=>alice.fetch(new Request('https://example.test/v1.0/user/devices/action',{method:'POST',headers:{authorization:'Bearer '+credentials.access_token,'content-type':'application/json'},body:JSON.stringify({payload:{devices:[{id:'pc',capabilities:[{type:'devices.capabilities.on_off',state:{instance:'on',value}}]}]}})}),e);
  assert.equal((await (await action(false)).json()).payload.devices[0].capabilities[0].state.action_result.status,'ERROR');
  assert.equal((await (await action(true)).json()).payload.devices[0].capabilities[0].state.action_result.status,'DONE');
  assert.match(await (await invoke(wake,e,'/poll',router)).text(),/^WAKE /);
  assert.equal((await invoke(alice,e,'/v1.0/user/unlink',credentials.access_token)).status,200);
  assert.equal((await invoke(alice,e,'/v1.0/user/devices',credentials.access_token,'GET')).status,401);
});
