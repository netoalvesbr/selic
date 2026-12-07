import http from 'node:http';
import crypto from 'node:crypto';
import pg from 'pg';

const origin = 'https://recepcao-isadora-7-anos.onrender.com';
const pin = process.env.ADMIN_CODE;
const url = process.env.DATABASE_URL;
if (!pin || !url) throw Error('ADMIN_CODE and DATABASE_URL are required');
const pool = new pg.Pool({connectionString:url,max:4});
const port = Number(process.env.PORT || 10000);
const blocked = new Map();
const defaults = {checked:[],extra:[],deleted:[],removed:false};

function answer(res,status,payload){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Access-Control-Allow-Origin':origin,'Access-Control-Allow-Headers':'Content-Type, X-Event-Code','Access-Control-Allow-Methods':'GET, POST, OPTIONS','Vary':'Origin'});res.end(JSON.stringify(payload))}
async function authorized(req){
  const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',')[0];
  const now=Date.now(),entry=blocked.get(ip)||{start:now,count:0};
  if(now-entry.start>60000){entry.start=now;entry.count=0}
  if(entry.count>=20)return null;
  const hash=crypto.createHash('sha256').update(String(req.headers['x-event-code']||'')).digest('hex');
  const actual=Buffer.from(hash,'hex');
  const expected=Buffer.from(crypto.createHash('sha256').update(pin).digest());
  let actor=null;
  if(crypto.timingSafeEqual(actual,expected))actor={id:0,name:'Francisco Neto',admin:true};
  else{const {rows}=await pool.query('SELECT id,name FROM reception_operators WHERE code_hash=$1',[hash]);if(rows.length)actor={...rows[0],admin:false}}
  if(!actor)entry.count++;
  blocked.set(ip,entry);
  return actor;
}
async function body(req){let data='';for await(const chunk of req){data+=chunk;if(data.length>200000)throw Error('Dados grandes demais')}return JSON.parse(data)}
function validateGroups(groups){
  if(!groups||typeof groups!=='object'||Array.isArray(groups))throw Error('Lista inválida');
  const result={};
  for(const [key,value] of Object.entries(groups)){
    const id=Number(key);if(!Number.isInteger(id)||id<1||id>55||!value||typeof value!=='object')continue;
    const checked=Array.isArray(value.checked)?value.checked.slice(0,100).map(Boolean):[];
    const extra=Array.isArray(value.extra)?value.extra.slice(0,30).filter(v=>typeof v==='string'&&v.trim().length<=100).map(v=>v.trim()):[];
    const deleted=Array.isArray(value.deleted)?value.deleted.slice(0,100).map(Boolean):[];
    result[id]={checked,extra,deleted,removed:!!value.removed};
  }
  return result;
}
function apply(groups,op){
  const id=Number(op.id);if(!Number.isInteger(id)||id<1||id>55)throw Error('Grupo inválido');
  const g=groups[id] ||= structuredClone(defaults);
  if(op.field==='extraAdd'){
    if(typeof op.value!=='string'||!op.value.trim()||op.value.trim().length>100||g.extra.length>=30)throw Error('Acompanhante inválido');
    g.extra.push(op.value.trim());g.checked.push(false);return;
  }
  if(op.field==='removed'){if(typeof op.value!=='boolean')throw Error('Valor inválido');g.removed=op.value;return}
  if(!['checked','deleted'].includes(op.field)||!Number.isInteger(op.index)||op.index<0||op.index>99||typeof op.value!=='boolean')throw Error('Ação inválida');
  g[op.field][op.index]=op.value;
}
async function main(req,res){
  if(req.method==='OPTIONS')return answer(res,204,{});
  if(req.url==='/health')return answer(res,200,{ok:true});
  const actor=await authorized(req);
  if(!actor)return answer(res,401,{error:'Código individual incorreto'});
  const latest=async()=>{const {rows}=await pool.query('SELECT actor,action,created_at AS at FROM reception_audit ORDER BY id DESC LIMIT 1');return rows[0]||null};
  if(req.method==='GET'&&req.url==='/operators'){
    if(!actor.admin)return answer(res,403,{error:'Acesso restrito ao organizador'});
    const {rows}=await pool.query('SELECT id,name,created_at FROM reception_operators ORDER BY id');
    return answer(res,200,{operators:rows});
  }
  if(req.method==='POST'&&req.url==='/operators'){
    if(!actor.admin)return answer(res,403,{error:'Acesso restrito ao organizador'});
    const payload=await body(req),name=String(payload.name||'').trim();
    if(name.length<2||name.length>80)throw Error('Informe o nome completo da pessoa');
    const accessCode=crypto.randomBytes(9).toString('base64url');
    const codeHash=crypto.createHash('sha256').update(accessCode).digest('hex');
    const {rows}=await pool.query('INSERT INTO reception_operators(name,code_hash) VALUES($1,$2) RETURNING id,name',[name,codeHash]);
    return answer(res,201,{operator:rows[0],accessCode});
  }
  if(req.method==='GET'&&req.url==='/state'){
    const {rows}=await pool.query('SELECT groups, version FROM reception_state WHERE id=1');
    return answer(res,200,rows[0]?{initialized:true,...rows[0],actor,lastAction:await latest()}:{initialized:false,actor,lastAction:null});
  }
  if(req.method==='POST'&&req.url==='/initialize'){
    if(!actor.admin)return answer(res,403,{error:'Somente o organizador pode ativar a lista'});
    const payload=await body(req),groups=validateGroups(payload.groups);
    const total=Object.values(groups).reduce((n,g)=>n+g.checked.length,0);
    if(Object.keys(groups).length!==55||total<132||total>200)throw Error('Lista incompleta');
    const inserted=await pool.query('INSERT INTO reception_state(id,groups,version) VALUES(1,$1,1) ON CONFLICT (id) DO NOTHING RETURNING id',[JSON.stringify(groups)]);
    if(inserted.rowCount)await pool.query('INSERT INTO reception_audit(actor,action) VALUES($1,$2)',[actor.name,'Ativou a lista compartilhada']);
    const {rows}=await pool.query('SELECT groups, version FROM reception_state WHERE id=1');
    return answer(res,200,{initialized:true,...rows[0],actor,lastAction:await latest()});
  }
  if(req.method==='POST'&&req.url==='/patch'){
    const payload=await body(req);
    if(!Array.isArray(payload.ops)||payload.ops.length<1||payload.ops.length>100)throw Error('Ações inválidas');
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      const {rows}=await client.query('SELECT groups,version FROM reception_state WHERE id=1 FOR UPDATE');
      if(!rows.length){await client.query('ROLLBACK');return answer(res,409,{error:'Ative a lista no aparelho principal'})}
      const groups=rows[0].groups;
      for(const op of payload.ops)apply(groups,op);
      const result=await client.query('UPDATE reception_state SET groups=$1,version=version+1 WHERE id=1 RETURNING groups,version',[JSON.stringify(groups)]);
      const summary=String(payload.action||'Atualizou presenças').slice(0,150);
      await client.query('INSERT INTO reception_audit(actor,action) VALUES($1,$2)',[actor.name,summary]);
      await client.query('COMMIT');
      return answer(res,200,{initialized:true,...result.rows[0],actor,lastAction:await latest()});
    }catch(e){await client.query('ROLLBACK');throw e}finally{client.release()}
  }
  answer(res,404,{error:'Não encontrado'});
}
await pool.query('CREATE TABLE IF NOT EXISTS reception_state (id integer primary key, groups jsonb not null, version bigint not null)');
await pool.query('CREATE TABLE IF NOT EXISTS reception_operators (id bigserial primary key, name text not null, code_hash text not null unique, created_at timestamptz not null default now())');
await pool.query('CREATE TABLE IF NOT EXISTS reception_audit (id bigserial primary key, actor text not null, action text not null, created_at timestamptz not null default now())');
http.createServer((req,res)=>{main(req,res).catch(e=>{console.error('Request failed:',e.message);if(!res.headersSent)answer(res,400,{error:e.message})})}).listen(port,'0.0.0.0',()=>console.log('Check-in sync ready'));
