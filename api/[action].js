import {neon} from '@neondatabase/serverless';
import crypto from 'node:crypto';
const sql=neon(process.env.DATABASE_URL||'postgres://invalid');
const NM=/^[A-Za-z0-9_.-]{3,16}$/,K=['bal','wag','rb','vc','dep','ws','cl','cur','lite','vol','fav'],EVK=['deposit','withdraw','rakeback','drop','convert'];
const pb=(p,s)=>new Promise((ok,no)=>crypto.pbkdf2(p,Buffer.from(s,'hex'),150000,32,'sha256',(e,k)=>e?no(e):ok(k.toString('hex'))));
const eq=(a,b)=>{const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&crypto.timingSafeEqual(x,y)};
let ready;
const init=()=>ready||(ready=(async()=>{
  await sql`create table if not exists users(name text primary key,salt text not null,h text not null,admin boolean not null default false,state jsonb not null default '{}',adj numeric not null default 0)`;
  await sql`create unique index if not exists users_lname on users(lower(name))`;
  await sql`create table if not exists sess(t text primary key,name text not null,ts timestamptz not null default now())`;
  await sql`create table if not exists ledger(id bigserial primary key,ts timestamptz not null default now(),name text not null,kind text not null,amt numeric not null,note text)`;
  const pw=process.env.ADMIN_PASSWORD;
  if(pw){const n=process.env.ADMIN_USER||'vbsv',s=crypto.randomBytes(16).toString('hex'),h=await pb(pw,s);
    await sql`insert into users(name,salt,h,admin) select ${n}::text,${s}::text,${h}::text,true where not exists(select 1 from users)`}
})().catch(e=>{ready=null;throw e}));
const take=async n=>{const r=await sql`update users u set adj=0 from (select adj from users where name=${n}) o where u.name=${n} returning o.adj`;return Number(r[0]?.adj||0)};
const view=async(n,t)=>{const r=(await sql`select name,admin,state from users where name=${n}`)[0];return{name:r.name,admin:r.admin,state:r.state,adj:await take(n),...(t?{t}:{})}};
const mk=async n=>{const t=crypto.randomBytes(24).toString('hex');await sql`insert into sess(t,name) values(${t},${n})`;return t};
const led=(n,k,a,note)=>sql`insert into ledger(name,kind,amt,note) values(${n},${k},${a},${note||null})`;
export default async function handler(req,res){
  const out=(c,o)=>res.status(c).json(o);
  if(req.method!=='POST')return out(405,{err:'Metoda niedozwolona.'});
  try{await init()}catch(e){console.error(e);return out(500,{err:'Błąd bazy danych – sprawdź DATABASE_URL w ustawieniach Vercel.'})}
  try{
    const p=String(req.query.action||''),d=req.body&&typeof req.body==='object'?req.body:{},g=k=>String(d[k]??''),t=String(req.headers['x-t']||'');
    if(p==='register'){const n=g('name'),pw=g('pw');
      if(!NM.test(n))return out(400,{err:'Nick: 3-16 znaków (litery, cyfry, _ . -).'});
      if(pw.length<6)return out(400,{err:'Hasło musi mieć min. 6 znaków.'});
      if((await sql`select 1 from users where lower(name)=lower(${n})`).length)return out(400,{err:'Ten nick jest zajęty.'});
      const s=crypto.randomBytes(16).toString('hex');
      try{await sql`insert into users(name,salt,h,admin) values(${n},${s},${await pb(pw,s)},(select count(*)=0 from users))`}catch(e){return out(400,{err:'Ten nick jest zajęty.'})}
      return out(200,await view(n,await mk(n)))}
    if(p==='login'){const r=(await sql`select * from users where lower(name)=lower(${g('name')})`)[0];
      if(!r||!eq(r.h,await pb(g('pw'),r.salt)))return out(401,{err:'Nieprawidłowy nick lub hasło.'});
      return out(200,await view(r.name,await mk(r.name)))}
    const u=t?(await sql`select u.* from sess s join users u on u.name=s.name where s.t=${t} and s.ts>now()-interval '30 days'`)[0]:null;
    if(!u)return out(401,{err:'Sesja wygasła – zaloguj się ponownie.'});
    const n=u.name;
    if(p==='me')return out(200,await view(n));
    if(p==='logout'){await sql`delete from sess where t=${t}`;return out(200,{ok:1})}
    if(p==='save'){const s={};for(const k of K){const v=(d.state||{})[k];if(typeof v==='number'&&isFinite(v))s[k]=k==='bal'?Math.max(0,v):v;else if(typeof v==='boolean')s[k]=v;else if(typeof v==='string'&&v.length<80)s[k]=v}
      await sql`update users set state=${JSON.stringify(s)}::jsonb where name=${n}`;return out(200,{ok:1,adj:await take(n)})}
    if(p==='ev'){const a=Number(d.amt);if(!EVK.includes(d.kind)||!isFinite(a)||Math.abs(a)>1e9)return out(400,{err:'Błędne dane.'});await led(n,d.kind,a);return out(200,{ok:1})}
    if(p==='hist')return out(200,{hist:await sql`select kind,amt,ts from ledger where name=${n} order by id desc limit 60`});
    if(p==='settings'){if(!eq(u.h,await pb(g('pw'),u.salt)))return out(400,{err:'Obecne hasło jest nieprawidłowe.'});
      const nn=g('name')||n,np=g('npw');
      if(!NM.test(nn))return out(400,{err:'Nick: 3-16 znaków (litery, cyfry, _ . -).'});
      if(nn.toLowerCase()!==n.toLowerCase()&&(await sql`select 1 from users where lower(name)=lower(${nn})`).length)return out(400,{err:'Ten nick jest zajęty.'});
      if(np){if(np.length<6)return out(400,{err:'Nowe hasło musi mieć min. 6 znaków.'});const s=crypto.randomBytes(16).toString('hex');await sql`update users set salt=${s},h=${await pb(np,s)} where name=${n}`}
      if(nn!==n){await sql`update users set name=${nn} where name=${n}`;await sql`update sess set name=${nn} where name=${n}`;await sql`update ledger set name=${nn} where name=${n}`}
      return out(200,{name:nn})}
    if(!u.admin)return out(403,{err:'Brak uprawnień.'});
    if(p==='admin'){const k=(await sql`select count(*)::int c,coalesce(sum((state->>'bal')::numeric),0) b,coalesce(sum((state->>'wag')::numeric),0) w from users`)[0],cr=(await sql`select coalesce(sum(amt),0) c from ledger where kind='admin_credit'`)[0].c;
      return out(200,{k:{users:k.c,bal:Number(k.b),wag:Number(k.w),credit:Number(cr)},
        users:(await sql`select name,admin,state->>'bal' as bal from users order by lower(name) limit 300`).map(x=>({name:x.name,admin:x.admin,bal:Number(x.bal||0)})),
        log:(await sql`select ts,name,kind,amt,note from ledger order by id desc limit 30`).map(x=>({...x,amt:Number(x.amt)}))})}
    if(p==='acredit'){const a=Number(d.amt);if(!isFinite(a)||a===0||Math.abs(a)>1e9)return out(400,{err:'Błędna kwota.'});
      const r=await sql`update users set adj=adj+${a} where lower(name)=lower(${g('name')}) returning name`;
      if(!r.length)return out(404,{err:'Nie ma takiego użytkownika.'});await led(r[0].name,'admin_credit',a,'przez '+n);return out(200,{ok:1})}
    if(p==='adel'){const r=(await sql`select name,admin from users where lower(name)=lower(${g('name')})`)[0];
      if(!r)return out(404,{err:'Nie ma takiego użytkownika.'});if(r.admin)return out(400,{err:'Nie można usunąć admina.'});
      await sql`delete from users where name=${r.name}`;await sql`delete from sess where name=${r.name}`;return out(200,{ok:1})}
    return out(404,{err:'Nieznana akcja.'});
  }catch(e){console.error(e);return out(500,{err:'Błąd serwera.'})}
}
