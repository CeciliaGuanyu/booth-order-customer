const enc = new TextEncoder();
const hex = b => Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g)||[],x=>parseInt(x,16));
const index = async id => hex(await crypto.subtle.digest('SHA-256',enc.encode(id.trim())));
async function key(id,marker,salt){
 const base=await crypto.subtle.importKey('raw',enc.encode(JSON.stringify([id.trim(),marker.trim()])), 'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
export async function makePackage(orders,notices,updated){
 const records=[]; let skipped=0;
 for(const o of orders){
  if(!o.marker?.trim()){skipped++;continue;}
  const paid=String(o.payment??'').trim()==='已付款';
  const payload={nickname:o.nick??'',paid};
  if(paid&&/^\d{6}$/.test(o.code))payload.code=o.code;
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),orderIndex=await index(o.id);
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(orderIndex)},await key(o.id,o.marker,salt),enc.encode(JSON.stringify(payload)));
  records.push({orderIndex,salt:hex(salt),iv:hex(iv),ciphertext:hex(ciphertext)});
 }
 return {schemaVersion:2,version:Date.now(),updated,publishedAt:new Date().toISOString(),notices,orders:records,skipped};
}
export function validatePackage(p){
 if(p?.schemaVersion!==2||!Number.isSafeInteger(p.version)||!Array.isArray(p.orders)||!Array.isArray(p.notices)||p.orders.length>20000||p.notices.length>100)throw Error('请下载新版订单数据包（含付款验证）');
 const seen=new Set();for(const r of p.orders){if(!/^[a-f0-9]{64}$/.test(r.orderIndex)||!/^[a-f0-9]{32}$/.test(r.salt)||!/^[a-f0-9]{24}$/.test(r.iv)||!/^(?:[a-f0-9]{2}){16,4096}$/.test(r.ciphertext)||seen.has(r.orderIndex))throw Error('订单记录格式错误');seen.add(r.orderIndex);}
 return p;
}
export async function lookup(p,id,marker){
 validatePackage(p);
 if(!id.trim()||!marker.trim())throw Error('请输入订单号和隐私标记');
 const i=await index(id),r=p.orders.find(x=>x.orderIndex===i);
 if(!r)throw Error('订单号或隐私标记有误，或订单尚未开放');
 let result;
 try{result=JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unhex(r.iv),additionalData:enc.encode(i)},await key(id,marker,unhex(r.salt)),unhex(r.ciphertext))));}catch{throw Error('订单号或隐私标记有误，或订单尚未开放');}
 if(result.paid!==true)throw Error('订单未付款，请完成付款并等待摊主更新数据后重新查询。');
 if(!/^\d{6}$/.test(result.code))throw Error('取件码尚未生成，请联系摊主。');
 return result;
}
