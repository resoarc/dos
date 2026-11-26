/**
 * DØS official v2 trusted-host API.
 * One scope, one tenant, one external root key; no implicit ambient authority.
 * Atomic revision CAS is enforced while holding the encrypted DB disk lock.
 *
 * A legacy writer that bypasses this API can bypass its revision counter:
 * trusted deployments MUST make this the only write route.
 */
import {isAbsolute,resolve} from "node:path";
import {batchEncryptedConditional,snapshotEncrypted,verifyEncrypted} from "./encrypted.mjs";
const ID=/^[a-z][a-z0-9_-]{0,31}$/;
const ENTRY=/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$/;
const invalid=msg=>{const e=Error("DØS scoped store: "+msg);e.code=msg;throw e;};
function checkConfig({dbPath,rootKey,tenantId,namespace}={}){
 if(typeof dbPath!=="string"||!dbPath.endsWith(".d0s")||
  !isAbsolute(dbPath)||resolve(dbPath)!==dbPath||
  !Buffer.isBuffer(rootKey)||rootKey.length!==32||
  !ID.test(tenantId)||!ID.test(namespace))
  invalid("invalid_config");
}
function operations(ops){
 if(!Array.isArray(ops)||ops.length<1||ops.length>63)invalid("invalid_batch");
 const seen=new Set();
 return ops.map(x=>{
  if(!x||typeof x!=="object"||Array.isArray(x)||
   !["put","delete"].includes(x.op)||!ENTRY.test(x.key)||
   (x.op==="put"&&typeof x.value!=="string")||
   (x.op==="delete"&&Object.hasOwn(x,"value"))||
   Object.keys(x).some(k=>!["op","key","value"].includes(k))||
   seen.has(x.key))invalid("invalid_batch");
  seen.add(x.key);
  return {...x};
 });
}
export function openAtomicD0s({dbPath,rootKey,tenantId,namespace}={}){
 checkConfig({dbPath,rootKey,tenantId,namespace});
 const secret=Buffer.from(rootKey),prefix=tenantId+"/"+namespace+"/";
 const versionKey="sys/revision/"+tenantId+"/"+namespace;
 let closed=false;
 function check(){if(closed)invalid("closed");}
 const stateVersion=map=>{
  const raw=map.get(versionKey);
  if(raw===undefined)return 0;
  if(!/^(?:0|[1-9][0-9]{0,14})$/.test(raw))invalid("corrupt_revision");
  const n=Number(raw);
  if(!Number.isSafeInteger(n))invalid("corrupt_revision");
  return n;
 };
 return Object.freeze({
  async read(key){
   check();if(!ENTRY.test(key))invalid("invalid_key");
   const shot=await snapshotEncrypted(dbPath,secret);
   return Object.freeze({
    revision:stateVersion(shot.data),
    value:shot.data.get(prefix+key)??null
   });
  },
  async transact(expectedRevision,changes){
   check();
   if(!Number.isSafeInteger(expectedRevision)||expectedRevision<0||
      expectedRevision>=Number.MAX_SAFE_INTEGER)invalid("invalid_revision");
   const ops=operations(changes);
   let next;
   const result=await batchEncryptedConditional(dbPath,secret,map=>{
    const revision=stateVersion(map);
    if(revision!==expectedRevision)invalid("revision_conflict");
    const written=ops.map(x=>({...x,key:prefix+x.key}));
    for(const op of written){
     if(op.op==="delete"&&!map.has(op.key))invalid("not_found");
    }
    next=revision+1;
    // Version is committed atomically with every batch and CAS.
    written.push({op:"put",key:versionKey,value:String(next)});
    return written;
   });
   return Object.freeze({revision:next,sequence:result.sequence,
    changed:ops.length});
  },
  async snapshot({limit=64}={}){
   check();
   if(!Number.isInteger(limit)||limit<1||limit>1000)invalid("invalid_limit");
   const shot=await snapshotEncrypted(dbPath,secret);
   const rows=[];
   for(const [key,value] of shot.data){
    if(key.startsWith(prefix)){
     if(rows.length>=limit)invalid("snapshot_limit");
     rows.push(Object.freeze({key:key.slice(prefix.length),value}));
    }
   }
   rows.sort((a,b)=>a.key.localeCompare(b.key));
   return Object.freeze({revision:stateVersion(shot.data),
    records:Object.freeze(rows)});
  },
  async verify(){
   check();
   const report=await verifyEncrypted(dbPath,secret);
   return Object.freeze({format:report.format,authenticated:report.authenticated,
    transactions:report.transactions,keys:report.keys});
  },
  close(){
   if(!closed){closed=true;secret.fill(0);}
  }
 });
}
