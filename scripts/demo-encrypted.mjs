/**
 * Ephemeral encrypted DØS demonstration; never leaves key or data on disk.
 */
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {randomBytes} from "node:crypto";
import {initEncrypted} from "../src/encrypted.mjs";
import {openAtomicD0s} from "../src/store.mjs";
const path=await mkdtemp(join(tmpdir(),"d0s-demo-"));
const key=randomBytes(32);
let store;
try{
 const db=join(path,"demo.d0s");
 await initEncrypted(db,key);
 store=openAtomicD0s({dbPath:db,rootKey:key,
  tenantId:"example",namespace:"tasks"});
 await store.transact(0,[
  {op:"put",key:"first",value:"Encrypted demo entry"},
  {op:"put",key:"second",value:"Atomic batch entry"}
 ]);
 console.log(JSON.stringify(await store.snapshot(),null,2));
 console.log("PASS encrypted ephemeral DØS demo");
}finally{
 store?.close();key.fill(0);
 await rm(path,{recursive:true,force:true});
}
