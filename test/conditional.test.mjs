import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,readFile,rm,stat} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {randomBytes} from "node:crypto";
import {
  initEncrypted,putEncrypted,readEncrypted,batchEncryptedConditional
} from "../src/encrypted.mjs";

async function fixture(run){
  const dir=await mkdtemp(join(tmpdir(),"d0s-conditional-"));
  const db=join(dir,"test.d0s");
  const key=randomBytes(32);
  try{
    await initEncrypted(db,key);
    await putEncrypted(db,key,"showcase/record/1","version:1");
    await run({dir,db,key});
  }finally{key.fill(0);await rm(dir,{recursive:true,force:true});}
}
test("trusted conditional operations see committed state inside exclusive DØS lock",()=>fixture(async({db,key})=>{
  let checked=0;
  const result=await batchEncryptedConditional(db,key,state=>{
    checked++;
    assert.equal(state.get("showcase/record/1"),"version:1");
    return [{op:"put",key:"showcase/record/1",value:"version:2"}];
  });
  assert.equal(checked,1);
  assert.equal(result.sequence,"2");
  assert.equal(await readEncrypted(db,key,"showcase/record/1"),"version:2");
  assert.equal((await readFile(db)).includes(Buffer.from("version:2")),false);
}));
test("failed optimistic check appends nothing and releases disk lock",()=>fixture(async({db,key,dir})=>{
  const before=await readFile(db);
  await assert.rejects(
    batchEncryptedConditional(db,key,state=>{
      if(state.get("showcase/record/1")!=="version:0")
        throw Error("revision_conflict");
      return [{op:"put",key:"showcase/record/1",value:"unsafe"}];
    }),/revision_conflict/
  );
  assert.deepEqual(await readFile(db),before);
  await assert.rejects(stat(db+".lock"),e=>e.code==="ENOENT");
  await batchEncryptedConditional(db,key,()=>[
    {op:"put",key:"showcase/record/2",value:"safe"}
  ]);
  assert.equal(await readEncrypted(db,key,"showcase/record/2"),"safe");
}));
test("callback must synchronously construct a bounded valid transaction",()=>fixture(async({db,key})=>{
  const before=await readFile(db);
  await assert.rejects(batchEncryptedConditional(db,key,async()=>[
    {op:"put",key:"showcase/record/1",value:"invalid async"}
  ]),e=>e.code==="OPS");
  await assert.rejects(batchEncryptedConditional(db,key,()=>[
    {op:"put",key:"showcase/record/1",value:"x"},
    {op:"put",key:"showcase/record/1",value:"duplicate"}
  ]),e=>e.code==="OPS");
  assert.deepEqual(await readFile(db),before);
  assert.equal(await readEncrypted(db,key,"showcase/record/1"),"version:1");
}));
