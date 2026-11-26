import test from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {mkdtemp,readFile,rm,stat,lstat} from "node:fs/promises";
import {renameSync,unlinkSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {initEncrypted,batchEncrypted,batchEncryptedConditional,batchEncryptedAnchored,readEncrypted} from "../src/encrypted.mjs";
import {checkRegular,openCheckedRegular,assertStableFile} from "../src/encrypted-file-io.mjs";

async function fixture(run) {
  const dir=await mkdtemp(join(tmpdir(),"d0s-race-test-"));
  const db=join(dir,"active.d0s"),replacement=join(dir,"replacement.d0s"),key=randomBytes(32);
  try{
    await initEncrypted(db,key);
    await batchEncrypted(db,key,[{op:"put",key:"alpha",value:"ONE"}]);
    await initEncrypted(replacement,key);
    await batchEncrypted(replacement,key,[{op:"put",key:"alpha",value:"TWO"}]);
    await run({dir,db,replacement,key});
  }finally{key.fill(0);await rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:50});}
}
function replacePath(replacement,db){
  try{renameSync(replacement,db);}
  catch(e){
    if(process.platform!=="win32"||!["EEXIST","EPERM","EACCES"].includes(e.code))throw e;
    unlinkSync(db);renameSync(replacement,db);
  }
}
const isRace=e=>e.code==="RACE";

test("openCheckedRegular rejects a stale identity from a same-length renamed database",()=>fixture(async({db,replacement})=>{
  const expected=await checkRegular(db);
  const incoming=await readFile(replacement);
  assert.equal(expected.size,incoming.length);
  replacePath(replacement,db);
  await assert.rejects(openCheckedRegular(db,"r",expected),isRace);
  assert.deepEqual(await readFile(db),incoming);
}));

test("conditional writer never appends to a swapped equal-size encrypted database",()=>fixture(async({db,replacement,key})=>{
  const incoming=await readFile(replacement);
  assert.equal((await stat(db)).size,incoming.length);
  await assert.rejects(
    batchEncryptedConditional(db,key,()=>{
      replacePath(replacement,db);
      return [{op:"put",key:"new",value:"SHOULD_NOT_WRITE"}];
    }),isRace);
  assert.deepEqual(await readFile(db),incoming);
  assert.equal(await readEncrypted(db,key,"alpha"),"TWO");
  await assert.rejects(lstat(db+".lock"),e=>e.code==="ENOENT");
}));

test("stale file descriptor is rejected after path replacement",
  {skip:process.platform==="win32"},
  ()=>fixture(async({db,replacement})=>{
  const {fd,stat:opened}=await openCheckedRegular(db,"r");
  try{
    replacePath(replacement,db);
    await assert.rejects(assertStableFile(db,fd,opened),isRace);
  }finally{await fd.close();}
}));

test("anchored PREPARE detects a path swap before write and retains recovery lock",
  {skip:process.platform==="win32"},
  ()=>fixture(async({db,replacement,key})=>{
    const incoming=await readFile(replacement);
    let prepared=0,committed=0;
    await assert.rejects(batchEncryptedAnchored(db,key,
      ()=>[{op:"put",key:"new",value:"MUST_NOT_APPEND"}],
      {
        async prepare(){
          prepared++;
          replacePath(replacement,db);
        },
        async commit(){committed++;}
      }),isRace);
    assert.equal(prepared,1);
    assert.equal(committed,0);
    assert.deepEqual(await readFile(db),incoming);
    assert.equal((await lstat(db+".lock")).isFile(),true);
  })
);
test("opened reader does not accept an edited database with mismatched file metadata",
  ()=>fixture(async({db})=>{
    const {fd,stat:original}=await openCheckedRegular(db,"r");
    try{
      const {writeFileSync,utimesSync}=await import("node:fs");
      const data=await readFile(db);
      const mutated=Buffer.from(data);
      mutated[0]^=1;
      writeFileSync(db,mutated);
      utimesSync(db,new Date("2002-01-02T00:00:00Z"),new Date("2002-01-02T00:00:00Z"));
      await assert.rejects(assertStableFile(db,fd,original),isRace);
    }finally{await fd.close();}
  })
);

test("non-anchored writer rejects in-place mutation after authenticated replay",
  ()=>fixture(async({db,key})=>{
    const bytes=await readFile(db);
    const altered=Buffer.from(bytes);
    altered[0]^=0x1;
    let changed=false;
    const {writeFileSync,utimesSync}=await import("node:fs");
    await assert.rejects(batchEncryptedConditional(db,key,()=>{
      writeFileSync(db,altered);
      utimesSync(db,new Date("2003-01-02T00:00:00Z"),new Date("2003-01-02T00:00:00Z"));
      changed=true;
      return [{op:"put",key:"new",value:"NEVER"}];
    }),isRace);
    assert.equal(changed,true);
    assert.deepEqual(await readFile(db),altered);
    await assert.rejects(lstat(db+".lock"),e=>e.code==="ENOENT");
  })
);
test("symlink database entry is rejected before authenticated read",
  {skip:process.platform==="win32"},
  ()=>fixture(async({db,dir,key})=>{
    const {symlink}=await import("node:fs/promises");
    const alias=join(dir,"alias.d0s");
    await symlink(db,alias);
    await assert.rejects(readEncrypted(alias,key,"alpha"),e=>e.code==="PATH");
    await assert.rejects(lstat(alias+".lock"),e=>e.code==="ENOENT");
  })
);
