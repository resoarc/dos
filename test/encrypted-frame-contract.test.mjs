import test from "node:test";
import assert from "node:assert/strict";
import {
  createHmac, createDecipheriv, hkdfSync, randomBytes, createHash, timingSafeEqual
} from "node:crypto";
import { mkdtemp, readFile, writeFile, stat, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  initEncrypted, batchEncrypted, verifyEncrypted, snapshotAndHashEncrypted
} from "../src/encrypted.mjs";

// Verify persisted wire bytes with independent crypto primitives, rather than
// importing the frame decoder or constants being refactored.
async function fixture(action) {
  const dir=await mkdtemp(join(tmpdir(),"d0s-frame-contract-"));
  const db=join(dir,"private.d0s");
  const key=randomBytes(32);
  try { await action({dir,db,key}); }
  finally { key.fill(0); await rm(dir,{recursive:true,force:true,maxRetries:4,retryDelay:50}); }
}

test("D0SENC02 encrypted file envelope and frame chain remain byte-compatible",()=>fixture(async({db,key})=>{
  await initEncrypted(db,key);
  const first=[{op:"put",key:"alpha",value:"東京"},{op:"put",key:"beta",value:"value"}];
  const second=[{op:"put",key:"alpha",value:"updated"}];
  await batchEncrypted(db,key,first);
  await batchEncrypted(db,key,second);
  const all=await readFile(db);
  const envelope=all.subarray(0,56);
  assert.equal(envelope.subarray(0,8).toString("ascii"),"D0SENC02");
  const salt=envelope.subarray(8,24);
  const enc=Buffer.from(hkdfSync("sha256",key,salt,Buffer.from("D0S/v2/aes256gcm"),32));
  const head=Buffer.from(hkdfSync("sha256",key,salt,Buffer.from("D0S/v2/header-hmac"),32));
  try {
    assert.equal(timingSafeEqual(createHmac("sha256",head).update(envelope.subarray(0,24)).digest(),
                                 envelope.subarray(24,56)),true);
    const results=[];
    let offset=56,previousTag=Buffer.alloc(16),sequence=0n;
    while(offset<all.length){
      assert.ok(all.length-offset>=44,"complete binary frame header");
      const h=all.subarray(offset,offset+44);
      assert.equal(h.subarray(0,4).toString("ascii"),"ENC2");
      const len=h.readUInt32LE(4);
      assert.ok(len>=4&&len<=256*1024);
      assert.equal(h.readBigUInt64LE(8),++sequence);
      assert.ok(all.length>=offset+44+len);
      const decipher=createDecipheriv("aes-256-gcm",enc,h.subarray(16,28),{authTagLength:16});
      decipher.setAAD(Buffer.concat([envelope,h.subarray(0,28),previousTag]));
      decipher.setAuthTag(h.subarray(28,44));
      const raw=Buffer.concat([decipher.update(all.subarray(offset+44,offset+44+len)),decipher.final()]);
      results.push(JSON.parse(raw.toString("utf8")));
      previousTag=Buffer.from(h.subarray(28,44));
      offset+=44+len;
    }
    assert.equal(offset,all.length);
    assert.deepEqual(results,[first,second]);
    const digest=(await snapshotAndHashEncrypted(db,key)).sha256;
    assert.equal(digest,createHash("sha256").update(all).digest("hex"));
    assert.equal((await verifyEncrypted(db,key)).transactions,"2");
  }finally{enc.fill(0);head.fill(0);}
}));

test("sequence tamper is refused and never silently repaired",()=>fixture(async({db,key})=>{
  await initEncrypted(db,key);
  await batchEncrypted(db,key,[{op:"put",key:"a",value:"b"}]);
  const original=await readFile(db);
  const invalid=Buffer.from(original);
  // Frame sequence starts 8 bytes after frame boundary, after 56-byte header.
  invalid.writeBigUInt64LE(5n,56+8);
  await writeFile(db,invalid);
  await assert.rejects(verifyEncrypted(db,key),error=>error.code==="CORRUPT");
  assert.deepEqual(await readFile(db),invalid);
}));

test("partial ciphertext and authenticated frame header are not truncated by verify",()=>fixture(async({db,key})=>{
  await initEncrypted(db,key);
  await batchEncrypted(db,key,[{op:"put",key:"a",value:"b"}]);
  const original=await readFile(db);
  const partial=Buffer.concat([original.subarray(0,-1)]);
  await writeFile(db,partial);
  await assert.rejects(verifyEncrypted(db,key),error=>error.code==="INCOMPLETE_TAIL");
  assert.deepEqual(await readFile(db),partial);
}));

test("wrong format and header HMAC fail closed and release verification lock",()=>fixture(async({db,key})=>{
  await initEncrypted(db,key);
  await batchEncrypted(db,key,[{op:"put",key:"hello",value:"world"}]);
  const original=await readFile(db);
  const invalidMagic=Buffer.from(original);
  invalidMagic[0]^=0x01;
  await writeFile(db,invalidMagic);
  await assert.rejects(verifyEncrypted(db,key),e=>e.code==="FORMAT");
  await assert.rejects(stat(db+".lock"),e=>e.code==="ENOENT");
  assert.deepEqual(await readFile(db),invalidMagic);
  const invalidHmac=Buffer.from(original);
  invalidHmac[24]^=0x01;
  await writeFile(db,invalidHmac);
  await assert.rejects(verifyEncrypted(db,key),e=>e.code==="AUTH");
  await assert.rejects(stat(db+".lock"),e=>e.code==="ENOENT");
  assert.deepEqual(await readFile(db),invalidHmac);
}));

test("truncated frame header fails closed without mutation or lock leak",()=>fixture(async({db,key})=>{
  await initEncrypted(db,key);
  await batchEncrypted(db,key,[{op:"put",key:"a",value:"b"}]);
  const bytes=await readFile(db);
  const partial=bytes.subarray(0,56+3);
  await writeFile(db,partial);
  await assert.rejects(verifyEncrypted(db,key),e=>e.code==="INCOMPLETE_TAIL");
  assert.deepEqual(await readFile(db),partial);
  await assert.rejects(stat(db+".lock"),e=>e.code==="ENOENT");
}));

test("unknown enrollment marker denies both legacy reads and writes, with no file mutation",()=>fixture(async({db,key})=>{
  await initEncrypted(db,key);
  await batchEncrypted(db,key,[{op:"put",key:"sys/mandatory_anchor_v1",value:"UNKNOWN"}]);
  const before=await readFile(db);
  await assert.rejects(verifyEncrypted(db,key),e=>e.code==="ANCHOR_REQUIRED");
  await assert.rejects(batchEncrypted(db,key,[{op:"put",key:"other",value:"value"}]),e=>e.code==="ANCHOR");
  assert.deepEqual(await readFile(db),before);
  await assert.rejects(stat(db+".lock"),e=>e.code==="ENOENT");
}));
