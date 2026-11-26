import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import {
  initEncrypted, batchEncrypted, readEncrypted, snapshotEncryptedRecords
} from "../src/encrypted.mjs";

async function fixture(fn) {
  const dir = await mkdtemp(join(tmpdir(), "d0s-snapshot-"));
  const path = join(dir, "test.d0s");
  const key = randomBytes(32);
  try {
    await initEncrypted(path, key);
    await fn({path,key});
  } finally {
    key.fill(0);
    await rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:80});
  }
}

test("encrypted namespace snapshots only return matching records in ID order", () =>
  fixture(async({path,key}) => {
    await batchEncrypted(path,key,[
      {op:"put",key:"team/record/3",value:'{"values":["C",30]}'},
      {op:"put",key:"team/record/1",value:'{"values":["A",10]}'},
      {op:"put",key:"secret/record/1",value:'{"values":["secret",99]}'},
      {op:"put",key:"team/metadata",value:'{"admin":"never-visible"}'},
    ]);
    const result=await snapshotEncryptedRecords(path,key,"team");
    assert.deepEqual(result,[{id:1,value:'{"values":["A",10]}'},{id:3,value:'{"values":["C",30]}'}]);
    assert.equal(await readEncrypted(path,key,"secret/record/1"),'{"values":["secret",99]}');
    const bytes=await readFile(path);
    assert.equal(bytes.subarray(0,8).toString("ascii"),"D0SENC02");
    assert.ok(!bytes.includes(Buffer.from("never-visible")));
    assert.ok(!bytes.includes(Buffer.from("team/record/1")));
  })
);
test("snapshot rejects unauthorized namespaces and over-limit results", () =>
  fixture(async({path,key}) => {
    await batchEncrypted(path,key,[
      {op:"put",key:"team/record/1",value:"one"},
      {op:"put",key:"team/record/2",value:"two"}
    ]);
    await assert.rejects(snapshotEncryptedRecords(path,key,"../secret"),e=>e.code==="NAMESPACE");
    await assert.rejects(snapshotEncryptedRecords(path,key,"team",{limit:0}),e=>e.code==="LIMIT");
    await assert.rejects(snapshotEncryptedRecords(path,key,"team",{limit:1}),e=>e.code==="LIMIT");
    await assert.rejects(snapshotEncryptedRecords(path,randomBytes(32),"team"),e=>e.code==="AUTH");
  })
);
test("malformed record identifiers fail closed rather than being silently ignored", () =>
  fixture(async({path,key}) => {
    await batchEncrypted(path,key,[
      {op:"put",key:"team/record/01",value:"bad"}
    ]);
    await assert.rejects(snapshotEncryptedRecords(path,key,"team"),e=>e.code==="KEY");
  })
);
