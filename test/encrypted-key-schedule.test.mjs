import test from "node:test";
import assert from "node:assert/strict";
import {hkdfSync,createHmac} from "node:crypto";
import * as publicApi from "../src/encrypted.mjs";
import {derive,headerSignature} from "../src/encrypted-key-schedule.mjs";

test("encrypted DØS public facade remains exactly the existing 14-name API",()=>{
 assert.deepEqual(Object.keys(publicApi).sort(),[
  "EncryptedD0SError","batchEncrypted","batchEncryptedAnchored",
  "batchEncryptedConditional","deleteEncrypted","initEncrypted",
  "listEncrypted","putEncrypted","readEncrypted",
  "snapshotAndHashEncrypted","snapshotEncrypted",
  "snapshotEncryptedRecords","verifyEncrypted",
  "verifyEncryptedAgainstAnchor"
 ].sort());
});

test("D0SENC02 independent HKDF labels and header HMAC match the pre-refactor contract",()=>{
 const root=Buffer.alloc(32,0x37),salt=Buffer.alloc(16,0x55);
 const prefix=Buffer.concat([Buffer.from("D0SENC02","ascii"),salt]);
 const keys=derive(root,salt);
 try{
  assert.deepEqual(keys.encryption,Buffer.from(hkdfSync("sha256",root,salt,Buffer.from("D0S/v2/aes256gcm"),32)));
  assert.deepEqual(keys.header,Buffer.from(hkdfSync("sha256",root,salt,Buffer.from("D0S/v2/header-hmac"),32)));
  assert.deepEqual(headerSignature(keys.header,prefix),
   createHmac("sha256",keys.header).update(prefix).digest());
 }finally{root.fill(0);keys.encryption.fill(0);keys.header.fill(0);}
});

test("key schedule uses the same strict 32-byte root key exception",()=>{
 assert.throws(()=>derive(Buffer.alloc(31),Buffer.alloc(16)),
  e=>e instanceof publicApi.EncryptedD0SError && e.code==="KEY");
});
