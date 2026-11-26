/**
 * Atomic D0SENC02 write transactions. This module retains the same
 * exclusive-file-lock, durable-sync, independent-HMAC prepare/commit and
 * manual-recovery behavior as before the module split.
 *
 * Do not extract or reorder the anchored prepare/write/sync/commit sequence.
 */
import {randomBytes,createCipheriv,createHash} from "node:crypto";
import {MAX_FILE,writeFully,acquire,release,openCheckedRegular,assertStableFile} from "./encrypted-file-io.mjs";
import {derive} from "./encrypted-key-schedule.mjs";
import {checkPath,checkKey,normalize,fail} from "./encrypted-validation.mjs";
import {loadUnlocked} from "./encrypted-read-engine.mjs";
import {FRAME_MAGIC,MAX_FRAME,MAX_KEYS} from "./encrypted-format.mjs";

async function batchEncryptedImpl(path, rootKey, ops, anchor=null) {
  checkPath(path); checkKey(rootKey);
  // Trusted local-only synchronous builder runs while the file lock is held.
  // This enables read/compare/write with no TOCTOU window between calls.
  const validatedBeforeLock = typeof ops === "function" ? null : normalize(ops);
  const lock = await acquire(path);
  let startedWrite = false, durable = false;
  let prepared = false, finished = false;
  try {
    const state = await loadUnlocked(path, rootKey);
    // A marker stored in authenticated DØS data makes direct/legacy writes
    // fail closed once this DB has been enrolled under a signed anchor.
    if(state.data.has("sys/mandatory_anchor_v1")){
      if(state.data.get("sys/mandatory_anchor_v1")!=="D0S_TX_ANCHOR_V1")
        fail("ANCHOR","Unknown protected database marker");
      if(!anchor)
        fail("ANCHOR_REQUIRED","Protected database must use an anchored transaction");
    }
    if(anchor&&(typeof anchor.prepare!=="function"||
       typeof anchor.commit!=="function"))
      fail("ANCHOR","Trusted prepare/commit authority required");
    const validated = validatedBeforeLock ?? normalize(ops(new Map(state.data)));
    if(state.data.has("sys/mandatory_anchor_v1")&&
       validated.some(x=>x.key==="sys/mandatory_anchor_v1"))
      fail("ANCHOR","Cannot modify immutable anchor enrollment marker");
    const data = new Map(state.data);
    for (const op of validated) {
      if (op.op === "put") data.set(op.key, op.value);
      else if (!data.delete(op.key)) fail("NOT_FOUND", "Missing key: " + op.key);
      if (data.size > MAX_KEYS) fail("SIZE", "Too many stored keys");
    }
    const plaintext = Buffer.from(JSON.stringify(validated), "utf8");
    if (plaintext.length < 4 || plaintext.length > MAX_FRAME)
      fail("SIZE", "Encrypted transaction too large");
    const frameHeaderPrefix = Buffer.alloc(28);
    FRAME_MAGIC.copy(frameHeaderPrefix, 0);
    frameHeaderPrefix.writeUInt32LE(plaintext.length, 4);
    frameHeaderPrefix.writeBigUInt64LE(state.sequence + 1n, 8);
    randomBytes(12).copy(frameHeaderPrefix, 16);
    const { encryption, header: headerKey } = derive(rootKey, state.header.subarray(8, 24));
    try {
      const cipher = createCipheriv("aes-256-gcm", encryption, frameHeaderPrefix.subarray(16, 28), { authTagLength: 16 });
      cipher.setAAD(Buffer.concat([state.header, frameHeaderPrefix, state.lastTag]));
      const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const frame = Buffer.concat([frameHeaderPrefix, cipher.getAuthTag(), encrypted]);
      if (state.bytes + frame.length > MAX_FILE) fail("SIZE", "Encrypted DB exceeds 64MiB");
      const { fd, stat: opened } = await openCheckedRegular(path, "r+", state.sourceStat);
      try {
        if(opened.size !== state.bytes) fail("RACE", "Database grew during transaction");
        if(anchor){
          // The expected post-transaction file hash is computed from the
          // encrypted bytes BEFORE append. The independent root HMAC signer
          // can thus authenticate the exact expected result while the DØS
          // file lock is held, prior to a single disk modification.
          const existing=Buffer.alloc(state.bytes);
          let read=0;
          while(read<existing.length){
            const got=await fd.read(existing,read,existing.length-read,read);
            if(!got.bytesRead)fail("RACE","Database changed before anchored write");
            read+=got.bytesRead;
          }
          const stable=await assertStableFile(path,fd,opened);
          if(stable.size!==state.bytes||stable.ino!==opened.ino||
             stable.dev!==opened.dev||stable.mtimeMs!==opened.mtimeMs)
            fail("RACE","Database modified while computing anchor");
          const transaction=Object.freeze({
            before:Object.freeze({sequence:state.sequence.toString(),
              sha256:createHash("sha256").update(existing).digest("hex")}),
            after:Object.freeze({sequence:(state.sequence+1n).toString(),
              sha256:createHash("sha256").update(existing).update(frame).digest("hex")})
          });
          existing.fill(0);
          // Even a partially failed PREPARE needs manual investigation:
          // retain .lock rather than allowing another mutation to start.
          prepared=true;
          await anchor.prepare(transaction);
          // The signer is outside the DØS lock protocol; re-check the path
          // after its asynchronous PREPARE before modifying any bytes.
          await assertStableFile(path,fd,opened);
          startedWrite = true;
          await writeFully(fd, frame, state.bytes);
          await fd.sync();
          durable = true;
          await anchor.commit(transaction);
          finished=true;
        }else{
          // Also protect legacy/non-anchored writes from equal-sized path
          // replacements between authenticated replay and append.
          await assertStableFile(path,fd,opened);
          startedWrite = true;
          await writeFully(fd, frame, state.bytes);
          await fd.sync();
          durable = true;
        }
      } finally { await fd.close(); }
      return { sequence: (state.sequence + 1n).toString(), keys: data.size };
    } finally { encryption.fill(0); headerKey.fill(0); plaintext.fill(0); }
  } finally { await release(path, lock, (startedWrite && !durable)||(prepared&&!finished)); }
}
/** Read/update/append protected transaction, with independently durable
 * prewrite+commit receipts. Only use an anchor owned by a trusted root writer.
 */
export function batchEncryptedAnchored(path,rootKey,build,anchor){
  if(typeof build!=="function"||!anchor||
     typeof anchor.prepare!=="function"||
     typeof anchor.commit!=="function")
    fail("ANCHOR","Anchored transaction requires trusted callback authority");
  return batchEncryptedImpl(path,rootKey,build,anchor);
}
export const batchEncrypted = (path, rootKey, ops) =>
  batchEncryptedImpl(path, rootKey, ops);
export function batchEncryptedConditional(path, rootKey, build) {
  if (typeof build !== "function") fail("OPS", "Expected trusted synchronous transaction builder");
  return batchEncryptedImpl(path, rootKey, build);
}
export const putEncrypted = (path, rootKey, key, value) =>
  batchEncrypted(path, rootKey, [{ op: "put", key, value }]);
export const deleteEncrypted = (path, rootKey, key) =>
  batchEncrypted(path, rootKey, [{ op: "delete", key }]);
