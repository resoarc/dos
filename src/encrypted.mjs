/**
 * DØS encrypted format v2 prototype. No plaintext disk writes by this module.
 * This is an experiment, NOT certified/production-secure storage.
 * Crypto: Node core HKDF-SHA256 + AES-256-GCM; NEVER implement custom encryption.
 * Root keys must be provided by a trusted caller from an external secrets manager.
 */
import { open } from "node:fs/promises";
import { checkRegular, writeFully, acquire, release, openCheckedRegular, assertStableFile } from "./encrypted-file-io.mjs";
import { randomBytes, createHash } from "node:crypto";
import { derive, headerSignature } from "./encrypted-key-schedule.mjs";
import { MAGIC } from "./encrypted-format.mjs";
import { loadUnlocked, rejectUnanchoredAccess } from "./encrypted-read-engine.mjs";
import { fail, checkPath, checkKey, KEY_RE, MAX_KEY } from "./encrypted-validation.mjs";
export { EncryptedD0SError } from "./encrypted-validation.mjs";
export { batchEncryptedAnchored, batchEncrypted, batchEncryptedConditional, putEncrypted, deleteEncrypted } from "./encrypted-transactions.mjs";


export async function initEncrypted(path, rootKey) {
  checkPath(path); checkKey(rootKey);
  const lock = await acquire(path);
  let started = false, durable = false;
  try {
    const prefix = Buffer.concat([MAGIC, randomBytes(16)]);
    const { header: headerKey, encryption } = derive(rootKey, prefix.subarray(8));
    const header = Buffer.concat([prefix, headerSignature(headerKey, prefix)]);
    headerKey.fill(0); encryption.fill(0);
    const fd = await open(path, "wx", 0o600);
    started = true;
    try { await writeFully(fd, header, 0); await fd.sync(); durable = true; }
    finally { await fd.close(); }
    return { format: "D0SENC02" };
  } finally { await release(path, lock, started && !durable); }
}

/**
 * Return a namespaced, bounded read-only snapshot from authenticated DØSENC02.
 * Only keys under "<namespace>/record/<positive-id>" leave this function.
 * No file paths, key material or other namespaces are returned.
 * Intended for a trusted local gateway, NEVER browser source.
 */
export async function snapshotEncryptedRecords(path, rootKey, namespace, { limit = 64 } = {}) {
  checkPath(path);checkKey(rootKey);
  if (typeof namespace !== "string" || !/^[a-z][a-z0-9_-]{0,31}$/.test(namespace)) {
    fail("NAMESPACE", "Invalid snapshot namespace");
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > 64) {
    fail("LIMIT", "Snapshot limit must be 1..64");
  }
  const prefix = namespace + "/record/";
  const lock = await acquire(path);
  try {
    const state = await loadUnlocked(path, rootKey);
    rejectUnanchoredAccess(state.data);
    const records = [];
    for (const [key, value] of state.data) {
      if (!key.startsWith(prefix)) continue;
      const suffix = key.slice(prefix.length);
      if (!/^[1-9][0-9]{0,7}$/.test(suffix) || Number(suffix) > 4096) {
        fail("KEY", "Invalid encrypted record identifier");
      }
      records.push({ id: Number(suffix), value });
      if (records.length > limit) fail("LIMIT", "Record count exceeds gateway quota");
    }
    records.sort((a, b) => a.id - b.id);
    for (let i = 1; i < records.length; i++) {
      if (records[i].id === records[i - 1].id) {
        fail("KEY", "Duplicate numeric record identifier");
      }
    }
    return records;
  } finally {
    await release(path, lock, false);
  }
}

export async function readEncrypted(path, rootKey, key) {
  checkPath(path);checkKey(rootKey);
  if (!KEY_RE.test(key) || Buffer.byteLength(key, "utf8") > MAX_KEY)
    fail("KEY", "Invalid key");
  const lock = await acquire(path);
  try {
    const state = await loadUnlocked(path, rootKey);
    rejectUnanchoredAccess(state.data);
    return state.data.has(key) ? state.data.get(key) : null;
  } finally { await release(path, lock, false); }
}

export async function listEncrypted(path, rootKey) {
  checkPath(path);checkKey(rootKey);
  const lock = await acquire(path);
  try {
    const state=await loadUnlocked(path,rootKey);
    rejectUnanchoredAccess(state.data);
    return [...state.data.keys()].sort();
  }
  finally { await release(path, lock, false); }
}
/** One authenticated point-in-time snapshot under ONE file lock.
 * Trusted host API only. Callers must never hand the whole Map to a guest.
 */
export async function snapshotEncrypted(path, rootKey) {
  checkPath(path); checkKey(rootKey);
  const lock=await acquire(path);
  try{
    const state=await loadUnlocked(path,rootKey);
    rejectUnanchoredAccess(state.data);
    return {data:new Map(state.data),sequence:state.sequence.toString(),
      bytes:state.bytes,authenticated:true};
  }finally{await release(path,lock,false);}
}
/**
 * A verified snapshot and exact file digest captured while holding the same
 * writer exclusion lock. Trusted callers must still protect the directory
 * from non-cooperating writers / rename attacks at the OS permission layer.
 */
export async function snapshotAndHashEncrypted(path,rootKey){
  checkPath(path);checkKey(rootKey);
  const lock=await acquire(path);
  try{
    const before=await checkRegular(path);
    const state=await loadUnlocked(path,rootKey);
    const {fd,stat:opened}=await openCheckedRegular(path,"r",state.sourceStat);
    try{
      if(opened.size!==state.bytes||opened.size!==before.size||
         opened.dev!==before.dev||opened.ino!==before.ino||
         opened.mtimeMs!==before.mtimeMs)
        fail("RACE","Authenticated file changed while acquiring snapshot");
      const raw=await fd.readFile();
      const after=await assertStableFile(path,fd,opened);
      if(raw.length!==state.bytes||after.size!==opened.size||
         after.dev!==opened.dev||after.ino!==opened.ino||
         after.mtimeMs!==opened.mtimeMs)
        fail("RACE","Authenticated file changed during digest");
      return {data:new Map(state.data),sequence:state.sequence.toString(),
        bytes:state.bytes,authenticated:true,
        sha256:createHash("sha256").update(raw).digest("hex")};
    }finally{await fd.close();}
  }finally{await release(path,lock,false);}
}
/** The caller MUST supply an independently trusted, latest full-file anchor.
 * Do not treat a stored digest next to the DB as independent protection.
 */
export async function verifyEncryptedAgainstAnchor(path,rootKey,{sha256,sequence}={}){
  if(typeof sha256!=="string"||!/^[a-f0-9]{64}$/.test(sha256)||
     typeof sequence!=="string"||!/^(?:0|[1-9][0-9]*)$/.test(sequence))
    fail("ANCHOR","Expected externally protected digest and sequence");
  const verified=await snapshotAndHashEncrypted(path,rootKey);
  if(verified.sha256!==sha256||verified.sequence!==sequence)
    fail("ROLLBACK","Encrypted state differs from externally trusted latest anchor");
  return {authenticated:true,sha256:verified.sha256,
    transactions:verified.sequence,keys:verified.data.size};
}
export async function verifyEncrypted(path, rootKey) {
  checkPath(path);checkKey(rootKey);
  const lock = await acquire(path);
  try {
    const state = await loadUnlocked(path, rootKey);
    rejectUnanchoredAccess(state.data);
    return { format: "D0SENC02", transactions: state.sequence.toString(),
      keys: state.data.size, bytes: state.bytes, authenticated: true };
  } finally { await release(path, lock, false); }
}
