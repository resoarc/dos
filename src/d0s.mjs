/**
 * DØS v0.1, independent append-only key/value database.
 * Uses only Node.js built-in modules. No SQLite, SQL, native add-ons or network API.
 * Research prototype: NOT a formally verified durable or secure database.
 */
import { open, lstat, copyFile, unlink } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { dirname } from "node:path";

const FILE_MAGIC = Buffer.from("D0SDB001", "ascii");
const RECORD_MAGIC = Buffer.from("TXN1", "ascii");
const FRAME_OVERHEAD = 40; // 4-byte magic + 4-byte length + 32-byte SHA-256
const PAYLOAD_MIN = 10; // sequence (u64) + number of operations (u16)
const ZERO_DIGEST = Buffer.alloc(32, 0);
const UTF8 = new TextDecoder("utf-8", { fatal: true });
const KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_./:-]*$/;

export const LIMITS = Object.freeze({
  dbBytes: 64 * 1024 * 1024,
  payloadBytes: 256 * 1024,
  keyBytes: 128,
  valueBytes: 64 * 1024,
  keys: 100000,
  ops: 64
});

export class D0SError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "D0SError";
    this.code = code;
  }
}
const fail = (code, message) => { throw new D0SError(code, message); };
const digestOf = (previous, prefix, payload) =>
  createHash("sha256").update(previous).update(prefix).update(payload).digest();

function validatePath(path) {
  if (typeof path !== "string" || path.length === 0 || !path.endsWith(".d0s"))
    fail("PATH", "Database filename must end in .d0s");
  return path;
}

async function ensureRegularFile(path) {
  let stat;
  try { stat = await lstat(path); }
  catch (e) {
    if (e.code === "ENOENT") fail("NOT_FOUND", "Database file does not exist");
    throw e;
  }
  if (!stat.isFile() || stat.isSymbolicLink()) fail("PATH", "Database must be a regular file, not a symlink");
  return stat;
}

function validateKey(key) {
  if (typeof key !== "string") fail("KEY", "Key must be text");
  const bytes = Buffer.from(key, "utf8");
  if (bytes.length < 1 || bytes.length > LIMITS.keyBytes || !KEY_PATTERN.test(key))
    fail("KEY", "Key must be 1..128 ASCII bytes (letters, digits, _ . / : -) and start alphanumeric");
  return bytes;
}

function validateValue(value) {
  if (typeof value !== "string") fail("VALUE", "Value must be a UTF-8 text string");
  // Reject ill-formed JS UTF-16: encoding such input would silently replace surrogates.
  if (Buffer.from(value).toString("utf8") !== value) fail("VALUE", "Value contains invalid Unicode");
  const bytes = Buffer.from(value, "utf8");
  if (bytes.length > LIMITS.valueBytes) fail("VALUE", "Value exceeds 64KiB limit");
  return bytes;
}

function normalizeOperations(operations) {
  if (!Array.isArray(operations) || operations.length < 1 || operations.length > LIMITS.ops)
    fail("OPS", "Transaction must contain 1..64 operations");
  const seen = new Set();
  return operations.map((op) => {
    if (!op || (op.op !== "put" && op.op !== "delete")) fail("OPS", "Operation must be put or delete");
    const keyBytes = validateKey(op.key);
    if (seen.has(op.key)) fail("OPS", "Duplicate key in one transaction is not allowed");
    seen.add(op.key);
    if (op.op === "delete") {
      if (op.value !== undefined) fail("OPS", "Delete must not specify a value");
      return { op: "delete", key: op.key, keyBytes, valueBytes: Buffer.alloc(0) };
    }
    return { op: "put", key: op.key, keyBytes, valueBytes: validateValue(op.value) };
  });
}

function readExact(fd, buffer, position) {
  return (async () => {
    let total = 0;
    while (total < buffer.length) {
      const { bytesRead } = await fd.read(buffer, total, buffer.length - total, position + total);
      if (bytesRead === 0) fail("TRUNCATED", "Unexpected end of database file");
      total += bytesRead;
    }
  })();
}

function decodeOperations(payload, expectedSequence) {
  if (payload.length < PAYLOAD_MIN) fail("CORRUPT", "Transaction payload is too short");
  const sequence = payload.readBigUInt64LE(0);
  if (sequence !== expectedSequence) fail("CORRUPT", "Transaction sequence number mismatch");
  const count = payload.readUInt16LE(8);
  if (count < 1 || count > LIMITS.ops) fail("CORRUPT", "Invalid transaction operation count");
  let p = 10;
  const operations = [];
  for (let i = 0; i < count; i++) {
    if (p + 7 > payload.length) fail("CORRUPT", "Incomplete operation header");
    const kind = payload.readUInt8(p++);
    const keyLen = payload.readUInt16LE(p);
    p += 2;
    const valueLen = payload.readUInt32LE(p);
    p += 4;
    if (kind !== 1 && kind !== 2) fail("CORRUPT", "Unknown operation");
    if (keyLen < 1 || keyLen > LIMITS.keyBytes || valueLen > LIMITS.valueBytes ||
        (kind === 2 && valueLen !== 0) || p + keyLen + valueLen > payload.length) {
      fail("CORRUPT", "Invalid operation length");
    }
    let key, value;
    try {
      key = UTF8.decode(payload.subarray(p, p + keyLen));
      p += keyLen;
      value = kind === 1 ? UTF8.decode(payload.subarray(p, p + valueLen)) : undefined;
      p += valueLen;
    } catch { fail("CORRUPT", "Invalid UTF-8 in log frame"); }
    validateKey(key);
    operations.push({ op: kind === 1 ? "put" : "delete", key, value });
  }
  if (p !== payload.length) fail("CORRUPT", "Unexpected payload bytes");
  const keys = new Set();
  for (const op of operations) {
    if (keys.has(op.key)) fail("CORRUPT", "Duplicate key inside transaction frame");
    keys.add(op.key);
  }
  return operations;
}

/** Scan an on-disk log. Never silently repairs or truncates it. */
export async function scan(path, { allowIncompleteTail = false } = {}) {
  validatePath(path);
  const st = await ensureRegularFile(path);
  if (st.size > LIMITS.dbBytes) fail("SIZE", "Database exceeds 64MiB format limit");
  const fd = await open(path, "r");
  try {
    if (st.size < FILE_MAGIC.length) fail("CORRUPT", "Invalid database header");
    const header = Buffer.alloc(FILE_MAGIC.length);
    await readExact(fd, header, 0);
    if (!header.equals(FILE_MAGIC)) fail("CORRUPT", "Unknown database format/version");
    const data = new Map();
    let offset = FILE_MAGIC.length;
    let sequence = 0n;
    let previous = Buffer.from(ZERO_DIGEST);
    let incompleteTail = null;
    while (offset < st.size) {
      const remaining = st.size - offset;
      if (remaining < FRAME_OVERHEAD) {
        incompleteTail = { offset, bytes: remaining, reason: "Incomplete frame header" };
        break;
      }
      const prefix = Buffer.alloc(8);
      await readExact(fd, prefix, offset);
      if (!prefix.subarray(0, 4).equals(RECORD_MAGIC))
        fail("CORRUPT", "Invalid frame magic at offset " + offset);
      const len = prefix.readUInt32LE(4);
      if (len < PAYLOAD_MIN || len > LIMITS.payloadBytes)
        fail("CORRUPT", "Invalid frame length at offset " + offset);
      if (remaining < FRAME_OVERHEAD + len) {
        incompleteTail = { offset, bytes: remaining, reason: "Incomplete frame payload" };
        break;
      }
      const expectedHash = Buffer.alloc(32);
      await readExact(fd, expectedHash, offset + 8);
      const payload = Buffer.alloc(len);
      await readExact(fd, payload, offset + FRAME_OVERHEAD);
      const actual = digestOf(previous, prefix, payload);
      if (!actual.equals(expectedHash))
        fail("CORRUPT", "Integrity mismatch at offset " + offset);
      const operations = decodeOperations(payload, sequence + 1n);
      // Transaction operations become visible only after full frame validation.
      for (const op of operations) {
        if (op.op === "put") data.set(op.key, op.value);
        else data.delete(op.key);
        if (data.size > LIMITS.keys) fail("SIZE", "Too many live keys");
      }
      sequence += 1n;
      previous = actual;
      offset += FRAME_OVERHEAD + len;
    }
    if (incompleteTail && !allowIncompleteTail) {
      fail("INCOMPLETE_TAIL",
        "Incomplete trailing frame at byte " + incompleteTail.offset +
        ". No data has been removed. Inspect and run explicit repair-tail after backup.");
    }
    return {
      data, sequence, digest: previous, validBytes: offset,
      fileBytes: st.size, incompleteTail
    };
  } finally {
    await fd.close();
  }
}

function encodeTransaction(sequence, previousDigest, operations) {
  const size = PAYLOAD_MIN + operations.reduce(
    (n, o) => n + 7 + o.keyBytes.length + o.valueBytes.length, 0
  );
  if (size > LIMITS.payloadBytes) fail("SIZE", "Transaction frame exceeds 256KiB");
  const payload = Buffer.alloc(size);
  payload.writeBigUInt64LE(sequence, 0);
  payload.writeUInt16LE(operations.length, 8);
  let p = 10;
  for (const op of operations) {
    payload.writeUInt8(op.op === "put" ? 1 : 2, p++);
    payload.writeUInt16LE(op.keyBytes.length, p);
    p += 2;
    payload.writeUInt32LE(op.valueBytes.length, p);
    p += 4;
    op.keyBytes.copy(payload, p);
    p += op.keyBytes.length;
    op.valueBytes.copy(payload, p);
    p += op.valueBytes.length;
  }
  const prefix = Buffer.alloc(8);
  RECORD_MAGIC.copy(prefix, 0);
  prefix.writeUInt32LE(payload.length, 4);
  const hash = digestOf(previousDigest, prefix, payload);
  return Buffer.concat([prefix, hash, payload]);
}

async function acquireLock(path) {
  const lockPath = path + ".lock";
  let fd;
  try { fd = await open(lockPath, "wx", 0o600); }
  catch (e) {
    if (e.code === "EEXIST")
      fail("LOCKED", "Lock file exists: " + lockPath + ". Never delete until the owning process is confirmed stopped.");
    throw e;
  }
  try {
    const metadata = JSON.stringify({
      app: "DØS", pid: process.pid, hostname: process.env.COMPUTERNAME || "unknown",
      time: new Date().toISOString(), nonce: randomUUID()
    });
    await fd.writeFile(metadata + "\n", "utf8");
    await fd.sync();
    return { fd, lockPath };
  } catch (e) {
    await fd.close().catch(() => {});
    await unlink(lockPath).catch(() => {});
    throw e;
  }
}

async function releaseLock(lock) {
  await lock.fd.close();
  await unlink(lock.lockPath);
}

async function closeLockButRetainMarker(lock) {
  await lock.fd.close().catch(() => {});
}

/** Create a new database exclusively. Does not overwrite an existing file. */
export async function init(path) {
  validatePath(path);
  const lock = await acquireLock(path);
  let created = false, committed = false;
  try {
    const fd = await open(path, "wx", 0o600);
    created = true;
    try {
      await fd.writeFile(FILE_MAGIC);
      await fd.sync();
      committed = true;
    } finally { await fd.close(); }
    // On Windows, directory fsync is not always supported; record the limitation.
    try {
      const dir = await open(dirname(path), "r");
      try { await dir.sync(); } finally { await dir.close(); }
    } catch { /* platform-dependent directory durability */ }
  } finally {
    if (created && !committed) await closeLockButRetainMarker(lock);
    else await releaseLock(lock);
  }
}

export async function transact(path, operations) {
  return commit(path, operations);
}

// public transaction wrapper that always releases the lock ONLY after success;
// use the internal implementation below as the sole write entrypoint.
export async function put(path, key, value) {
  return commit(path, [{ op: "put", key, value }]);
}
export async function del(path, key) {
  return commit(path, [{ op: "delete", key }]);
}
export async function batch(path, operations) {
  return commit(path, operations);
}

async function commit(path, operations) {
  validatePath(path);
  const validated = normalizeOperations(operations);
  const lock = await acquireLock(path);
  let startedWrite = false, committed = false;
  try {
    const snapshot = await scan(path);
    const preview = new Map(snapshot.data);
    for (const op of validated) {
      if (op.op === "put") preview.set(op.key, op.valueBytes.toString("utf8"));
      else if (!preview.delete(op.key)) fail("NOT_FOUND", "Key does not exist: " + op.key);
      if (preview.size > LIMITS.keys) fail("SIZE", "Too many live keys");
    }
    const frame = encodeTransaction(snapshot.sequence + 1n, snapshot.digest, validated);
    if (snapshot.fileBytes + frame.length > LIMITS.dbBytes)
      fail("SIZE", "Database would exceed 64MiB");
    const fd = await open(path, "r+");
    try {
      if ((await fd.stat()).size !== snapshot.fileBytes)
        fail("RACE", "Database size changed during transaction");
      let written = 0;
      startedWrite = true;
      while (written < frame.length) {
        const { bytesWritten } = await fd.write(frame, written,
          frame.length - written, snapshot.fileBytes + written);
        if (bytesWritten === 0) fail("IO", "Short write returned zero");
        written += bytesWritten;
      }
      await fd.sync();
      committed = true;
    } finally { await fd.close(); }
    return { sequence: String(snapshot.sequence + 1n), keys: preview.size };
  } finally {
    if (startedWrite && !committed) await closeLockButRetainMarker(lock);
    else await releaseLock(lock);
  }
}

async function guardedRead(path, callback) {
  validatePath(path);
  const lock = await acquireLock(path);
  try { return await callback(await scan(path)); }
  finally { await releaseLock(lock); }
}

export async function get(path, key) {
  validateKey(key);
  return guardedRead(path, (snapshot) => snapshot.data.has(key) ? snapshot.data.get(key) : null);
}
export async function keys(path) {
  return guardedRead(path, (snapshot) => [...snapshot.data.keys()].sort());
}
export async function verify(path) {
  return guardedRead(path, (s) => ({
    format: "D0SDB001", transactions: String(s.sequence), keys: s.data.size,
    bytes: s.fileBytes, digest: s.digest.toString("hex"),
    integrity: "SHA-256 hash chain (accidental corruption only; no authentication)"
  }));
}
export async function inspect(path) {
  const s = await scan(path, { allowIncompleteTail: true });
  return {
    format: "D0SDB001", transactions: String(s.sequence),
    keys: s.data.size, bytes: s.fileBytes, validBytes: s.validBytes,
    incompleteTail: s.incompleteTail
  };
}

/**
 * Explicit operator-approved repair of *incomplete* final frame only.
 * Always writes a same-directory exclusive backup before truncation.
 * Does not attempt to repair a complete frame with invalid SHA-256.
 */
export async function repairTail(path, { confirm = false } = {}) {
  if (confirm !== true) fail("CONFIRM", "Explicit confirmation required for repair-tail");
  validatePath(path);
  const lock = await acquireLock(path);
  let beganMutation = false, finished = false;
  try {
    const state = await scan(path, { allowIncompleteTail: true });
    if (!state.incompleteTail) fail("REPAIR", "No incomplete trailing frame found");
    const backup = path + ".before-repair-" +
      new Date().toISOString().replace(/[:.]/g, "-") + "-" + randomUUID() + ".bak";
    await copyFile(path, backup, fsConstants.COPYFILE_EXCL);
    // Force the backup contents to storage before modifying the original.
    // Windows requires a writable file descriptor for fsync on this host.
    const backupFd = await open(backup, "r+");
    try { await backupFd.sync(); } finally { await backupFd.close(); }
    const fd = await open(path, "r+");
    try {
      if ((await fd.stat()).size !== state.fileBytes)
        fail("RACE", "Database changed since repair scan");
      beganMutation = true;
      await fd.truncate(state.validBytes);
      await fd.sync();
    } finally { await fd.close(); }
    await scan(path);
    finished = true;
    return { backup, retainedTransactions: String(state.sequence),
      removedTailBytes: state.fileBytes - state.validBytes };
  } finally {
    if (beganMutation && !finished) await closeLockButRetainMarker(lock);
    else await releaseLock(lock);
  }
}
