import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, readFile, writeFile, appendFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { init, put } from "../src/d0s.mjs";
import {
  initEncrypted, putEncrypted, readEncrypted, listEncrypted, deleteEncrypted,
  batchEncrypted, verifyEncrypted
} from "../src/encrypted.mjs";

async function fixture(action) {
  const dir = await mkdtemp(join(tmpdir(), "d0s-encrypted-"));
  const db = join(dir, "private.d0s");
  const key = randomBytes(32);
  try { await action({ dir, db, key }); }
  finally {
    key.fill(0);
    await rm(dir, { recursive: true, force: true, maxRetries: 4, retryDelay: 50 });
  }
}
const code = (name) => (e) => e.code === name;

test("encrypted v2 file never stores the plaintext secret or key", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  const secret = "THIS_IS_A_CONFIDENTIAL_VALUE_0829";
  await putEncrypted(db, key, "secret/password", secret);
  const bytes = await readFile(db);
  assert.equal(bytes.subarray(0, 8).toString("ascii"), "D0SENC02");
  assert.equal(bytes.includes(Buffer.from(secret)), false);
  assert.equal(bytes.includes(Buffer.from("secret/password")), false);
  assert.equal(bytes.includes(key), false);
  assert.equal(await readEncrypted(db, key, "secret/password"), secret);
}));

test("wrong key rejected even for empty encrypted database", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await assert.rejects(verifyEncrypted(db, randomBytes(32)), code("AUTH"));
}));
test("wrong key rejected for encrypted records", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await putEncrypted(db, key, "x", "a");
  await assert.rejects(readEncrypted(db, randomBytes(32), "x"), code("AUTH"));
}));

test("put, read, delete and list with encryption", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await putEncrypted(db, key, "a", "東京");
  await putEncrypted(db, key, "b", "<script>evil</script>");
  assert.deepEqual(await listEncrypted(db, key), ["a", "b"]);
  assert.equal(await readEncrypted(db, key, "a"), "東京");
  assert.equal(await readEncrypted(db, key, "b"), "<script>evil</script>");
  await deleteEncrypted(db, key, "a");
  assert.equal(await readEncrypted(db, key, "a"), null);
  assert.equal((await verifyEncrypted(db, key)).transactions, "3");
}));

test("multi-operation encrypted transactions are all-or-nothing", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await batchEncrypted(db, key, [
    { op: "put", key: "k1", value: "v1" },
    { op: "put", key: "k2", value: "v2" }
  ]);
  assert.deepEqual(await listEncrypted(db, key), ["k1", "k2"]);
  const size = (await stat(db)).size;
  await assert.rejects(batchEncrypted(db, key, [
    { op: "put", key: "k3", value: "v3" },
    { op: "delete", key: "missing" }
  ]), code("NOT_FOUND"));
  assert.equal((await stat(db)).size, size);
  assert.equal(await readEncrypted(db, key, "k3"), null);
}));

test("tampered ciphertext refused", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await putEncrypted(db, key, "password", "sensitive");
  const bytes = await readFile(db);
  bytes[bytes.length - 1] ^= 2;
  await writeFile(db, bytes);
  await assert.rejects(verifyEncrypted(db, key), code("AUTH"));
}));

test("tampered authentication tag refused", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await putEncrypted(db, key, "password", "sensitive");
  const bytes = await readFile(db);
  bytes[56 + 28] ^= 1;
  await writeFile(db, bytes);
  await assert.rejects(verifyEncrypted(db, key), code("AUTH"));
}));

test("tampered encrypted header refused", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  const bytes = await readFile(db);
  bytes[24] ^= 1;
  await writeFile(db, bytes);
  await assert.rejects(verifyEncrypted(db, key), code("AUTH"));
}));

test("incomplete encrypted record refused without truncation", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await putEncrypted(db, key, "a", "1");
  await appendFile(db, "ENC2");
  const before = await readFile(db);
  await assert.rejects(verifyEncrypted(db, key), code("INCOMPLETE_TAIL"));
  assert.deepEqual(await readFile(db), before);
}));

test("encrypted engine refuses legacy plaintext DØS v1", () => fixture(async ({ db, key }) => {
  await init(db);
  await put(db, "user", "plaintext");
  await assert.rejects(verifyEncrypted(db, key), code("FORMAT"));
}));

test("legacy engine refuses encrypted DØS v2", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await assert.rejects(put(db, "user", "plaintext"), code("CORRUPT"));
}));

test("no key in file and no automatic downgrade", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  const bytes = await readFile(db);
  assert.equal(bytes.length, 56);
  assert.equal(bytes.subarray(0, 8).toString("ascii"), "D0SENC02");
  await assert.rejects(verifyEncrypted(db, Buffer.alloc(32)), code("AUTH"));
}));

test("key argument must have 32 unpredictable bytes provided by caller", () => fixture(async ({ db }) => {
  await assert.rejects(initEncrypted(db, Buffer.alloc(16)), code("KEY"));
  await assert.rejects(initEncrypted(db, "hardcoded-password"), code("KEY"));
}));

test("invalid Unicode cannot be silently corrupted", () => fixture(async ({ db, key }) => {
  await initEncrypted(db, key);
  await assert.rejects(putEncrypted(db, key, "x", "\uD800"), code("VALUE"));
}));

test("two encryptions of same inputs produce distinct ciphertext", () => fixture(async ({ dir, key }) => {
  const a = join(dir, "a.d0s"), b = join(dir, "b.d0s");
  await initEncrypted(a, key); await initEncrypted(b, key);
  await putEncrypted(a, key, "same", "same data");
  await putEncrypted(b, key, "same", "same data");
  assert.notDeepEqual(await readFile(a), await readFile(b));
}));
