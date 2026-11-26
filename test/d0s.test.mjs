import { test } from "node:test";
import assert from "node:assert/strict";
import {
  mkdtemp, rm, readFile, writeFile, appendFile, stat, readdir, access
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  init, put, get, del, keys, verify, inspect, batch, transact, repairTail,
  scan, LIMITS
} from "../src/d0s.mjs";

async function tempDb(fn) {
  const root = await mkdtemp(join(tmpdir(), "d0s-qa-"));
  const db = join(root, "test.d0s");
  try { return await fn({ root, db }); }
  finally { await rm(root, { recursive: true, force: true, maxRetries: 4, retryDelay: 50 }); }
}
function rejectsCode(code) {
  return (e) => { assert.equal(e.code, code); return true; };
}

test("init creates 8-byte v1 header", () => tempDb(async ({ db }) => {
  await init(db);
  const b = await readFile(db);
  assert.equal(b.toString("ascii"), "D0SDB001");
}));
test("init will not overwrite existing file", () => tempDb(async ({ db }) => {
  await init(db);
  await assert.rejects(init(db));
  assert.equal((await readFile(db)).length, 8);
}));
test("empty database scan valid", () => tempDb(async ({ db }) => {
  await init(db);
  assert.deepEqual(await keys(db), []);
  assert.equal((await verify(db)).transactions, "0");
}));
test("put and get round trip", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "name", "UNØ");
  assert.equal(await get(db, "name"), "UNØ");
}));
test("empty values are valid and distinct from missing keys", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "a", "");
  assert.equal(await get(db, "a"), "");
  assert.equal(await get(db, "missing"), null);
}));
test("put replaces existing key", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "old"); await put(db, "x", "new");
  assert.equal(await get(db, "x"), "new");
  assert.equal((await verify(db)).keys, 1);
}));
test("delete removes existing key", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "a"); await del(db, "x");
  assert.equal(await get(db, "x"), null);
}));
test("delete missing key leaves log unchanged", () => tempDb(async ({ db }) => {
  await init(db);
  const before = (await stat(db)).size;
  await assert.rejects(del(db, "unknown"), rejectsCode("NOT_FOUND"));
  assert.equal((await stat(db)).size, before);
}));
test("list sorts keys", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "z", "1"); await put(db, "a", "2");
  assert.deepEqual(await keys(db), ["a", "z"]);
}));
test("Unicode values roundtrip", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "jp", "東京、🌸 UNØ");
  assert.equal(await get(db, "jp"), "東京、🌸 UNØ");
}));
test("JSON is just data, not executable", () => tempDb(async ({ db }) => {
  await init(db); const v = '{"title":"<img src=x onerror=alert(1)>"}';
  await put(db, "untrusted", v);
  assert.equal(await get(db, "untrusted"), v);
}));
test("a persisted DB can be rescanned", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "a", "7"); await put(db, "b", "8");
  const s = await scan(db);
  assert.equal(s.data.get("a"), "7");
  assert.equal(s.sequence, 2n);
}));
test("batch commits multiple keys as one transaction", () => tempDb(async ({ db }) => {
  await init(db);
  await batch(db, [{ op: "put", key: "one", value: "1" }, { op: "put", key: "two", value: "2" }]);
  assert.equal((await verify(db)).transactions, "1");
  assert.deepEqual(await keys(db), ["one", "two"]);
}));
test("batch pre-validation prevents partial changes", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "original");
  const size = (await stat(db)).size;
  await assert.rejects(batch(db, [
    { op: "put", key: "new", value: "one" }, { op: "delete", key: "absent" }
  ]), rejectsCode("NOT_FOUND"));
  assert.equal((await stat(db)).size, size);
  assert.equal(await get(db, "new"), null);
}));
test("alias transact commits valid operation", () => tempDb(async ({ db }) => {
  await init(db); await transact(db, [{ op: "put", key: "x", value: "via-transact" }]);
  assert.equal(await get(db, "x"), "via-transact");
}));
test("repeated key in single transaction is rejected", () => tempDb(async ({ db }) => {
  await init(db);
  await assert.rejects(batch(db, [
    { op: "put", key: "x", value: "1" }, { op: "put", key: "x", value: "2" }
  ]), rejectsCode("OPS"));
}));
test("batch empty rejected", () => tempDb(async ({ db }) => {
  await init(db); await assert.rejects(batch(db, []), rejectsCode("OPS"));
}));
test("batch over operation limit rejected", () => tempDb(async ({ db }) => {
  await init(db);
  const items = Array.from({ length: LIMITS.ops + 1 }, (_, i) => ({
    op: "put", key: "k" + i, value: "x"
  }));
  await assert.rejects(batch(db, items), rejectsCode("OPS"));
}));
test("invalid keys rejected", () => tempDb(async ({ db }) => {
  await init(db);
  for (const key of ["", "../outside", "$a", "a space", "a".repeat(129), "日本語"]) {
    await assert.rejects(put(db, key, "v"), rejectsCode("KEY"));
  }
}));
test("invalid value types rejected", () => tempDb(async ({ db }) => {
  await init(db);
  for (const value of [null, 3, {}, undefined]) {
    await assert.rejects(put(db, "x", value), rejectsCode("VALUE"));
  }
}));
test("invalid surrogate rejected instead of replacement", () => tempDb(async ({ db }) => {
  await init(db);
  await assert.rejects(put(db, "x", "\uD800"), rejectsCode("VALUE"));
}));
test("oversized values rejected without mutation", () => tempDb(async ({ db }) => {
  await init(db); const before = (await stat(db)).size;
  await assert.rejects(put(db, "x", "X".repeat(LIMITS.valueBytes + 1)), rejectsCode("VALUE"));
  assert.equal((await stat(db)).size, before);
}));
test("bad database extension refused", () => tempDb(async ({ root }) => {
  await assert.rejects(init(join(root, "evil.txt")), rejectsCode("PATH"));
}));
test("nonexistent database refused", () => tempDb(async ({ db }) => {
  await assert.rejects(put(db, "x", "v"), rejectsCode("NOT_FOUND"));
}));
test("invalid file header rejected", () => tempDb(async ({ db }) => {
  await writeFile(db, "NOTAD0S!");
  await assert.rejects(verify(db), rejectsCode("CORRUPT"));
}));
test("complete-frame tampering caught by SHA256 chain", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "value");
  const bytes = await readFile(db); bytes[bytes.length - 1] ^= 1;
  await writeFile(db, bytes);
  await assert.rejects(verify(db), rejectsCode("CORRUPT"));
}));
test("changing early frame fails even with valid later frame", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "a"); await put(db, "y", "b");
  const bytes = await readFile(db); bytes[bytes.indexOf("a", 40)] ^= 1;
  await writeFile(db, bytes);
  await assert.rejects(verify(db), rejectsCode("CORRUPT"));
}));
test("small incomplete tail is detected and read refused", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "safe");
  const lastGood = (await stat(db)).size;
  await appendFile(db, Buffer.from("TXN1\x22"));
  assert.equal((await inspect(db)).validBytes, lastGood);
  await assert.rejects(get(db, "x"), rejectsCode("INCOMPLETE_TAIL"));
}));
test("incomplete body detected after complete header", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "safe");
  const frame = Buffer.alloc(42);
  frame.write("TXN1", 0, "ascii");
  frame.writeUInt32LE(100, 4);
  await appendFile(db, frame);
  assert.equal((await inspect(db)).incompleteTail.reason, "Incomplete frame payload");
  await assert.rejects(verify(db), rejectsCode("INCOMPLETE_TAIL"));
}));
test("repair without confirmation is rejected", () => tempDb(async ({ db }) => {
  await init(db); await appendFile(db, "X");
  await assert.rejects(repairTail(db), rejectsCode("CONFIRM"));
}));
test("explicit repair preserves backup and previous commits", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "safe");
  await appendFile(db, "TXN");
  const brokenBytes = await readFile(db);
  const repair = await repairTail(db, { confirm: true });
  assert.equal(repair.removedTailBytes, 3);
  assert.deepEqual(await readFile(repair.backup), brokenBytes);
  assert.equal(await get(db, "x"), "safe");
  assert.equal((await inspect(db)).incompleteTail, null);
}));
test("repair refuses already valid database", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "valid");
  await assert.rejects(repairTail(db, { confirm: true }), rejectsCode("REPAIR"));
}));
test("repair refuses checksum-corrupt record", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "value");
  const bytes = await readFile(db); bytes[bytes.length - 1] ^= 1;
  await writeFile(db, bytes);
  await assert.rejects(repairTail(db, { confirm: true }), rejectsCode("CORRUPT"));
}));
test("repair never affects separate sibling file", () => tempDb(async ({ root, db }) => {
  const sibling = join(root, "other.txt");
  await writeFile(sibling, "unchanged");
  await init(db); await appendFile(db, "X");
  await repairTail(db, { confirm: true });
  assert.equal(await readFile(sibling, "utf8"), "unchanged");
}));
test("lock file stops read and write, never auto-erased", () => tempDb(async ({ db }) => {
  await init(db);
  await writeFile(db + ".lock", '{"pid":0}');
  await assert.rejects(put(db, "x", "v"), rejectsCode("LOCKED"));
  await assert.rejects(get(db, "x"), rejectsCode("LOCKED"));
  assert.equal(await readFile(db + ".lock", "utf8"), '{"pid":0}');
}));
test("lock is removed after success", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "v"); await verify(db);
  await assert.rejects(access(db + ".lock"));
}));
test("lock is removed after prewrite validation failure", () => tempDb(async ({ db }) => {
  await init(db);
  await assert.rejects(del(db, "missing"), rejectsCode("NOT_FOUND"));
  await assert.rejects(access(db + ".lock"));
}));
test("verify reports expected format and hash length", () => tempDb(async ({ db }) => {
  await init(db); await put(db, "x", "1");
  const v = await verify(db);
  assert.equal(v.format, "D0SDB001");
  assert.equal(v.digest.length, 64);
  assert.match(v.integrity, /no authentication/);
}));
test("each successful operation is a new frame", () => tempDb(async ({ db }) => {
  await init(db);
  await put(db, "x", "1"); await put(db, "x", "2"); await del(db, "x");
  assert.equal((await verify(db)).transactions, "3");
}));
