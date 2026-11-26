/**
 * Internal, side-effect-free validation for the encrypted DØS file format.
 * Keep error codes, validation order and binary bounds stable across releases.
 */
const MAX_VALUE = 64 * 1024;
export const MAX_KEY = 128;
const MAX_OPS = 64;
export const KEY_RE = /^[A-Za-z0-9][A-Za-z0-9_.\/:-]*$/;

export class EncryptedD0SError extends Error {
  constructor(code, message) { super(message); this.name = "EncryptedD0SError"; this.code = code; }
}
export function fail(code, message) { throw new EncryptedD0SError(code, message); }
export function checkPath(path) {
  if (typeof path !== "string" || !path.endsWith(".d0s")) fail("PATH", "Expected a .d0s database file");
}
export function checkKey(rootKey) {
  if (!Buffer.isBuffer(rootKey) || rootKey.length !== 32)
    fail("KEY", "A 32-byte random secret key is required from an external trusted source");
}
function checkEntry(op) {
  if (!op || (op.op !== "put" && op.op !== "delete")) fail("OPS", "Expected put/delete operation");
  const key = op.key;
  if (typeof key !== "string" || !KEY_RE.test(key) ||
      Buffer.byteLength(key, "utf8") > MAX_KEY) fail("KEY", "Invalid key");
  if (op.op === "delete") {
    if (op.value !== undefined) fail("OPS", "Delete must not contain a value");
    return { op: "delete", key };
  }
  if (typeof op.value !== "string" ||
      Buffer.from(op.value).toString("utf8") !== op.value ||
      Buffer.byteLength(op.value, "utf8") > MAX_VALUE)
    fail("VALUE", "Expected UTF-8 text <=64KiB");
  return { op: "put", key, value: op.value };
}
export function normalize(ops) {
  if (!Array.isArray(ops) || ops.length < 1 || ops.length > MAX_OPS)
    fail("OPS", "Expected 1..64 operations");
  const used = new Set();
  return ops.map((op) => {
    const entry = checkEntry(op);
    if (used.has(entry.key)) fail("OPS", "Duplicate transaction key");
    used.add(entry.key);
    return entry;
  });
}
