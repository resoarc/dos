/**
 * DØS encrypted file I/O and lock ownership.
 * Preserve lock retention and error behavior for partial durable writes.
 */
import { open, lstat, unlink } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { fail } from "./encrypted-validation.mjs";
export const MAX_FILE = 64 * 1024 * 1024;

export async function checkRegular(path) {
  let st;
  try { st = await lstat(path); }
  catch (e) { if (e.code === "ENOENT") fail("NOT_FOUND", "No database file"); throw e; }
  if (!st.isFile() || st.isSymbolicLink()) fail("PATH", "Database must be a regular file");
  if (st.size > MAX_FILE) fail("SIZE", "Database too large");
  return st;
}
/**
 * Compare the actual opened inode with the path and the authenticated read
 * snapshot. A lock only excludes cooperating DØS writers; it does not pin
 * the directory entry against external rename or replacement.
 */
function sameFile(a, b) {
  return b.isFile() && !b.isSymbolicLink() &&
    a.dev === b.dev && a.ino === b.ino &&
    a.size === b.size && a.mtimeMs === b.mtimeMs &&
    a.ctimeMs === b.ctimeMs;
}
export async function assertStableFile(path, fd, expected) {
  const actual = await fd.stat();
  if (!sameFile(expected, actual))
    fail("RACE", "Database file changed during operation");
  const current = await checkRegular(path);
  if (!sameFile(actual, current))
    fail("RACE", "Database path replaced during operation");
  return actual;
}
export async function openCheckedRegular(path, mode = "r", expected = null) {
  const before = await checkRegular(path);
  if (expected && !sameFile(expected, before))
    fail("RACE", "Database changed since authenticated read");
  if (mode !== "r" && mode !== "r+")
    fail("PATH", "Invalid database access mode");
  const flags = (mode === "r" ? fsConstants.O_RDONLY : fsConstants.O_RDWR) |
    (fsConstants.O_NOFOLLOW || 0);
  let fd;
  try { fd = await open(path, flags); }
  catch (e) {
    if (e.code === "ELOOP") fail("PATH", "Database must be a regular file");
    throw e;
  }
  try {
    const opened = await fd.stat();
    if (!sameFile(before, opened))
      fail("RACE", "Database changed between path check and open");
    await assertStableFile(path, fd, opened);
    return { fd, stat: opened };
  } catch (e) {
    await fd.close();
    throw e;
  }
}

export async function readFully(fd, length, offset) {
  const bytes = Buffer.alloc(length);
  let n = 0;
  while (n < length) {
    const result = await fd.read(bytes, n, length - n, offset + n);
    if (!result.bytesRead) fail("TRUNCATED", "Truncated file");
    n += result.bytesRead;
  }
  return bytes;
}
export async function writeFully(fd, data, offset) {
  let n = 0;
  while (n < data.length) {
    const result = await fd.write(data, n, data.length - n, offset + n);
    if (!result.bytesWritten) fail("IO", "File write returned zero bytes");
    n += result.bytesWritten;
  }
}
export async function acquire(path) {
  let fd;
  try { fd = await open(path + ".lock", "wx", 0o600); }
  catch (e) { if (e.code === "EEXIST") fail("LOCKED", "Database busy or stale .lock; inspect manually"); throw e; }
  try {
    await fd.writeFile(JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString() }) + "\n");
    await fd.sync();
  } catch (e) {
    await fd.close().catch(() => {});
    await unlink(path + ".lock").catch(() => {});
    throw e;
  }
  return fd;
}
export async function release(path, lock, retain) {
  await lock.close();
  if (!retain) await unlink(path + ".lock");
}
