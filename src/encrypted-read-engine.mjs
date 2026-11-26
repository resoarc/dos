/**
 * Authenticated D0SENC02 frame replay and anchor-marker gate.
 * No mutation or external guest API is permitted here.
 */
import {createDecipheriv,timingSafeEqual} from "node:crypto";
import {derive,headerSignature} from "./encrypted-key-schedule.mjs";
import {checkPath,checkKey,fail,normalize} from "./encrypted-validation.mjs";
import {openCheckedRegular,assertStableFile,readFully} from "./encrypted-file-io.mjs";
import {MAGIC,FRAME_MAGIC,HEADER_SIZE,FRAME_HEADER,MAX_FRAME,MAX_KEYS} from "./encrypted-format.mjs";

const decoder = new TextDecoder("utf-8", { fatal: true });
export function rejectUnanchoredAccess(data){
  // Do not let legacy READ paths silently authenticate only the GCM tag
  // while skipping the independent latest-state HMAC witness.
  if(data.has("sys/mandatory_anchor_v1"))
    fail("ANCHOR_REQUIRED","Protected database requires independently anchored read");
}
export async function loadUnlocked(path, rootKey) {
  checkPath(path); checkKey(rootKey);
  const { fd, stat: st } = await openCheckedRegular(path, "r");
  try {
    if (st.size < HEADER_SIZE) fail("CORRUPT", "Truncated encrypted database header");
    const header = await readFully(fd, HEADER_SIZE, 0);
    if (!header.subarray(0, 8).equals(MAGIC))
      fail("FORMAT", "DØS encrypted v2 only; plaintext legacy v1 is refused");
    const salt = header.subarray(8, 24);
    const { encryption, header: headerKey } = derive(rootKey, salt);
    try {
      const expected = headerSignature(headerKey, header.subarray(0, 24));
      if (!timingSafeEqual(expected, header.subarray(24, 56)))
        fail("AUTH", "Wrong key or tampered encrypted header");
      const data = new Map();
      let offset = HEADER_SIZE, sequence = 0n, previousTag = Buffer.alloc(16);
      while (offset < st.size) {
        if (st.size - offset < FRAME_HEADER) fail("INCOMPLETE_TAIL", "Incomplete encrypted frame header");
        const frameHeader = await readFully(fd, FRAME_HEADER, offset);
        if (!frameHeader.subarray(0, 4).equals(FRAME_MAGIC))
          fail("CORRUPT", "Invalid encrypted frame marker");
        const length = frameHeader.readUInt32LE(4);
        if (length < 4 || length > MAX_FRAME) fail("CORRUPT", "Invalid encrypted frame length");
        const seq = frameHeader.readBigUInt64LE(8);
        if (seq !== sequence + 1n) fail("CORRUPT", "Transaction sequence mismatch");
        if (st.size - offset < FRAME_HEADER + length)
          fail("INCOMPLETE_TAIL", "Incomplete encrypted frame data");
        const nonce = frameHeader.subarray(16, 28);
        const tag = frameHeader.subarray(28, 44);
        const ciphertext = await readFully(fd, length, offset + FRAME_HEADER);
        let raw;
        try {
          const decipher = createDecipheriv("aes-256-gcm", encryption, nonce, { authTagLength: 16 });
          decipher.setAAD(Buffer.concat([header, frameHeader.subarray(0, 28), previousTag]));
          decipher.setAuthTag(tag);
          raw = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        } catch { fail("AUTH", "Authenticated decryption failed; wrong key, tampering, or corrupted log"); }
        let ops;
        try { ops = JSON.parse(decoder.decode(raw)); }
        catch { fail("CORRUPT", "Invalid encrypted transaction data"); }
        const validated = normalize(ops);
        for (const op of validated) {
          if (op.op === "put") data.set(op.key, op.value);
          else data.delete(op.key);
          if (data.size > MAX_KEYS) fail("SIZE", "Too many stored keys");
        }
        previousTag = Buffer.from(tag);
        sequence = seq;
        offset += FRAME_HEADER + length;
      }
      await assertStableFile(path, fd, st);
      return { data, sequence, lastTag: previousTag, header, bytes: st.size, sourceStat: st };
    } finally { encryption.fill(0); headerKey.fill(0); }
  } finally { await fd.close(); }
}
