/**
 * D0SENC02 authenticated header keys. Keep HKDF labels and HMAC bytes
 * identical to persisted encrypted DØS files.
 */
import {hkdfSync, createHmac} from "node:crypto";
import {checkKey} from "./encrypted-validation.mjs";

export function derive(rootKey, salt) {
  checkKey(rootKey);
  return {
    encryption: Buffer.from(hkdfSync("sha256", rootKey, salt, Buffer.from("D0S/v2/aes256gcm"), 32)),
    header: Buffer.from(hkdfSync("sha256", rootKey, salt, Buffer.from("D0S/v2/header-hmac"), 32))
  };
}
export function headerSignature(headerKey, prefix) {
  return createHmac("sha256", headerKey).update(prefix).digest();
}
