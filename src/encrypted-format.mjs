/**
 * Internal D0SENC02 disk-envelope constants, shared across the reader,
 * writer and public facade. NEVER change persisted marker or byte layout.
 */
export const MAGIC = Buffer.from("D0SENC02", "ascii");
export const FRAME_MAGIC = Buffer.from("ENC2", "ascii");
export const HEADER_SIZE = 56; // magic 8 + salt 16 + HMAC 32
export const FRAME_HEADER = 44; // magic 4 + len 4 + sequence 8 + nonce 12 + tag 16
export const MAX_FRAME = 256 * 1024;
export const MAX_KEYS = 100000;
