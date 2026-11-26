//! DØS encrypted-v2 structural format inspector.
//! Read-only parsing is not authenticated decryption and does not confer integrity.
use std::fs::File;
use std::io::{Read, Error as IoError};
use std::path::Path;

const FILE_LIMIT: u64 = 64 * 1024 * 1024;
const HEADER_SIZE: usize = 56;
const FRAME_HEADER: usize = 44;
const FRAME_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Io(String), TooLarge, ShortHeader, LegacyPlaintext, UnknownFormat,
    ShortFrame, BadMarker, BadLength, BadSequence,
}
impl From<IoError> for Error {
    fn from(e: IoError) -> Self { Self::Io(e.to_string()) }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub version: &'static str,
    pub frames: u64,
    pub bytes: usize,
    pub authenticated: bool,
}
pub fn inspect_bytes(b: &[u8]) -> Result<Report, Error> {
    if b.len() as u64 > FILE_LIMIT { return Err(Error::TooLarge); }
    if b.len() < 8 { return Err(Error::ShortHeader); }
    if &b[..8] == b"D0SDB001" { return Err(Error::LegacyPlaintext); }
    if &b[..8] != b"D0SENC02" { return Err(Error::UnknownFormat); }
    if b.len() < HEADER_SIZE { return Err(Error::ShortHeader); }
    let mut pos = HEADER_SIZE;
    let mut seq = 0u64;
    while pos < b.len() {
        if b.len() - pos < FRAME_HEADER { return Err(Error::ShortFrame); }
        let h = &b[pos..pos + FRAME_HEADER];
        if &h[..4] != b"ENC2" { return Err(Error::BadMarker); }
        let len = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
        if !(4..=FRAME_LIMIT).contains(&len) { return Err(Error::BadLength); }
        seq = seq.checked_add(1).ok_or(Error::BadSequence)?;
        if u64::from_le_bytes(h[8..16].try_into().unwrap()) != seq {
            return Err(Error::BadSequence);
        }
        let total = FRAME_HEADER.checked_add(len).ok_or(Error::TooLarge)?;
        if b.len() - pos < total { return Err(Error::ShortFrame); }
        pos += total;
    }
    Ok(Report { version: "D0SENC02", frames: seq, bytes: b.len(), authenticated: false })
}
pub fn inspect_file(path: &Path) -> Result<Report, Error> {
    let f = File::open(path)?;
    if f.metadata()?.len() > FILE_LIMIT { return Err(Error::TooLarge); }
    let mut b = Vec::new();
    f.take(FILE_LIMIT + 1).read_to_end(&mut b)?;
    inspect_bytes(&b)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn header() -> Vec<u8> {
        let mut b = vec![0u8; HEADER_SIZE];
        b[..8].copy_from_slice(b"D0SENC02");
        b
    }
    fn one_frame(seq: u64) -> Vec<u8> {
        let mut b = header();
        b.extend_from_slice(b"ENC2");
        b.extend_from_slice(&4u32.to_le_bytes());
        b.extend_from_slice(&seq.to_le_bytes());
        b.extend_from_slice(&[0u8; 28]);
        b.extend_from_slice(&[1,2,3,4]);
        b
    }
    #[test] fn empty_v2() {
        assert_eq!(inspect_bytes(&header()).unwrap().frames, 0);
        assert!(!inspect_bytes(&header()).unwrap().authenticated);
    }
    #[test] fn frame_v2() {
        assert_eq!(inspect_bytes(&one_frame(1)).unwrap().frames, 1);
    }
    #[test] fn reject_plaintext_v1() {
        assert_eq!(inspect_bytes(b"D0SDB001").unwrap_err(), Error::LegacyPlaintext);
    }
    #[test] fn reject_unknown() {
        assert_eq!(inspect_bytes(b"XXXXYYYY").unwrap_err(), Error::UnknownFormat);
    }
    #[test] fn reject_short_header() {
        assert_eq!(inspect_bytes(b"D0S").unwrap_err(), Error::ShortHeader);
    }
    #[test] fn reject_bad_marker() {
        let mut b=one_frame(1);b[56]=3;
        assert_eq!(inspect_bytes(&b).unwrap_err(),Error::BadMarker);
    }
    #[test] fn reject_large_length() {
        let mut b=one_frame(1);b[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(inspect_bytes(&b).unwrap_err(), Error::BadLength);
    }
    #[test] fn reject_truncated() {
        let mut b=one_frame(1);b.pop();
        assert_eq!(inspect_bytes(&b).unwrap_err(), Error::ShortFrame);
    }
    #[test] fn reject_bad_sequence() {
        assert_eq!(inspect_bytes(&one_frame(2)).unwrap_err(), Error::BadSequence);
    }
    #[test] fn reject_short_frame_header() {
        let mut b=header();b.push(1);
        assert_eq!(inspect_bytes(&b).unwrap_err(), Error::ShortFrame);
    }
}
