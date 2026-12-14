//! Crypto helpers ported from `src/utils/crypto.js`.
//! JS semantics replicated: standard MD5, MD5MD5 (hex slice [7..27] re-hashed),
//! SHA-224 hex over UTF-8, WHATWG forgiving `atob`, Latin-1 `btoa`,
//! XOR-with-repeating-secret base64 ("secret" encoding).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use md5::{Digest as _, Md5};
use sha2::Sha224;

/// MD5 digest bytes of raw input.
pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let out = Md5::digest(data);
    let mut r = [0u8; 16];
    r.copy_from_slice(&out);
    r
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// `pureMD5` for byte input.
pub fn pure_md5_hex(data: &[u8]) -> String {
    to_hex(&md5_bytes(data))
}

/// `pureMD5` for string input (UTF-8).
pub fn pure_md5_str(text: &str) -> String {
    pure_md5_hex(text.as_bytes())
}

/// `MD5MD5`: hex(MD5(text)), take chars [7..27], hex(MD5(that)).
pub fn md5_md5(text: &str) -> String {
    let first = pure_md5_str(text);
    let slice = &first[7..27];
    pure_md5_str(slice)
}

/// `sha224(s)`: lowercase hex SHA-224 over UTF-8 bytes of `s`.
pub fn sha224_hex(s: &str) -> String {
    let out = Sha224::digest(s.as_bytes());
    to_hex(&out)
}

pub fn sha224_bytes(s: &str) -> Vec<u8> {
    Sha224::digest(s.as_bytes()).to_vec()
}

/// Standard base64 with padding.
pub fn base64_encode(data: &[u8]) -> String {
    BASE64.encode(data)
}

/// WHATWG forgiving-base64 decode (`atob` semantics), returning raw bytes.
pub fn atob_forgiving(input: &str) -> Result<Vec<u8>, ()> {
    // 1. Remove all ASCII whitespace (tab, LF, FF, CR, space).
    let cleaned: String = input
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\x0C' | '\r' | ' '))
        .collect();
    let bytes = cleaned.as_bytes();
    // 2. Length % 4 == 1 -> error.
    if bytes.len() % 4 == 1 {
        return Err(());
    }
    // 3. Strip trailing '=' padding (2 if ends "==", else 1 if ends "=").
    let mut end = bytes.len();
    if bytes.len() % 4 == 0 {
        if end >= 2 && &bytes[end - 2..end] == b"==" {
            end -= 2;
        } else if end >= 1 && bytes[end - 1] == b'=' {
            end -= 1;
        }
    }
    let core = &bytes[..end];
    // 4. Every remaining char must be in the standard alphabet.
    for &b in core {
        if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
            return Err(());
        }
    }
    // 5. Pad and decode.
    let mut padded = core.to_vec();
    while padded.len() % 4 != 0 {
        padded.push(b'=');
    }
    BASE64.decode(&padded).map_err(|_| ())
}

/// `btoa` semantics: each char must be <= U+00FF (Latin-1 byte string).
pub fn btoa_latin1(s: &str) -> Result<String, ()> {
    let mut bytes = Vec::with_capacity(s.len());
    for c in s.chars() {
        let cp = c as u32;
        if cp > 0xFF {
            return Err(());
        }
        bytes.push(cp as u8);
    }
    Ok(BASE64.encode(&bytes))
}

/// `safeBtoa` with fallback string.
pub fn safe_btoa(s: &str, fallback: &str) -> String {
    btoa_latin1(s).unwrap_or_else(|_| fallback.to_string())
}

/// `safeAtob`: decode to a Latin-1-mapped JS string; fallback on error.
pub fn safe_atob(s: &str, fallback: &str) -> String {
    match atob_forgiving(s) {
        Ok(bytes) => bytes.iter().map(|&b| b as char).collect(),
        Err(()) => fallback.to_string(),
    }
}

/// Decode bytes as UTF-8 the way JS `TextDecoder('utf-8')` does:
/// invalid sequences become U+FFFD and a leading BOM is consumed.
pub fn decode_utf8_js(bytes: &[u8]) -> String {
    let (s, _, _) = encoding_rs::UTF_8.decode(bytes);
    s.into_owned()
}

/// Decode bytes as GB2312/GBK the way JS `TextDecoder('gb2312')` does.
pub fn decode_gb2312_js(bytes: &[u8]) -> String {
    let enc = encoding_rs::Encoding::for_label(b"gb2312").unwrap_or(encoding_rs::UTF_8);
    let (s, _, _) = enc.decode(bytes);
    s.into_owned()
}

fn xor_repeating(data: &mut [u8], key: &[u8]) {
    if key.is_empty() {
        return; // JS: i % 0 is NaN -> XOR 0 (identity)
    }
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % key.len()];
    }
}

/// `base64SecretEncode(plaintext, secret)`.
pub fn base64_secret_encode(plaintext: &str, secret: &str) -> String {
    let mut data = plaintext.as_bytes().to_vec();
    xor_repeating(&mut data, secret.as_bytes());
    BASE64.encode(&data)
}

/// `base64SecretDecode(encoded, secret)` — errors propagate like JS `atob`.
pub fn base64_secret_decode(encoded: &str, secret: &str) -> Result<String, ()> {
    let mut data = atob_forgiving(encoded)?;
    xor_repeating(&mut data, secret.as_bytes());
    Ok(decode_utf8_js(&data))
}

/// Hex helpers shared across modules.
pub fn hex_decode_16(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = (b[2 * i] as char).to_digit(16)? as u8;
        let lo = (b[2 * i + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}
