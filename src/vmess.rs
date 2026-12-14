//! VMess AEAD ported from `src/core/vmess.js` (Xray-core compatible):
//! recursive KDF, AuthID (AES-128-ECB), AEAD outer/inner headers,
//! Shake128 size masking + padding, chunk AEAD, response header, links.

use crate::crypto::{self, btoa_latin1, md5_bytes};
use crate::protocol::get_uuid_bytes;
use aes::cipher::{
    generic_array::GenericArray, BlockDecryptMut as _, BlockEncryptMut as _, KeyInit as _,
};
use aes::Aes128;
use aes_gcm::aead::Aead as _;
use aes_gcm::{Aes128Gcm, KeyInit as _, Nonce as GcmNonce};
use chacha20poly1305::aead::{Aead as _, Payload as ChaPayload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _, Nonce as ChaNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest as _, Sha256};
use sha3::{digest::ExtendableOutput as _, Shake128};
use std::io::Read as _;

pub const KDF_SALT_AUTH_ID: &str = "AES Auth ID Encryption";
pub const KDF_SALT_RESP_LEN_KEY: &str = "AEAD Resp Header Len Key";
pub const KDF_SALT_RESP_LEN_IV: &str = "AEAD Resp Header Len IV";
pub const KDF_SALT_RESP_PAYLOAD_KEY: &str = "AEAD Resp Header Key";
pub const KDF_SALT_RESP_PAYLOAD_IV: &str = "AEAD Resp Header IV";
pub const KDF_SALT_VMESS_KDF: &[u8] = b"VMess AEAD KDF";
pub const KDF_SALT_HEADER_KEY: &str = "VMess Header AEAD Key";
pub const KDF_SALT_HEADER_IV: &str = "VMess Header AEAD Nonce";
pub const KDF_SALT_HEADER_LEN_KEY: &str = "VMess Header AEAD Key_Length";
pub const KDF_SALT_HEADER_LEN_IV: &str = "VMess Header AEAD Nonce_Length";
const CMD_KEY_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key any len");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
    let mut k = key.to_vec();
    if k.len() > 64 {
        k = Sha256::digest(&k).to_vec();
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..k.len() {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    (ipad, opad)
}

/// Recursive KDF hasher-chain digest D(data) for `paths` (outermost = last).
fn kdf_chain(paths: &[&[u8]], data: &[u8]) -> [u8; 32] {
    match paths.split_last() {
        None => hmac_sha256(KDF_SALT_VMESS_KDF, data),
        Some((last, init)) => {
            let (ipad, opad) = hmac_pads(last);
            let mut inner_data = Vec::with_capacity(64 + data.len());
            inner_data.extend_from_slice(&ipad);
            inner_data.extend_from_slice(data);
            let inner = kdf_chain(init, &inner_data);
            let mut outer_data = Vec::with_capacity(64 + 32);
            outer_data.extend_from_slice(&opad);
            outer_data.extend_from_slice(&inner);
            kdf_chain(init, &outer_data)
        }
    }
}

/// `vmessKDF(keyBytes, ...paths)` — paths are byte strings (UTF-8 for &str).
pub fn vmess_kdf(key_bytes: &[u8], paths: &[&[u8]]) -> [u8; 32] {
    kdf_chain(paths, key_bytes)
}

pub fn vmess_kdf16(key_bytes: &[u8], paths: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key_bytes, paths);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

pub fn get_cmd_key(uuid_str: &str) -> Result<[u8; 16], String> {
    let uuid_bytes = get_uuid_bytes(uuid_str).ok_or("Invalid UUID for CmdKey")?;
    let mut combined = Vec::with_capacity(16 + CMD_KEY_SALT.len());
    combined.extend_from_slice(&uuid_bytes);
    combined.extend_from_slice(CMD_KEY_SALT);
    Ok(md5_bytes(&combined))
}

// ---------------------------------------------------------------- CRC32 / FNV

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = build_crc32_table();

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc = CRC32_TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}

pub fn fnv1a(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

// ---------------------------------------------------------------- AES helpers

fn aes_gcm_encrypt(key: &[u8], nonce12: &[u8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = Aes128Gcm::new_from_slice(key).expect("aes128 key");
    let nonce = GcmNonce::from_slice(nonce12);
    cipher
        .encrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("aes-gcm encrypt")
}

fn aes_gcm_decrypt(
    key: &[u8],
    nonce12: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let nonce = GcmNonce::from_slice(nonce12);
    cipher
        .decrypt(
            nonce,
            aes_gcm::aead::Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "operation failed".to_string())
}

fn aes_ecb_encrypt_block(key16: &[u8; 16], block: &mut [u8; 16]) {
    let mut cipher = Aes128::new_from_slice(key16).expect("aes128 key");
    let ga = GenericArray::from_mut_slice(block);
    cipher.encrypt_block_mut(ga);
}

fn aes_ecb_decrypt_block(key16: &[u8; 16], block: &mut [u8; 16]) {
    let mut cipher = Aes128::new_from_slice(key16).expect("aes128 key");
    let ga = GenericArray::from_mut_slice(block);
    cipher.decrypt_block_mut(ga);
}

// ---------------------------------------------------------------- AuthID

#[derive(Debug, Clone)]
pub struct DecodedAuthId {
    pub time_sec: i64,
    pub rand: [u8; 4],
    pub crc: u32,
}

pub fn create_auth_id(cmd_key: &[u8], time_sec: i64) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&time_sec.to_be_bytes());
    let rand = crate::rng::random_bytes(4);
    plain[8..12].copy_from_slice(&rand);
    let crc = crc32(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());
    let key = vmess_kdf16(cmd_key, &[KDF_SALT_AUTH_ID.as_bytes()]);
    aes_ecb_encrypt_block(&key, &mut plain);
    plain
}

pub fn decode_auth_id(auth_id: &[u8], cmd_key: &[u8]) -> Option<DecodedAuthId> {
    if auth_id.len() < 16 {
        return None;
    }
    let key = vmess_kdf16(cmd_key, &[KDF_SALT_AUTH_ID.as_bytes()]);
    let mut pt = [0u8; 16];
    pt.copy_from_slice(&auth_id[..16]);
    aes_ecb_decrypt_block(&key, &mut pt);
    let mut t = [0u8; 8];
    t.copy_from_slice(&pt[..8]);
    let time_sec = i64::from_be_bytes(t);
    let mut r = [0u8; 4];
    r.copy_from_slice(&pt[8..12]);
    let mut c = [0u8; 4];
    c.copy_from_slice(&pt[12..16]);
    let crc = u32::from_be_bytes(c);
    if crc32(&pt[..12]) != crc {
        return None;
    }
    Some(DecodedAuthId {
        time_sec,
        rand: r,
        crc,
    })
}

// ---------------------------------------------------------------- Shake128 size parser

pub struct ShakeSizeParser {
    reader: Box<dyn std::io::Read>,
}

impl ShakeSizeParser {
    pub fn new(nonce: &[u8]) -> Self {
        use sha3::digest::Update as _;
        let mut hasher = Shake128::default();
        hasher.update(nonce);
        ShakeSizeParser {
            reader: Box::new(hasher.finalize_xof()),
        }
    }

    pub fn next(&mut self) -> u16 {
        let mut b = [0u8; 2];
        let _ = self.reader.read_exact(&mut b);
        ((b[0] as u16) << 8) | b[1] as u16
    }

    pub fn decode(&mut self, b: [u8; 2]) -> u16 {
        let mask = self.next();
        let size = ((b[0] as u16) << 8) | b[1] as u16;
        mask ^ size
    }

    pub fn encode(&mut self, size: u16) -> [u8; 2] {
        let mask = self.next();
        let masked = mask ^ size;
        masked.to_be_bytes()
    }

    pub fn next_padding_len(&mut self) -> usize {
        (self.next() % 64) as usize
    }
}

// ---------------------------------------------------------------- AEAD header

pub struct OpenedHeader {
    pub header: Vec<u8>,
    pub remaining: Vec<u8>,
    pub consumed: usize, // relative to post-AuthID input
    pub nonce: Vec<u8>,
}

fn header_len_keys(cmd_key: &[u8], auth_id: &[u8], nonce: &[u8]) -> ([u8; 16], [u8; 12]) {
    let len_key = vmess_kdf16(
        cmd_key,
        &[KDF_SALT_HEADER_LEN_KEY.as_bytes(), auth_id, nonce],
    );
    let full = vmess_kdf(
        cmd_key,
        &[KDF_SALT_HEADER_LEN_IV.as_bytes(), auth_id, nonce],
    );
    let mut n = [0u8; 12];
    n.copy_from_slice(&full[..12]);
    (len_key, n)
}

fn header_keys(cmd_key: &[u8], auth_id: &[u8], nonce: &[u8]) -> ([u8; 16], [u8; 12]) {
    let key = vmess_kdf16(cmd_key, &[KDF_SALT_HEADER_KEY.as_bytes(), auth_id, nonce]);
    let full = vmess_kdf(cmd_key, &[KDF_SALT_HEADER_IV.as_bytes(), auth_id, nonce]);
    let mut n = [0u8; 12];
    n.copy_from_slice(&full[..12]);
    (key, n)
}

/// `openVMessAEADHeader` over the bytes after the 16-byte AuthID.
pub fn open_vmess_aead_header(cmd_key: &[u8], auth_id: &[u8], data: &[u8]) -> Option<OpenedHeader> {
    if data.len() < 18 + 8 {
        return None;
    }
    let (len_key, len_nonce) = header_len_keys(cmd_key, auth_id, &data[18..26]);
    let len_pt = aes_gcm_decrypt(&len_key, &len_nonce, &data[..18], auth_id).ok()?;
    if len_pt.len() < 2 {
        return None;
    }
    let header_len = ((len_pt[0] as usize) << 8) | len_pt[1] as usize;
    if header_len == 0 || header_len > 4096 {
        return None;
    }
    let rest = &data[26..];
    if rest.len() < header_len + 16 {
        return None;
    }
    let (h_key, h_nonce) = header_keys(cmd_key, auth_id, &data[18..26]);
    let header_pt = aes_gcm_decrypt(&h_key, &h_nonce, &rest[..header_len + 16], auth_id).ok()?;
    Some(OpenedHeader {
        header: header_pt,
        remaining: rest[header_len + 16..].to_vec(),
        consumed: 18 + 8 + header_len + 16,
        nonce: data[18..26].to_vec(),
    })
}

/// `sealVMessAEADHeader` (client side; used by tests).
pub fn seal_vmess_aead_header(
    cmd_key: &[u8],
    header_bytes: &[u8],
    auth_id: Option<&[u8]>,
    nonce: Option<&[u8]>,
    now_sec: i64,
) -> Vec<u8> {
    let owned_auth: Vec<u8>;
    let final_auth: &[u8] = match auth_id {
        Some(a) => a,
        None => {
            owned_auth = create_auth_id(cmd_key, now_sec).to_vec();
            &owned_auth
        }
    };
    let owned_nonce: Vec<u8>;
    let final_nonce: &[u8] = match nonce {
        Some(n) => n,
        None => {
            owned_nonce = crate::rng::random_bytes(8);
            &owned_nonce
        }
    };
    let len_plain = [(header_bytes.len() >> 8) as u8, header_bytes.len() as u8];
    let (len_key, len_nonce) = header_len_keys(cmd_key, final_auth, final_nonce);
    let enc_len = aes_gcm_encrypt(&len_key, &len_nonce, &len_plain, final_auth);
    let (h_key, h_nonce) = header_keys(cmd_key, final_auth, final_nonce);
    let enc_header = aes_gcm_encrypt(&h_key, &h_nonce, header_bytes, final_auth);

    let mut out = Vec::with_capacity(16 + enc_len.len() + 8 + enc_header.len());
    out.extend_from_slice(final_auth);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(final_nonce);
    out.extend_from_slice(&enc_header);
    out
}

// ---------------------------------------------------------------- Inner header

#[derive(Debug, Clone)]
pub struct VmessInnerHeader {
    pub body_iv: Vec<u8>,
    pub body_key: Vec<u8>,
    pub response_header: u8,
    pub option: u8,
    pub security: &'static str,
    pub security_code: u8,
    pub command: u8,
    pub port: u16,
    pub address: String,
    pub is_udp: bool,
    pub is_mux: bool,
}

pub fn parse_vmess_inner_header(h: &[u8]) -> Option<VmessInnerHeader> {
    if h.len() < 38 {
        return None;
    }
    let mut off = 0usize;
    let version = h[off];
    off += 1;
    if version != 1 {
        return None;
    }
    let body_iv = h[off..off + 16].to_vec();
    off += 16;
    let body_key = h[off..off + 16].to_vec();
    off += 16;
    let response_header = h[off];
    off += 1;
    let option = h[off];
    off += 1;
    let sec_byte = h[off];
    off += 1;
    let padding_len = ((sec_byte >> 4) & 0x0f) as usize;
    let security_code = sec_byte & 0x0f;
    off += 1; // reserved (ignored even if nonzero)
    let command = h[off];
    off += 1;
    if command != 1 && command != 2 && command != 3 {
        return None;
    }
    if h.len() < off + 2 + 1 {
        return None;
    }
    let port = ((h[off] as u16) << 8) | h[off + 1] as u16;
    off += 2;
    let atype = h[off];
    off += 1;
    let address: String = match atype {
        1 => {
            if h.len() < off + 4 {
                return None;
            }
            let a = format!("{}.{}.{}.{}", h[off], h[off + 1], h[off + 2], h[off + 3]);
            off += 4;
            a
        }
        2 => {
            if h.len() < off + 1 {
                return None;
            }
            let alen = h[off] as usize;
            off += 1;
            if h.len() < off + alen {
                return None;
            }
            let a = crate::crypto::decode_utf8_js(&h[off..off + alen]);
            off += alen;
            a
        }
        3 => {
            if h.len() < off + 16 {
                return None;
            }
            let a = crate::protocol::format_ipv6(&h[off..off + 16]);
            off += 16;
            a
        }
        _ => return None,
    };
    if padding_len > 0 {
        if h.len() < off + padding_len {
            return None;
        }
        off += padding_len;
    }
    if h.len() < off + 4 {
        return None;
    }
    let expected = u32::from_be_bytes([h[off], h[off + 1], h[off + 2], h[off + 3]]);
    if fnv1a(&h[..off]) != expected {
        return None;
    }
    let security = match security_code {
        0 | 1 | 2 => "auto",
        3 => "aes-128-gcm",
        4 => "chacha20-poly1305",
        5 => "none",
        _ => "unknown",
    };
    Some(VmessInnerHeader {
        body_iv,
        body_key,
        response_header,
        option,
        security,
        security_code,
        command,
        port,
        address,
        is_udp: command == 2,
        is_mux: command == 3,
    })
}

#[derive(Debug, Clone)]
pub struct ParsedVmess {
    pub address: String,
    pub port: u16,
    pub is_udp: bool,
    pub security: String,
    pub option: u8,
    pub body_key: Vec<u8>,
    pub body_iv: Vec<u8>,
    pub response_header: u8,
    pub raw_client_data: Vec<u8>,
    pub consumed: usize,
    pub auth_id: Vec<u8>,
    pub nonce: Vec<u8>,
}

/// `parseVMessRequest(chunk, uuidStr)` with caller-supplied `now_sec`
/// (300-second window, as in core).
pub fn parse_vmess_request(
    data: &[u8],
    uuid_str: &str,
    now_sec: i64,
) -> Result<ParsedVmess, String> {
    if data.len() < 16 {
        return Err("VMess data too short".to_string());
    }
    let auth_id = &data[..16];
    let rest = &data[16..];
    let cmd_key = match get_cmd_key(uuid_str) {
        Ok(k) => k,
        Err(e) => return Err(e),
    };
    let decoded = decode_auth_id(auth_id, &cmd_key).ok_or("VMess AuthID invalid")?;
    if (decoded.time_sec - now_sec).abs() > 300 {
        return Err("VMess AuthID timestamp expired".to_string());
    }
    let outer = open_vmess_aead_header(&cmd_key, auth_id, rest).ok_or("VMess AEAD open failed")?;
    let inner = parse_vmess_inner_header(&outer.header).ok_or("VMess inner header invalid")?;
    if inner.is_mux {
        return Err("Mux not supported".to_string());
    }
    if inner.security == "unknown" {
        return Err("Unknown VMess security".to_string());
    }
    let security = if inner.security == "auto" {
        "aes-128-gcm".to_string()
    } else {
        inner.security.to_string()
    };
    Ok(ParsedVmess {
        address: inner.address.clone(),
        port: inner.port,
        is_udp: inner.is_udp,
        security,
        option: inner.option,
        body_key: inner.body_key,
        body_iv: inner.body_iv,
        response_header: inner.response_header,
        consumed: 16 + outer.consumed,
        raw_client_data: outer.remaining,
        auth_id: auth_id.to_vec(),
        nonce: outer.nonce,
    })
}

// ---------------------------------------------------------------- Body chunks

pub fn generate_chacha_key(key16: &[u8]) -> [u8; 32] {
    let m1 = md5_bytes(key16);
    let m2 = md5_bytes(&m1);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&m1);
    out[16..].copy_from_slice(&m2);
    out
}

pub fn get_chunk_nonce(nonce16: &[u8], count: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    let n = nonce16.len().min(12);
    out[..n].copy_from_slice(&nonce16[..n]);
    out[0] = ((count >> 8) & 0xff) as u8;
    out[1] = (count & 0xff) as u8;
    out
}

pub fn vmess_decrypt_chunk(
    chunk: &[u8],
    body_key: &[u8],
    body_iv: &[u8],
    count: u32,
    security: &str,
) -> Result<Vec<u8>, String> {
    if security == "none" {
        return Ok(chunk.to_vec());
    }
    let nonce = get_chunk_nonce(body_iv, count);
    match security {
        "aes-128-gcm" | "auto" => aes_gcm_decrypt(body_key, &nonce, chunk, b""),
        "chacha20-poly1305" => {
            let key = generate_chacha_key(body_key);
            let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
            cipher
                .decrypt(
                    ChaNonce::from_slice(&nonce),
                    ChaPayload {
                        msg: chunk,
                        aad: b"",
                    },
                )
                .map_err(|_| "ChaCha20-Poly1305 authentication failed".to_string())
        }
        other => Err(format!("Unsupported VMess security: {}", other)),
    }
}

pub fn vmess_encrypt_chunk(
    plaintext: &[u8],
    body_key: &[u8],
    body_iv: &[u8],
    count: u32,
    security: &str,
) -> Result<Vec<u8>, String> {
    if security == "none" {
        return Ok(plaintext.to_vec());
    }
    let nonce = get_chunk_nonce(body_iv, count);
    match security {
        "aes-128-gcm" | "auto" => Ok(aes_gcm_encrypt(body_key, &nonce, plaintext, b"")),
        "chacha20-poly1305" => {
            let key = generate_chacha_key(body_key);
            let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
            cipher
                .encrypt(
                    ChaNonce::from_slice(&nonce),
                    ChaPayload {
                        msg: plaintext,
                        aad: b"",
                    },
                )
                .map_err(|e| e.to_string())
        }
        other => Err(format!("Unsupported VMess security: {}", other)),
    }
}

/// Core `vmessBodyReader` semantics over a complete buffer: padding length is
/// consumed before decode; padding bytes are stripped from the decrypted tail.
pub fn vmess_body_read_all(
    buffer: &[u8],
    body_key: &[u8],
    body_iv: &[u8],
    security: &str,
    option: u8,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut count: u32 = 0;
    let has_mask = option & 0x04 != 0;
    let has_padding = option & 0x08 != 0;
    let mut shake = if has_mask || has_padding {
        Some(ShakeSizeParser::new(body_iv))
    } else {
        None
    };
    while offset + 2 <= buffer.len() {
        let pad_len = if has_padding {
            shake.as_mut().map(|s| s.next_padding_len()).unwrap_or(0)
        } else {
            0
        };
        let len = match shake.as_mut() {
            Some(s) => s.decode([buffer[offset], buffer[offset + 1]]) as usize,
            None => ((buffer[offset] as usize) << 8) | buffer[offset + 1] as usize,
        };
        offset += 2;
        if len == 0 {
            break;
        }
        if offset + len > buffer.len() {
            break;
        }
        let chunk = &buffer[offset..offset + len];
        offset += len;
        let mut decrypted = vmess_decrypt_chunk(chunk, body_key, body_iv, count, security)
            .map_err(|e| format!("VMess body decrypt failed at count {}: {}", count, e))?;
        count += 1;
        if pad_len > 0 && decrypted.len() >= pad_len {
            decrypted.truncate(decrypted.len() - pad_len);
        }
        out.extend_from_slice(&decrypted);
    }
    Ok(out)
}

pub fn vmess_create_response_header(
    response_header_byte: u8,
    body_key: &[u8],
    body_iv: &[u8],
) -> Vec<u8> {
    let key_hash = Sha256::digest(body_key);
    let iv_hash = Sha256::digest(body_iv);
    let resp_key = &key_hash[..16];
    let resp_iv = &iv_hash[..16];
    let len_key = vmess_kdf16(resp_key, &[KDF_SALT_RESP_LEN_KEY.as_bytes()]);
    let len_nonce_full = vmess_kdf(resp_iv, &[KDF_SALT_RESP_LEN_IV.as_bytes()]);
    let payload_key = vmess_kdf16(resp_key, &[KDF_SALT_RESP_PAYLOAD_KEY.as_bytes()]);
    let payload_nonce_full = vmess_kdf(resp_iv, &[KDF_SALT_RESP_PAYLOAD_IV.as_bytes()]);

    let plain_header = [response_header_byte, 0x00, 0x00, 0x00];
    let len_plain = [(plain_header.len() >> 8) as u8, plain_header.len() as u8];
    let len_ct = aes_gcm_encrypt(&len_key, &len_nonce_full[..12], &len_plain, b"");
    let payload_ct = aes_gcm_encrypt(&payload_key, &payload_nonce_full[..12], &plain_header, b"");
    let mut out = Vec::with_capacity(len_ct.len() + payload_ct.len());
    out.extend_from_slice(&len_ct);
    out.extend_from_slice(&payload_ct);
    out
}

// ---------------------------------------------------------------- Link generation

pub struct VmessLinkParams {
    pub host: String,
    pub port: String,
    pub uuid: String,
    pub security: String,
    pub net: String,
    pub path: String,
    pub host_header: String,
    pub tls: String,
    pub sni: String,
    pub fp: String,
    pub ps: String,
}

pub fn generate_vmess_link(p: &VmessLinkParams) -> String {
    // JS: btoa(JSON.stringify(...)) — key order preserved.
    let mut obj = serde_json::Map::new();
    obj.insert("v".into(), serde_json::Value::String("2".into()));
    obj.insert(
        "ps".into(),
        serde_json::Value::String(if p.ps.is_empty() {
            format!("{}:{}", p.host, p.port)
        } else {
            p.ps.clone()
        }),
    );
    obj.insert("add".into(), serde_json::Value::String(p.host.clone()));
    obj.insert("port".into(), serde_json::Value::String(p.port.clone()));
    obj.insert("id".into(), serde_json::Value::String(p.uuid.clone()));
    obj.insert("aid".into(), serde_json::Value::String("0".into()));
    obj.insert("scy".into(), serde_json::Value::String(p.security.clone()));
    obj.insert("net".into(), serde_json::Value::String(p.net.clone()));
    obj.insert("type".into(), serde_json::Value::String("none".into()));
    obj.insert(
        "host".into(),
        serde_json::Value::String(if p.host_header.is_empty() {
            p.host.clone()
        } else {
            p.host_header.clone()
        }),
    );
    obj.insert("path".into(), serde_json::Value::String(p.path.clone()));
    obj.insert("tls".into(), serde_json::Value::String(p.tls.clone()));
    obj.insert(
        "sni".into(),
        serde_json::Value::String(if p.sni.is_empty() {
            p.host.clone()
        } else {
            p.sni.clone()
        }),
    );
    obj.insert("alpn".into(), serde_json::Value::String(String::new()));
    obj.insert("fp".into(), serde_json::Value::String(p.fp.clone()));
    let json = serde_json::Value::Object(obj).to_string();
    let b64 = match btoa_latin1(&json) {
        Ok(b) => b,
        Err(_) => crypto::base64_encode(json.as_bytes()),
    };
    format!("vmess://{}", b64)
}
