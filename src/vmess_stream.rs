//! VMess WS body stream state machines ported from `src/handlers/ws.js`
//! (`decryptVMessBody` + the VMess response socket).
//!
//! Deliberate divergence from JS: when a chunk is split across WS messages,
//! JS consumes Shake128 output for the length/padding before noticing the
//! chunk is incomplete (corrupting the stream). Here the computed
//! (padLen, len) pair is latched in `pending_len` and only the buffering
//! waits — the Shake sequence stays aligned.

use crate::vmess::{
    vmess_create_response_header, vmess_decrypt_chunk, vmess_encrypt_chunk, ParsedVmess,
    ShakeSizeParser,
};
use sha2::{Digest as _, Sha256};

pub struct VmessWsDecryptor {
    buffer: Vec<u8>,
    security: String,
    option: u8,
    body_key: Vec<u8>,
    body_iv: Vec<u8>,
    count: u32,
    shake: Option<ShakeSizeParser>,
    pending_len: Option<(usize, usize)>, // (pad_len, wire_len)
}

impl VmessWsDecryptor {
    pub fn new(parsed: &ParsedVmess) -> Self {
        let shake = if parsed.option & 0x04 != 0 || parsed.option & 0x08 != 0 {
            Some(ShakeSizeParser::new(&parsed.body_iv))
        } else {
            None
        };
        VmessWsDecryptor {
            buffer: Vec::new(),
            security: parsed.security.clone(),
            option: parsed.option,
            body_key: parsed.body_key.clone(),
            body_iv: parsed.body_iv.clone(),
            count: 0,
            shake,
            pending_len: None,
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.buffer.extend_from_slice(data);
        if self.security == "none" {
            return Ok(std::mem::take(&mut self.buffer));
        }
        let has_padding = self.option & 0x08 != 0;
        let mut plaintext = Vec::new();
        loop {
            if self.pending_len.is_none() {
                if self.buffer.len() < 2 {
                    break;
                }
                let pad_len = if has_padding && self.shake.is_some() {
                    self.shake.as_mut().unwrap().next_padding_len()
                } else {
                    0
                };
                let len = match self.shake.as_mut() {
                    Some(s) => s.decode([self.buffer[0], self.buffer[1]]) as usize,
                    None => ((self.buffer[0] as usize) << 8) | self.buffer[1] as usize,
                };
                if len == 0 {
                    self.buffer.clear();
                    break;
                }
                self.pending_len = Some((pad_len, len));
            }
            let (pad_len, len) = self.pending_len.unwrap();
            if self.buffer.len() < 2 + len {
                break;
            }
            let actual = len as i64 - pad_len as i64;
            self.pending_len = None;
            if actual <= 0 {
                self.buffer.drain(..2 + len);
                continue;
            }
            let actual = actual as usize;
            let chunk_data: Vec<u8> = self.buffer[2..2 + actual].to_vec();
            self.buffer.drain(..2 + len);
            let count = self.count;
            self.count += 1;
            let security = if self.security == "auto" {
                "aes-128-gcm"
            } else {
                self.security.as_str()
            };
            let decrypted =
                vmess_decrypt_chunk(&chunk_data, &self.body_key, &self.body_iv, count, security)
                    .map_err(|e| format!("VMess chunk decrypt failed: {}", e))?;
            if !decrypted.is_empty() {
                plaintext.extend_from_slice(&decrypted);
            }
        }
        Ok(plaintext)
    }
}

pub struct VmessWsEncryptor {
    body_key: Vec<u8>,
    body_iv: Vec<u8>,
    resp_body_key: [u8; 16],
    resp_body_iv: [u8; 16],
    security: String,
    option: u8,
    response_header: u8,
    resp_count: u32,
    resp_header_sent: bool,
    shake: Option<ShakeSizeParser>,
}

impl VmessWsEncryptor {
    pub fn new(parsed: &ParsedVmess) -> Self {
        let mut resp_body_key = [0u8; 16];
        resp_body_key.copy_from_slice(&Sha256::digest(&parsed.body_key)[..16]);
        let mut resp_body_iv = [0u8; 16];
        resp_body_iv.copy_from_slice(&Sha256::digest(&parsed.body_iv)[..16]);
        let shake = if parsed.option & 0x04 != 0 {
            Some(ShakeSizeParser::new(&resp_body_iv))
        } else {
            None
        };
        VmessWsEncryptor {
            body_key: parsed.body_key.clone(),
            body_iv: parsed.body_iv.clone(),
            resp_body_key,
            resp_body_iv,
            security: parsed.security.clone(),
            option: parsed.option,
            response_header: parsed.response_header,
            resp_count: 0,
            resp_header_sent: false,
            shake,
        }
    }

    /// Encrypt one send() call into WS packets (response header prepended to
    /// the first packet of the first non-empty send).
    pub fn encrypt(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        let mut header_bytes: Vec<u8> = Vec::new();
        if !self.resp_header_sent {
            self.resp_header_sent = true;
            header_bytes =
                vmess_create_response_header(self.response_header, &self.body_key, &self.body_iv);
        }
        const MAX_CHUNK_PLAIN: usize = 16384 - 16;
        let mut packets = Vec::new();
        let mut offset = 0usize;
        let mut first_in_send = true;
        while offset < data.len() {
            let end = (offset + MAX_CHUNK_PLAIN).min(data.len());
            let slice = &data[offset..end];
            offset = end;
            let packet: Vec<u8> = if self.security == "none" {
                let mut p = Vec::new();
                if first_in_send && !header_bytes.is_empty() {
                    p.extend_from_slice(&header_bytes);
                }
                p.extend_from_slice(slice);
                p
            } else {
                let pad_len = if self.shake.is_some() && self.option & 0x08 != 0 {
                    self.shake.as_mut().unwrap().next_padding_len()
                } else {
                    0
                };
                let security = if self.security == "auto" {
                    "aes-128-gcm"
                } else {
                    self.security.as_str()
                };
                let count = self.resp_count;
                self.resp_count += 1;
                let enc_chunk = vmess_encrypt_chunk(
                    slice,
                    &self.resp_body_key,
                    &self.resp_body_iv,
                    count,
                    security,
                )?;
                let len_to_encode = enc_chunk.len() + pad_len;
                let len_buf: [u8; 2] = match self.shake.as_mut() {
                    Some(s) => s.encode(len_to_encode as u16),
                    None => (len_to_encode as u16).to_be_bytes(),
                };
                let mut p = Vec::new();
                if first_in_send && !header_bytes.is_empty() {
                    p.extend_from_slice(&header_bytes);
                }
                p.extend_from_slice(&len_buf);
                p.extend_from_slice(&enc_chunk);
                if pad_len > 0 {
                    p.extend_from_slice(&crate::rng::random_bytes(pad_len));
                }
                p
            };
            packets.push(packet);
            first_in_send = false;
        }
        Ok(packets)
    }
}
