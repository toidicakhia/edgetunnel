//! Shadowsocks WS stream state machines ported from `src/handlers/ws.js`:
//! inbound decryptor with garbage-prefix alignment scan and one-shot rekey,
//! outbound encryptor.

use crate::protocol::{
    ss_aead_decrypt, ss_aead_encrypt, ss_cipher_by_method, ss_derive_master_key,
    ss_derive_session_key, SsCipher, SS_AEAD_TAG_LENGTH, SS_CIPHER_AES128, SS_SUPPORTED_CIPHERS,
};

pub struct SsInboundDecryptor {
    password: String,
    request_method: String,
    preferred: SsCipher,
    candidates: Vec<SsCipher>,
    buffer: Vec<u8>,
    has_salt: bool,
    wait_payload_len: Option<usize>,
    decrypt_key: Vec<u8>,
    nonce: [u8; 12],
    cipher: Option<SsCipher>,
    last_length_cipher: Vec<u8>,
}

pub struct SsFeedResult {
    pub plaintext_chunks: Vec<Vec<u8>>,
    /// True when a mid-stream rekey reset occurred during this feed; the
    /// handler must drop its outbound encryptor and established-target state.
    pub rekeyed: bool,
}

impl SsInboundDecryptor {
    pub fn new(password: &str, request_method_lower: &str) -> Self {
        let preferred = ss_cipher_by_method(request_method_lower).unwrap_or(SS_CIPHER_AES128);
        let mut candidates = vec![preferred];
        for c in SS_SUPPORTED_CIPHERS {
            if c.method != preferred.method {
                candidates.push(c);
            }
        }
        SsInboundDecryptor {
            password: password.to_string(),
            request_method: request_method_lower.to_string(),
            preferred,
            candidates,
            buffer: Vec::new(),
            has_salt: false,
            wait_payload_len: None,
            decrypt_key: Vec::new(),
            nonce: [0u8; 12],
            cipher: None,
            last_length_cipher: Vec::new(),
        }
    }

    pub fn cipher(&self) -> Option<SsCipher> {
        self.cipher
    }

    fn reset(&mut self) {
        self.has_salt = false;
        self.wait_payload_len = None;
        self.decrypt_key = Vec::new();
        self.nonce = [0u8; 12];
        self.cipher = None;
    }

    /// Returns Ok(true) when handshake committed, Ok(false) when more data
    /// is needed, Err(message) at the failure threshold.
    fn init_inbound(&mut self) -> Result<bool, String> {
        let length_cipher_total = 2 + SS_AEAD_TAG_LENGTH;
        let max_salt_len = self
            .candidates
            .iter()
            .map(|c| c.salt_len)
            .max()
            .unwrap_or(16);
        let min_salt_len = self
            .candidates
            .iter()
            .map(|c| c.salt_len)
            .min()
            .unwrap_or(16);
        let max_align = 16usize;
        let max_scannable = max_align.min(
            self.buffer
                .len()
                .saturating_sub(length_cipher_total + min_salt_len),
        );
        for offset in 0..=max_scannable {
            for cipher in self.candidates.clone() {
                let init_min = offset + cipher.salt_len + length_cipher_total;
                if self.buffer.len() < init_min {
                    continue;
                }
                let salt: Vec<u8> = self.buffer[offset..offset + cipher.salt_len].to_vec();
                let length_cipher: Vec<u8> =
                    self.buffer[offset + cipher.salt_len..init_min].to_vec();
                let master = ss_derive_master_key(&self.password, cipher.key_len);
                let key = ss_derive_session_key(&cipher, &master, &salt);
                let mut nonce = [0u8; 12];
                if let Ok(plain) = ss_aead_decrypt(&key, &mut nonce, &length_cipher) {
                    if plain.len() != 2 {
                        continue;
                    }
                    let payload_len = ((plain[0] as usize) << 8) | plain[1] as usize;
                    if payload_len > cipher.max_chunk {
                        continue;
                    }
                    self.buffer.drain(..init_min);
                    self.decrypt_key = key;
                    self.nonce = nonce;
                    self.wait_payload_len = Some(payload_len);
                    self.cipher = Some(cipher);
                    self.has_salt = true;
                    return Ok(true);
                }
            }
        }
        let threshold = max_salt_len + length_cipher_total + max_align;
        if self.buffer.len() >= threshold {
            let enc = if self.request_method.is_empty() {
                "auto"
            } else {
                self.request_method.as_str()
            };
            let cand = self
                .candidates
                .iter()
                .map(|c| c.method)
                .collect::<Vec<_>>()
                .join("/");
            return Err(format!(
                "SS handshake decrypt failed (enc={}, candidates={})",
                enc, cand
            ));
        }
        Ok(false)
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Result<SsFeedResult, String> {
        self.buffer.extend_from_slice(chunk);
        let mut plaintext_chunks: Vec<Vec<u8>> = Vec::new();
        let mut rekeyed = false;
        if !self.has_salt {
            if !self.init_inbound()? {
                return Ok(SsFeedResult {
                    plaintext_chunks,
                    rekeyed,
                });
            }
        }
        let mut rekey_attempted = false;
        loop {
            if self.wait_payload_len.is_none() {
                let total = 2 + SS_AEAD_TAG_LENGTH;
                if self.buffer.len() < total {
                    break;
                }
                let length_cipher: Vec<u8> = self.buffer.drain(..total).collect();
                self.last_length_cipher = length_cipher.clone();
                let cipher = self.cipher.unwrap_or(self.preferred);
                let mut nonce = self.nonce;
                let result = ss_aead_decrypt(&self.decrypt_key.clone(), &mut nonce, &length_cipher);
                let mut failed = false;
                let mut payload_len = 0usize;
                match result {
                    Ok(p) if p.len() == 2 => {
                        payload_len = ((p[0] as usize) << 8) | p[1] as usize;
                        if payload_len > cipher.max_chunk {
                            failed = true;
                        } else {
                            self.nonce = nonce;
                        }
                    }
                    _ => failed = true,
                }
                if failed {
                    if rekey_attempted {
                        return Err("SS length decrypt failed".to_string());
                    }
                    rekey_attempted = true;
                    rekeyed = true;
                    let mut new_buffer = length_cipher.clone();
                    new_buffer.extend_from_slice(&self.buffer);
                    self.buffer = new_buffer;
                    self.reset();
                    if !self.init_inbound()? {
                        return Ok(SsFeedResult {
                            plaintext_chunks,
                            rekeyed,
                        });
                    }
                    continue;
                }
                self.wait_payload_len = Some(payload_len);
            }
            let wait_len = self.wait_payload_len.unwrap();
            let total = wait_len + SS_AEAD_TAG_LENGTH;
            if self.buffer.len() < total {
                break;
            }
            let payload_cipher: Vec<u8> = self.buffer.drain(..total).collect();
            let mut nonce = self.nonce;
            match ss_aead_decrypt(&self.decrypt_key.clone(), &mut nonce, &payload_cipher) {
                Ok(plain) => {
                    self.nonce = nonce;
                    plaintext_chunks.push(plain);
                    self.wait_payload_len = None;
                }
                Err(_) => {
                    if rekey_attempted {
                        return Err("SS payload decrypt failed".to_string());
                    }
                    rekey_attempted = true;
                    rekeyed = true;
                    let mut new_buffer = payload_cipher.clone();
                    new_buffer.extend_from_slice(&self.last_length_cipher.clone());
                    new_buffer.extend_from_slice(&self.buffer.clone());
                    self.buffer = new_buffer;
                    self.reset();
                    if !self.init_inbound()? {
                        return Ok(SsFeedResult {
                            plaintext_chunks,
                            rekeyed,
                        });
                    }
                    continue;
                }
            }
        }
        Ok(SsFeedResult {
            plaintext_chunks,
            rekeyed,
        })
    }
}

pub struct SsOutboundEncryptor {
    cipher: SsCipher,
    session_key: Vec<u8>,
    nonce: [u8; 12],
    salt: Vec<u8>,
    salt_sent: bool,
}

impl SsOutboundEncryptor {
    pub fn new(password: &str, cipher: SsCipher) -> Self {
        let master = ss_derive_master_key(password, cipher.key_len);
        let salt = crate::rng::random_bytes(cipher.salt_len);
        let session_key = ss_derive_session_key(&cipher, &master, &salt);
        SsOutboundEncryptor {
            cipher,
            session_key,
            nonce: [0u8; 12],
            salt,
            salt_sent: false,
        }
    }

    /// Encrypt data into wire packets (salt first on the initial call, then
    /// one `[len][payload]` frame per maxChunk piece).
    pub fn encrypt(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let mut packets = Vec::new();
        if !self.salt_sent {
            packets.push(self.salt.clone());
            self.salt_sent = true;
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + self.cipher.max_chunk).min(data.len());
            let payload = &data[offset..end];
            let len_plain = [(payload.len() >> 8) as u8, payload.len() as u8];
            let mut n = self.nonce;
            let len_cipher = ss_aead_encrypt(&self.session_key.clone(), &mut n, &len_plain)?;
            self.nonce = n;
            let mut n2 = self.nonce;
            let payload_cipher = ss_aead_encrypt(&self.session_key.clone(), &mut n2, payload)?;
            self.nonce = n2;
            let mut frame = Vec::with_capacity(len_cipher.len() + payload_cipher.len());
            frame.extend_from_slice(&len_cipher);
            frame.extend_from_slice(&payload_cipher);
            packets.push(frame);
            offset = end;
        }
        Ok(packets)
    }
}

pub fn ss_encryption_failed_close_worthy(msg: &str) -> bool {
    msg.contains("Decryption failed")
        || msg.contains("SS handshake decrypt failed")
        || msg.contains("SS length decrypt failed")
        || msg.contains("SS payload decrypt failed")
}
