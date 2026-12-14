//! Protocol parsing ported from `src/core/protocol.js`:
//! VLESS, Trojan (incl. password hashes + proxy chaining helpers),
//! Trojan-UDP stream framing, and Shadowsocks AEAD primitives.

use crate::crypto::{self, decode_utf8_js};
use crate::network::strip_ipv6_brackets;
use aes_gcm::aead::Aead as _;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit as _, Nonce as GcmNonce};
use hmac::{Hmac, Mac};
use sha1::Sha1;

pub fn format_ipv6(data: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(8);
    for i in 0..8 {
        let v = ((data[2 * i] as u16) << 8) | data[2 * i + 1] as u16;
        parts.push(format!("{:x}", v));
    }
    parts.join(":")
}

pub fn decode_domain(bytes: &[u8]) -> String {
    decode_utf8_js(bytes)
}

// ---------------------------------------------------------------- UUID

pub fn read_hex_nibble(code: u32) -> i32 {
    if (48..=57).contains(&code) {
        return (code - 48) as i32;
    }
    let c = code | 32;
    if (97..=102).contains(&c) {
        return (c - 87) as i32;
    }
    -1
}

pub fn get_uuid_bytes(uuid: &str) -> Option<[u8; 16]> {
    let clean: String = uuid.chars().filter(|&c| c != '-').collect();
    if clean.len() != 32 {
        return None;
    }
    let codes: Vec<u32> = clean.chars().map(|c| c as u32).collect();
    let mut bytes = [0u8; 16];
    for i in 0..16 {
        let hi = read_hex_nibble(codes[2 * i]);
        let lo = read_hex_nibble(codes[2 * i + 1]);
        if hi < 0 || lo < 0 {
            return None;
        }
        bytes[i] = ((hi as u8) << 4) | (lo as u8);
    }
    Some(bytes)
}

pub fn uuid_bytes_match(data: &[u8], offset: usize, uuid: &str) -> bool {
    let Some(expected) = get_uuid_bytes(uuid) else {
        return false;
    };
    if data.len() < offset + 16 {
        return false;
    }
    &data[offset..offset + 16] == expected.as_slice()
}

pub fn is_valid_uuid_v4(s: &str) -> bool {
    // ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    let hex = |c: u8| c.is_ascii_hexdigit();
    (0..8).all(|i| hex(b[i]))
        && b[8] == b'-'
        && (9..13).all(|i| hex(b[i]))
        && b[13] == b'-'
        && b[14] == b'4'
        && (15..18).all(|i| hex(b[i]))
        && b[18] == b'-'
        && matches!(b[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B')
        && (20..23).all(|i| hex(b[i]))
        && b[23] == b'-'
        && (24..36).all(|i| hex(b[i]))
}

// ---------------------------------------------------------------- VLESS

#[derive(Debug, Clone)]
pub struct ParsedVless {
    pub address_type: u8,
    pub port: u16,
    pub hostname: String,
    pub is_udp: bool,
    pub raw_client_data: Vec<u8>,
    pub version: u8,
}

pub fn parse_vless_request(data: &[u8], token: &str) -> Result<ParsedVless, String> {
    let length = data.len();
    if length < 24 {
        return Err("Invalid data".to_string());
    }
    let version = data[0];
    if !uuid_bytes_match(data, 1, token) {
        return Err("Invalid uuid".to_string());
    }
    let opt_len = data[17] as usize;
    let cmd_index = 18 + opt_len;
    if length < cmd_index + 4 {
        return Err("Invalid data".to_string());
    }
    let cmd = data[cmd_index];
    let is_udp = match cmd {
        1 => false,
        2 => true,
        _ => return Err("Invalid command".to_string()),
    };
    let port_idx = cmd_index + 1;
    let port = ((data[port_idx] as u16) << 8) | data[port_idx + 1] as u16;
    let mut addr_val_idx = port_idx + 3;
    let mut addr_len: usize = 0;
    let address_type = data[port_idx + 2];
    let hostname: String = match address_type {
        1 => {
            addr_len = 4;
            if length < addr_val_idx + addr_len {
                return Err("Invalid IPv4 address length".to_string());
            }
            format!(
                "{}.{}.{}.{}",
                data[addr_val_idx],
                data[addr_val_idx + 1],
                data[addr_val_idx + 2],
                data[addr_val_idx + 3]
            )
        }
        2 => {
            if length < addr_val_idx + 1 {
                return Err("Invalid domain length".to_string());
            }
            addr_len = data[addr_val_idx] as usize;
            addr_val_idx += 1;
            if length < addr_val_idx + addr_len {
                return Err("Invalid domain data".to_string());
            }
            decode_domain(&data[addr_val_idx..addr_val_idx + addr_len])
        }
        3 => {
            addr_len = 16;
            if length < addr_val_idx + addr_len {
                return Err("Invalid IPv6 address length".to_string());
            }
            format_ipv6(&data[addr_val_idx..addr_val_idx + 16])
        }
        other => return Err(format!("Invalid address type: {}", other)),
    };
    if hostname.is_empty() {
        return Err(format!("Invalid address: {}", address_type));
    }
    let raw_index = addr_val_idx + addr_len;
    Ok(ParsedVless {
        address_type,
        port,
        hostname,
        is_udp,
        raw_client_data: data[raw_index..].to_vec(),
        version,
    })
}

// ---------------------------------------------------------------- Trojan

pub fn get_trojan_password_hashes(password: &str) -> Vec<String> {
    let hash1 = crypto::sha224_hex(password);
    let hash2 = crypto::sha224_hex(&hash1);
    let mut hashes = vec![hash1, hash2];
    if password.len() == 56 && password.chars().all(|c| c.is_ascii_hexdigit()) {
        hashes.push(password.to_lowercase());
    }
    hashes
}

pub fn match_trojan_password(data: &[u8], expected: &[String]) -> bool {
    if data.len() < 56 {
        return false;
    }
    let header = decode_domain(&data[..56]).to_lowercase();
    expected.iter().any(|h| *h == header)
}

#[derive(Debug, Clone)]
pub struct ParsedTrojan {
    pub address_type: u8,
    pub port: u16,
    pub hostname: String,
    pub is_udp: bool,
    pub raw_client_data: Vec<u8>,
}

pub fn parse_trojan_request(data: &[u8], password: &str) -> Result<ParsedTrojan, String> {
    if data.len() < 58 {
        return Err("invalid data".to_string());
    }
    if data[56] != 0x0d || data[57] != 0x0a {
        return Err("invalid header format".to_string());
    }
    let hashes = get_trojan_password_hashes(password);
    if !match_trojan_password(data, &hashes) {
        return Err("invalid password".to_string());
    }
    parse_trojan_request_after_password(data)
}

/// Trojan body parse assuming the password/CRLF prefix was already validated
/// (used by XHTTP sniffing which validates incrementally).
pub fn parse_trojan_request_after_password(data: &[u8]) -> Result<ParsedTrojan, String> {
    let socks5_index = 58usize;
    if data.len() < socks5_index + 6 {
        return Err("invalid S5 request data".to_string());
    }
    let cmd = data[socks5_index];
    if cmd != 1 && cmd != 3 {
        return Err("unsupported command, only TCP/UDP is allowed".to_string());
    }
    let is_udp = cmd == 3;
    let atype = data[socks5_index + 1];
    let mut address_length: usize = 0;
    let mut address_index = socks5_index + 2;
    let address: String = match atype {
        1 => {
            address_length = 4;
            if data.len() < address_index + address_length + 4 {
                return Err("invalid S5 request data".to_string());
            }
            format!(
                "{}.{}.{}.{}",
                data[address_index],
                data[address_index + 1],
                data[address_index + 2],
                data[address_index + 3]
            )
        }
        3 => {
            if data.len() < address_index + 1 {
                return Err("invalid S5 request data".to_string());
            }
            address_length = data[address_index] as usize;
            address_index += 1;
            if data.len() < address_index + address_length + 4 {
                return Err("invalid S5 request data".to_string());
            }
            decode_domain(&data[address_index..address_index + address_length])
        }
        4 => {
            address_length = 16;
            if data.len() < address_index + address_length + 4 {
                return Err("invalid S5 request data".to_string());
            }
            format_ipv6(&data[address_index..address_index + 16])
        }
        other => return Err(format!("invalid addressType is {}", other)),
    };
    if address.is_empty() {
        return Err(format!("address is empty, addressType is {}", atype));
    }
    let port_index = address_index + address_length;
    if data.len() < port_index + 4 {
        return Err("invalid S5 request data".to_string());
    }
    let port = ((data[port_index] as u16) << 8) | data[port_index + 1] as u16;
    Ok(ParsedTrojan {
        address_type: atype,
        port,
        hostname: address,
        is_udp,
        raw_client_data: data[port_index + 4..].to_vec(),
    })
}

/// `parseTrojanProxyAddress`: returns (hostname-with-brackets, port).
pub fn parse_trojan_proxy_address(address: &str) -> Result<(String, u16), String> {
    let raw = crate::helpers::js_trim(address);
    if raw.is_empty() || raw.contains('/') || raw.contains('@') || raw.contains("://") {
        return Err("trojan proxy only supports host:port".to_string());
    }
    let (hostname, port_text): (String, String) = if raw.starts_with('[') {
        // ^(\[[^\]]+\]):(\d+)$
        let close = raw
            .find(']')
            .ok_or_else(|| "Invalid IPv6 trojanProxyAddress".to_string())?;
        let host_part = &raw[..=close];
        let rest = &raw[close + 1..];
        let digits = rest
            .strip_prefix(':')
            .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()));
        match digits {
            Some(d) if host_part.len() > 2 => (host_part.to_string(), d.to_string()),
            _ => return Err("Invalid IPv6 trojanProxyAddress".to_string()),
        }
    } else {
        let parts: Vec<&str> = raw.split(':').collect();
        if parts.len() != 2 {
            return Err("trojan proxy only supports host:port".to_string());
        }
        (parts[0].to_string(), parts[1].to_string())
    };
    let port: f64 = port_text.trim().parse().unwrap_or(f64::NAN);
    if hostname.is_empty()
        || !port.is_finite()
        || port.fract() != 0.0
        || port < 1.0
        || port > 65535.0
    {
        return Err("Invalidtrojan proxyPort".to_string());
    }
    Ok((hostname, port as u16))
}

pub fn strip_proxy_brackets(hostname: &str) -> String {
    strip_ipv6_brackets(hostname)
}

/// `extractTrojanProxyHandshakeData`.
pub fn extract_trojan_proxy_handshake_data(first_packet: &[u8], payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() {
        return first_packet.to_vec();
    }
    if first_packet.len() <= payload.len() {
        return first_packet.to_vec();
    }
    let handshake_len = first_packet.len() - payload.len();
    if first_packet[handshake_len..] != *payload {
        return first_packet.to_vec();
    }
    first_packet[..handshake_len].to_vec()
}

// ---------------------------------------------------------------- Trojan UDP stream

#[derive(Debug, Clone)]
pub struct TrojanUdpPacket {
    /// atype+address+port bytes copied from the request packet.
    pub address_port_header: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Incremental Trojan-UDP packet parser (`forwardTrojanUDPData` local path).
/// Leftover bytes stay in `buffer` between `feed` calls, as in JS.
pub struct TrojanUdpParser {
    pub buffer: Vec<u8>,
}

impl TrojanUdpParser {
    pub fn new() -> Self {
        TrojanUdpParser { buffer: Vec::new() }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<TrojanUdpPacket>, String> {
        if !self.buffer.is_empty() {
            let mut input = std::mem::take(&mut self.buffer);
            input.extend_from_slice(chunk);
            self.buffer = input;
        } else {
            self.buffer.extend_from_slice(chunk);
        }
        let input = &self.buffer;
        let mut cursor = 0usize;
        let mut out = Vec::new();
        while cursor < input.len() {
            let packet_start = cursor;
            let atype = input[cursor];
            let addr_cursor = cursor + 1;
            let addr_len: usize = match atype {
                1 => 4,
                4 => 16,
                3 => {
                    if input.len() < addr_cursor + 1 {
                        break;
                    }
                    1 + input[addr_cursor] as usize
                }
                other => return Err(format!("invalid trojan udp addressType: {}", other)),
            };
            let port_cursor = addr_cursor + addr_len;
            if input.len() < port_cursor + 6 {
                break;
            }
            let port = ((input[port_cursor] as u16) << 8) | input[port_cursor + 1] as u16;
            let payload_length =
                ((input[port_cursor + 2] as usize) << 8) | input[port_cursor + 3] as usize;
            if input[port_cursor + 4] != 0x0d || input[port_cursor + 5] != 0x0a {
                return Err("invalid trojan udp delimiter".to_string());
            }
            let payload_start = port_cursor + 6;
            let payload_end = payload_start + payload_length;
            if input.len() < payload_end {
                break;
            }
            let header = input[packet_start..port_cursor + 2].to_vec();
            let payload = input[payload_start..payload_end].to_vec();
            cursor = payload_end;
            if port != 53 {
                return Err("UDP is not supported".to_string());
            }
            if payload.is_empty() {
                continue;
            }
            out.push(TrojanUdpPacket {
                address_port_header: header,
                payload,
            });
        }
        self.buffer = self.buffer[cursor..].to_vec();
        Ok(out)
    }
}

/// Frame a DNS payload for DNS-over-TCP if not already framed.
pub fn frame_dns_over_tcp(payload: &[u8]) -> Vec<u8> {
    let already = payload.len() >= 2
        && (((payload[0] as usize) << 8) | payload[1] as usize) == payload.len() - 2;
    if already {
        return payload.to_vec();
    }
    let mut out = Vec::with_capacity(payload.len() + 2);
    out.push(((payload.len() >> 8) & 0xff) as u8);
    out.push((payload.len() & 0xff) as u8);
    out.extend_from_slice(payload);
    out
}

/// Incremental DNS-over-TCP response reassembly (Trojan wrapper behaviour):
/// yields complete DNS payloads.
pub struct DnsTcpReassembler {
    pub buffer: Vec<u8>,
}

impl DnsTcpReassembler {
    pub fn new() -> Self {
        DnsTcpReassembler { buffer: Vec::new() }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        self.buffer.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut cursor = 0usize;
        while cursor + 2 <= self.buffer.len() {
            let dns_len = ((self.buffer[cursor] as usize) << 8) | self.buffer[cursor + 1] as usize;
            let start = cursor + 2;
            let end = start + dns_len;
            if end > self.buffer.len() {
                break;
            }
            out.push(self.buffer[start..end].to_vec());
            cursor = end;
        }
        self.buffer = self.buffer[cursor..].to_vec();
        out
    }
}

/// Build a Trojan-UDP response frame: addressPortHeader || BE16 len || CRLF || payload.
pub fn build_trojan_udp_response_frame(address_port_header: &[u8], dns_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(address_port_header.len() + 4 + dns_payload.len());
    out.extend_from_slice(address_port_header);
    out.push(((dns_payload.len() >> 8) & 0xff) as u8);
    out.push((dns_payload.len() & 0xff) as u8);
    out.push(0x0d);
    out.push(0x0a);
    out.extend_from_slice(dns_payload);
    out
}

// ---------------------------------------------------------------- Shadowsocks

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsCipher {
    pub method: &'static str,
    pub key_len: usize,
    pub salt_len: usize,
    pub max_chunk: usize,
    pub aes_length: usize,
}

pub const SS_CIPHER_AES128: SsCipher = SsCipher {
    method: "aes-128-gcm",
    key_len: 16,
    salt_len: 16,
    max_chunk: 0x3fff,
    aes_length: 128,
};
pub const SS_CIPHER_AES256: SsCipher = SsCipher {
    method: "aes-256-gcm",
    key_len: 32,
    salt_len: 32,
    max_chunk: 0x3fff,
    aes_length: 256,
};
pub const SS_SUPPORTED_CIPHERS: [SsCipher; 2] = [SS_CIPHER_AES128, SS_CIPHER_AES256];
pub const SS_AEAD_TAG_LENGTH: usize = 16;
pub const SS_NONCE_LENGTH: usize = 12;
pub const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";

pub fn ss_cipher_by_method(method: &str) -> Option<SsCipher> {
    SS_SUPPORTED_CIPHERS
        .iter()
        .find(|c| c.method == method)
        .copied()
}

/// EVP-style MD5 KDF (no salt, 1 iteration).
pub fn ss_derive_master_key(password: &str, key_len: usize) -> Vec<u8> {
    let pw = password.as_bytes();
    let mut prev: Vec<u8> = Vec::new();
    let mut result: Vec<u8> = Vec::new();
    while result.len() < key_len {
        let mut input = prev.clone();
        input.extend_from_slice(pw);
        prev = crypto::md5_bytes(&input).to_vec();
        result.extend_from_slice(&prev);
    }
    result.truncate(key_len);
    result
}

type HmacSha1 = Hmac<Sha1>;

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// HKDF-SHA1 with info "ss-subkey"; PRK = HMAC(salt, masterKey).
pub fn ss_derive_session_key(config: &SsCipher, master_key: &[u8], salt: &[u8]) -> Vec<u8> {
    let prk = hmac_sha1(salt, master_key);
    let mut sub_key = vec![0u8; config.key_len];
    let mut prev: Vec<u8> = Vec::new();
    let mut written = 0usize;
    let mut counter: u8 = 1;
    while written < config.key_len {
        let mut input = prev.clone();
        input.extend_from_slice(SS_SUBKEY_INFO);
        input.push(counter);
        counter = counter.wrapping_add(1);
        prev = hmac_sha1(&prk, &input);
        let copy_len = prev.len().min(config.key_len - written);
        sub_key[written..written + copy_len].copy_from_slice(&prev[..copy_len]);
        written += copy_len;
    }
    sub_key
}

pub fn ss_increment_nonce_counter(counter: &mut [u8; 12]) {
    for i in 0..counter.len() {
        counter[i] = counter[i].wrapping_add(1);
        if counter[i] != 0 {
            return;
        }
    }
}

fn aes_gcm_crypt(
    key: &[u8],
    nonce12: &[u8; 12],
    plaintext: &[u8],
    encrypt: bool,
) -> Result<Vec<u8>, String> {
    let nonce = GcmNonce::from_slice(nonce12);
    use aes_gcm::aead::Payload;
    if key.len() == 32 {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
        if encrypt {
            cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad: b"",
                    },
                )
                .map_err(|e| e.to_string())
        } else {
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad: b"",
                    },
                )
                .map_err(|e| format!("decryption failed: {}", e))
        }
    } else {
        let cipher = Aes128Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
        if encrypt {
            cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad: b"",
                    },
                )
                .map_err(|e| e.to_string())
        } else {
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad: b"",
                    },
                )
                .map_err(|e| format!("decryption failed: {}", e))
        }
    }
}

/// Encrypt and increment the counter only on success (returns ct||tag).
pub fn ss_aead_encrypt(
    session_key: &[u8],
    nonce_counter: &mut [u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let out = aes_gcm_crypt(session_key, nonce_counter, plaintext, true)?;
    ss_increment_nonce_counter(nonce_counter);
    Ok(out)
}

pub fn ss_aead_decrypt(
    session_key: &[u8],
    nonce_counter: &mut [u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let out = aes_gcm_crypt(session_key, nonce_counter, ciphertext, false)?;
    ss_increment_nonce_counter(nonce_counter);
    Ok(out)
}

/// Parse the SOCKS-style target header of the first SS plaintext chunk.
pub fn parse_ss_address(data: &[u8]) -> Result<(String, u16, usize), String> {
    if data.len() < 3 {
        return Err("invalid ss data".to_string());
    }
    let atype = data[0];
    let (host, consumed) = match atype {
        1 => {
            if data.len() < 1 + 4 + 2 {
                return Err("invalid ss ipv4 length".to_string());
            }
            (
                format!("{}.{}.{}.{}", data[1], data[2], data[3], data[4]),
                5usize,
            )
        }
        3 => {
            if data.len() < 1 + 1 {
                return Err("invalid ss domain length".to_string());
            }
            let len = data[1] as usize;
            if data.len() < 1 + 1 + len + 2 {
                return Err("invalid ss domain data".to_string());
            }
            (decode_domain(&data[2..2 + len]), 2 + len)
        }
        4 => {
            if data.len() < 1 + 16 + 2 {
                return Err("invalid ss ipv6 length".to_string());
            }
            (format_ipv6(&data[1..17]), 17usize)
        }
        other => return Err(format!("invalid ss addressType: {}", other)),
    };
    if host.is_empty() {
        return Err(format!("invalid ss address: {}", atype));
    }
    let port = ((data[consumed] as u16) << 8) | data[consumed + 1] as u16;
    Ok((host, port, consumed + 2))
}

/// `generateVMessLink`-adjacent pure helpers are in `vmess.rs`.
pub fn vless_response_header(version: u8) -> [u8; 2] {
    [version, 0]
}
