//! XHTTP pure protocol pieces ported from `src/handlers/xhttp.js`:
//! HPACK-Huffman padding length validation and the incremental
//! first-packet sniffer (Trojan -> VLESS -> VMess tri-state).

use crate::crypto::sha224_hex;
use crate::helpers::try_parse_url_with_base;
use crate::hpack_table::HPACK_HUFFMAN_CODE_LEN;
use crate::protocol::{format_ipv6, get_uuid_bytes, uuid_bytes_match};
use crate::rng;
use crate::vmess::{decode_auth_id, get_cmd_key, parse_vmess_request, ParsedVmess};

pub const XHTTP_BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn calculate_hpack_huffman_byte_length(text: &str) -> usize {
    let mut bits: usize = 0;
    for &b in text.as_bytes() {
        bits += HPACK_HUFFMAN_CODE_LEN[b as usize] as usize;
    }
    bits.div_ceil(8)
}

/// JS `extractXHTTPPaddingValue`.
pub fn extract_xhttp_padding_value(
    header_value: Option<&str>,
    query_get: &dyn Fn(&str) -> Option<String>,
    padding_key: &str,
) -> String {
    if let Some(hv) = header_value {
        if !hv.is_empty() {
            if let Some(url) = try_parse_url_with_base(hv, "https://x.invalid") {
                for (k, v) in url.query_pairs() {
                    if k == padding_key {
                        if !v.is_empty() {
                            return v.into_owned();
                        }
                        break;
                    }
                }
            }
            return hv.to_string();
        }
    }
    query_get(padding_key).unwrap_or_default()
}

/// JS `validateXHTTPPadding` for an already-extracted value.
pub fn validate_xhttp_padding_value(padding_value: &str) -> bool {
    if padding_value.is_empty() {
        return true;
    }
    let len = calculate_hpack_huffman_byte_length(padding_value);
    (98..=1002).contains(&len)
}

pub fn generate_xhttp_padding_string(length: usize) -> String {
    let mut out = String::with_capacity(length);
    for _ in 0..length {
        let idx = rng::random_usize_below(XHTTP_BASE62.len());
        out.push(XHTTP_BASE62[idx] as char);
    }
    out
}

// ------------------------------------------------------------------ sniffing

#[derive(Debug, Clone, PartialEq)]
pub enum XhttpProtocol {
    Vless,
    Trojan,
    Vmess,
}

#[derive(Debug, Clone)]
pub struct XhttpFirstPacket {
    pub protocol: XhttpProtocol,
    pub hostname: String,
    pub port: u16,
    pub is_udp: bool,
    pub raw_data: Vec<u8>,
    pub resp_header: Option<Vec<u8>>,
    pub vmess_info: Option<ParsedVmess>,
}

#[derive(Debug)]
pub enum SniffResult {
    Ok(Box<XhttpFirstPacket>),
    NeedMore,
    Invalid,
}

pub fn try_parse_trojan_first_packet(data: &[u8], token: &str) -> SniffResult {
    let password_hash = sha224_hex(token);
    let hash_bytes = password_hash.as_bytes();
    let length = data.len();
    for i in 0..length.min(56) {
        if data[i] != hash_bytes[i] {
            return SniffResult::Invalid;
        }
    }
    if length < 58 {
        return SniffResult::NeedMore;
    }
    if data[56] != 0x0d || data[57] != 0x0a {
        return SniffResult::Invalid;
    }
    let socks_start = 58usize;
    if length < socks_start + 2 {
        return SniffResult::NeedMore;
    }
    let cmd = data[socks_start];
    if cmd != 1 && cmd != 3 {
        return SniffResult::Invalid;
    }
    let is_udp = cmd == 3;
    let atype = data[socks_start + 1];
    let mut cursor = socks_start + 2;
    let hostname: String = match atype {
        1 => {
            if length < cursor + 4 {
                return SniffResult::NeedMore;
            }
            let h = format!(
                "{}.{}.{}.{}",
                data[cursor],
                data[cursor + 1],
                data[cursor + 2],
                data[cursor + 3]
            );
            cursor += 4;
            h
        }
        3 => {
            if length < cursor + 1 {
                return SniffResult::NeedMore;
            }
            let domain_len = data[cursor] as usize;
            if length < cursor + 1 + domain_len {
                return SniffResult::NeedMore;
            }
            let h = crate::crypto::decode_utf8_js(&data[cursor + 1..cursor + 1 + domain_len]);
            cursor += 1 + domain_len;
            h
        }
        4 => {
            if length < cursor + 16 {
                return SniffResult::NeedMore;
            }
            let h = format_ipv6(&data[cursor..cursor + 16]);
            cursor += 16;
            h
        }
        _ => return SniffResult::Invalid,
    };
    if hostname.is_empty() {
        return SniffResult::Invalid;
    }
    if length < cursor + 4 {
        return SniffResult::NeedMore;
    }
    let port = ((data[cursor] as u16) << 8) | data[cursor + 1] as u16;
    if data[cursor + 2] != 0x0d || data[cursor + 3] != 0x0a {
        return SniffResult::Invalid;
    }
    SniffResult::Ok(Box::new(XhttpFirstPacket {
        protocol: XhttpProtocol::Trojan,
        hostname,
        port,
        is_udp,
        raw_data: data[cursor + 4..].to_vec(),
        resp_header: None,
        vmess_info: None,
    }))
}

pub fn try_parse_vless_first_packet(data: &[u8], token: &str) -> SniffResult {
    let length = data.len();
    if length < 1 {
        return SniffResult::NeedMore;
    }
    if data[0] != 0 {
        return SniffResult::Invalid;
    }
    if length < 18 {
        let Some(expected) = get_uuid_bytes(token) else {
            return SniffResult::Invalid;
        };
        for i in 0..length.saturating_sub(1) {
            if i >= 16 || data[1 + i] != expected[i] {
                return SniffResult::Invalid;
            }
        }
        return SniffResult::NeedMore;
    }
    if !uuid_bytes_match(data, 1, token) {
        return SniffResult::Invalid;
    }
    let opt_len = data[17] as usize;
    let cmd_index = 18 + opt_len;
    if length < cmd_index + 1 {
        return SniffResult::NeedMore;
    }
    let cmd = data[cmd_index];
    if cmd != 1 && cmd != 2 {
        return SniffResult::Invalid;
    }
    let port_index = cmd_index + 1;
    if length < port_index + 3 {
        return SniffResult::NeedMore;
    }
    let port = ((data[port_index] as u16) << 8) | data[port_index + 1] as u16;
    let address_type = data[port_index + 2];
    let address_index = port_index + 3;
    let (hostname, header_len): (String, usize) = match address_type {
        1 => {
            if length < address_index + 4 {
                return SniffResult::NeedMore;
            }
            (
                format!(
                    "{}.{}.{}.{}",
                    data[address_index],
                    data[address_index + 1],
                    data[address_index + 2],
                    data[address_index + 3]
                ),
                address_index + 4,
            )
        }
        2 => {
            if length < address_index + 1 {
                return SniffResult::NeedMore;
            }
            let domain_len = data[address_index] as usize;
            if length < address_index + 1 + domain_len {
                return SniffResult::NeedMore;
            }
            (
                crate::crypto::decode_utf8_js(
                    &data[address_index + 1..address_index + 1 + domain_len],
                ),
                address_index + 1 + domain_len,
            )
        }
        3 => {
            if length < address_index + 16 {
                return SniffResult::NeedMore;
            }
            (
                format_ipv6(&data[address_index..address_index + 16]),
                address_index + 16,
            )
        }
        _ => return SniffResult::Invalid,
    };
    if hostname.is_empty() {
        return SniffResult::Invalid;
    }
    SniffResult::Ok(Box::new(XhttpFirstPacket {
        protocol: XhttpProtocol::Vless,
        hostname,
        port,
        is_udp: cmd == 2,
        raw_data: data[header_len..].to_vec(),
        resp_header: Some(vec![data[0], 0]),
        vmess_info: None,
    }))
}

pub fn try_parse_vmess_first_packet(data: &[u8], token: &str, now_sec: i64) -> SniffResult {
    let length = data.len();
    if length < 16 {
        return SniffResult::NeedMore;
    }
    let cmd_key = match get_cmd_key(token) {
        Ok(k) => k,
        Err(_) => return SniffResult::Invalid,
    };
    let Some(decoded) = decode_auth_id(&data[..16], &cmd_key) else {
        return SniffResult::Invalid;
    };
    if (decoded.time_sec - now_sec).abs() > 120 {
        return SniffResult::Invalid;
    }
    if length < 50 {
        return SniffResult::NeedMore;
    }
    match parse_vmess_request(data, token, now_sec) {
        Ok(vmess) => SniffResult::Ok(Box::new(XhttpFirstPacket {
            protocol: XhttpProtocol::Vmess,
            hostname: vmess.address.clone(),
            port: vmess.port,
            is_udp: vmess.is_udp,
            raw_data: vmess.raw_client_data.clone(),
            resp_header: Some(vec![vmess.response_header]),
            vmess_info: Some(vmess),
        })),
        Err(_) => SniffResult::Invalid,
    }
}

/// Incremental first-packet reader mirroring `readXHTTPFirstPacket`.
pub struct XhttpFirstPacketReader {
    buffer: Vec<u8>,
    token: String,
}

impl XhttpFirstPacketReader {
    pub fn new(token: &str) -> Self {
        XhttpFirstPacketReader {
            buffer: Vec::with_capacity(1024),
            token: token.to_string(),
        }
    }

    pub fn buffered(&self) -> &[u8] {
        &self.buffer
    }

    /// Feed one body chunk. Outer None = need more chunks; Some(None) =
    /// invalid (JS returns null); Some(Some(packet)) = parsed.
    pub fn feed(&mut self, chunk: &[u8], now_sec: i64) -> Option<Option<XhttpFirstPacket>> {
        self.buffer.extend_from_slice(chunk);
        let trojan = try_parse_trojan_first_packet(&self.buffer, &self.token);
        if let SniffResult::Ok(pkt) = trojan {
            return Some(Some(*pkt));
        }
        let vless = try_parse_vless_first_packet(&self.buffer, &self.token);
        if let SniffResult::Ok(pkt) = vless {
            return Some(Some(*pkt));
        }
        let vmess = try_parse_vmess_first_packet(&self.buffer, &self.token, now_sec);
        if let SniffResult::Ok(pkt) = vmess {
            return Some(Some(*pkt));
        }
        let all_invalid = matches!(trojan, SniffResult::Invalid)
            && matches!(vless, SniffResult::Invalid)
            && matches!(vmess, SniffResult::Invalid);
        if all_invalid {
            return Some(None);
        }
        if self.buffer.len() > 4096 {
            return Some(None);
        }
        None
    }

    /// EOF handling: empty buffer -> None; otherwise one final try of each.
    pub fn finish_eof(&self, now_sec: i64) -> Option<XhttpFirstPacket> {
        if self.buffer.is_empty() {
            return None;
        }
        if let SniffResult::Ok(pkt) = try_parse_trojan_first_packet(&self.buffer, &self.token) {
            return Some(*pkt);
        }
        if let SniffResult::Ok(pkt) = try_parse_vless_first_packet(&self.buffer, &self.token) {
            return Some(*pkt);
        }
        if let SniffResult::Ok(pkt) =
            try_parse_vmess_first_packet(&self.buffer, &self.token, now_sec)
        {
            return Some(*pkt);
        }
        None
    }
}

pub fn now_unix_seconds() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        (worker::Date::now().as_millis() / 1000) as i64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}
