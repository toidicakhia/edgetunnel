//! WS early-data (`sec-websocket-protocol`) helpers ported from
//! `src/handlers/ws.js`: `isValidWSEarlyData`, `decodeWSEarlyData`.

use crate::constants::{WS_MAX_EARLY_DATA_BYTES, WS_MAX_EARLY_HEADER_LENGTH};
use crate::crypto::atob_forgiving;
use crate::protocol::{get_trojan_password_hashes, match_trojan_password, uuid_bytes_match};
use crate::vmess::{decode_auth_id, get_cmd_key};

pub fn is_valid_ws_early_data(bytes: &[u8], token: &str) -> bool {
    if bytes.is_empty() {
        return false;
    }
    // VLESS
    if bytes.len() >= 18 && bytes[0] == 0 && uuid_bytes_match(bytes, 1, token) {
        return true;
    }
    // VMess AuthID (CRC only, no timestamp window)
    if bytes.len() >= 16 {
        if let Ok(cmd_key) = get_cmd_key(token) {
            if decode_auth_id(&bytes[..16], &cmd_key).is_some() {
                return true;
            }
        }
    }
    // Trojan (JS returns the password match directly, no >=50 fallback here)
    if bytes.len() >= 58 && bytes[56] == 0x0d && bytes[57] == 0x0a {
        let hashes = get_trojan_password_hashes(token);
        return match_trojan_password(bytes, &hashes);
    }
    // Fallback: accept anything >= 50 bytes.
    bytes.len() >= 50
}

/// Returns Ok(Some(bytes)) when valid early data is present, Ok(None) when
/// absent/invalid, Err("early data is too large") on oversized input.
pub fn decode_ws_early_data(header: &str, token: &str) -> Result<Option<Vec<u8>>, String> {
    if header.is_empty() {
        return Ok(None);
    }
    if header.len() > WS_MAX_EARLY_HEADER_LENGTH {
        return Err("early data is too large".to_string());
    }
    let b64: String = header
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let bytes = match atob_forgiving(&b64) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    if bytes.len() > WS_MAX_EARLY_DATA_BYTES {
        return Err("early data is too large".to_string());
    }
    if is_valid_ws_early_data(&bytes, token) {
        Ok(Some(bytes))
    } else {
        Ok(None)
    }
}
