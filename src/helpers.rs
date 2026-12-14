//! Helpers ported from `src/utils/helpers.js`, plus JS-semantics utilities
//! (truthiness, `String()` conversion, `encodeURIComponent`, UTF-16 length)
//! needed across the port.

use crate::crypto;
use crate::path_dirs::COMMON_PATH_DIRS;
use crate::rng;
use serde_json::Value;
use url::Url;

/// JS `String(value)` for JSON values (template-literal semantics).
pub fn js_to_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => js_number_to_string(n),
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr
            .iter()
            .map(|e| match e {
                Value::Null => String::new(), // JS: [null].toString() == "" via join? join converts null to ""
                _ => js_to_string(e),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

pub fn js_number_to_string(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().unwrap_or(0.0);
    js_f64_to_string(f)
}

/// JS `Number.prototype.toString` (radix 10) approximation.
pub fn js_f64_to_string(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    if f == 0.0 {
        return "0".to_string();
    }
    let af = f.abs();
    if af >= 1e-6 && af < 1e21 {
        if f.fract() == 0.0 && af < 9.007_199_254_740_992e15 {
            return format!("{}", f as i64);
        }
        let s = format!("{}", f);
        return s;
    }
    // Exponential form: JS uses e.g. "1e+21", "1e-7".
    let s = format!("{:e}", f);
    if let Some(pos) = s.find('e') {
        let (mant, exp) = s.split_at(pos);
        let exp_num: i64 = exp[1..].parse().unwrap_or(0);
        return format!(
            "{}e{}{}",
            mant,
            if exp_num >= 0 { "+" } else { "" },
            exp_num
        );
    }
    s
}

/// JS truthiness for JSON values.
pub fn js_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(0.0);
            f != 0.0 && !f.is_nan()
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// `value || fallback` under JS truthiness: returns fallback for falsy values.
pub fn js_or<'a>(v: &'a Value, fallback: &'a Value) -> &'a Value {
    if js_truthy(v) {
        v
    } else {
        fallback
    }
}

pub fn js_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

/// Object field as string using JS template conversion; `None` -> "undefined".
pub fn js_field_string(v: &Value, key: &str) -> String {
    match js_get(v, key) {
        Some(f) => js_to_string(f),
        None => "undefined".to_string(),
    }
}

/// JS `String(x || '')`.
pub fn js_string_or_empty(v: &Value) -> String {
    if js_truthy(v) {
        js_to_string(v)
    } else {
        String::new()
    }
}

/// String field or `""` when missing/falsy (JS `String(cfg.X || '')`).
pub fn cfg_string(v: &Value, key: &str) -> String {
    match js_get(v, key) {
        Some(f) => js_string_or_empty(f),
        None => String::new(),
    }
}

pub fn cfg_bool(v: &Value, key: &str) -> bool {
    match js_get(v, key) {
        Some(f) => js_truthy(f),
        None => false,
    }
}

/// JS `trim()` (also strips U+FEFF).
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}')
}

pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// `parseToArray` string path: replace runs of [\t"'\r\n] with ',', collapse
/// comma runs, split on ',', trim (JS), drop empties.
pub fn parse_to_array_str(content: &str) -> Vec<String> {
    if content.is_empty() {
        return Vec::new();
    }
    let mut cleaned = String::with_capacity(content.len());
    let mut last_comma = false;
    for c in content.chars() {
        if matches!(c, '\t' | '"' | '\'' | '\r' | '\n') {
            if !last_comma {
                cleaned.push(',');
                last_comma = true;
            }
        } else if c == ',' {
            if !last_comma {
                cleaned.push(',');
                last_comma = true;
            }
        } else {
            cleaned.push(c);
            last_comma = false;
        }
    }
    cleaned
        .split(',')
        .map(|p| js_trim(p).to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// `parseToArray` for JSON values (env may be string/array in JS tests).
pub fn parse_to_array_value(content: &Value) -> Vec<String> {
    if !js_truthy(content) {
        return Vec::new();
    }
    match content {
        Value::Array(arr) => arr
            .iter()
            .map(|item| js_trim(&js_to_string(item)).to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Value::String(s) => parse_to_array_str(s),
        _ => Vec::new(),
    }
}

/// Byte concatenation (JS `concatByteData`).
pub fn concat_bytes(chunks: &[&[u8]]) -> Vec<u8> {
    let total: usize = chunks.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(total);
    for c in chunks {
        out.extend_from_slice(c);
    }
    out
}

pub fn concat_owned(chunks: Vec<Vec<u8>>) -> Vec<u8> {
    if chunks.len() == 1 {
        return chunks.into_iter().next().unwrap();
    }
    let total: usize = chunks.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(total);
    for c in &chunks {
        out.extend_from_slice(c);
    }
    out
}

/// `tryParseJSON(str, fallback)`.
pub fn try_parse_json(s: &str) -> Option<Value> {
    serde_json::from_str(s).ok()
}

/// `tryParseURL(str, base?)`.
pub fn try_parse_url(s: &str) -> Option<Url> {
    if s.is_empty() {
        return None;
    }
    Url::parse(s).ok()
}

pub fn try_parse_url_with_base(s: &str, base: &str) -> Option<Url> {
    if s.is_empty() {
        return None;
    }
    let base_url = Url::parse(base).ok()?;
    base_url.join(s).ok()
}

/// `encodeURIComponent`.
pub fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Strict `decodeURIComponent` (throws on bad `%` escapes / invalid UTF-8).
pub fn decode_uri_component(s: &str) -> Result<String, ()> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() + 0 && i + 2 > bytes.len().saturating_sub(1) {
                return Err(());
            }
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| ())?;
            let v = u8::from_str_radix(hex, 16).map_err(|_| ())?;
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

/// `randomPath(fullNodePath = '/')` — 1..3 segments chosen with replacement.
pub fn random_path(full_node_path: &str) -> String {
    let count = (rng::random_f64() * 3.0).floor() as usize + 1;
    let mut segs: Vec<&str> = Vec::with_capacity(count);
    for _ in 0..count {
        let idx = rng::random_usize_below(COMMON_PATH_DIRS.len());
        segs.push(COMMON_PATH_DIRS[idx]);
    }
    let segment = segs.join("/");
    if full_node_path == "/" {
        format!("/{}", segment)
    } else {
        let replaced = replace_first(full_node_path, "/?", "?");
        format!("/{}{}", segment, replaced)
    }
}

/// Replace first occurrence only (JS string-pattern `replace`).
pub fn replace_first(s: &str, from: &str, to: &str) -> String {
    match s.find(from) {
        Some(pos) => {
            let mut out = String::with_capacity(s.len() + to.len());
            out.push_str(&s[..pos]);
            out.push_str(to);
            out.push_str(&s[pos + from.len()..]);
            out
        }
        None => s.to_string(),
    }
}

/// `replaceWildcardWithRandomChars`: each `*` becomes 3..=16 chars of [a-z0-9].
pub fn replace_wildcard_with_random_chars(content: &str) -> String {
    if !content.contains('*') {
        return content.to_string();
    }
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(content.len() + 16);
    for c in content.chars() {
        if c == '*' {
            let len = (rng::random_f64() * 14.0).floor() as usize + 3;
            for _ in 0..len {
                let idx = rng::random_usize_below(CHARSET.len());
                out.push(CHARSET[idx] as char);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// `maskSensitiveInfo(text, prefix=3, suffix=2)` with JS UTF-16 slice semantics.
pub fn mask_sensitive_info(text: &str, prefix_len: usize, suffix_len: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    if units.is_empty() || units.len() <= prefix_len + suffix_len {
        return text.to_string();
    }
    let prefix_units = &units[..prefix_len.min(units.len())];
    let suffix_units: &[u16] = if suffix_len == 0 {
        &units[..] // JS slice(-0) === slice(0) === whole string
    } else {
        &units[units.len() - suffix_len.min(units.len())..]
    };
    let star_count = units.len() - prefix_units.len() - suffix_units.len();
    let mut out: Vec<u16> = Vec::new();
    out.extend_from_slice(prefix_units);
    out.extend(std::iter::repeat(b'*' as u16).take(star_count));
    out.extend_from_slice(suffix_units);
    String::from_utf16_lossy(&out)
}

/// Byte length usable for emptiness checks (JS `getValidDataLength` on bytes).
pub fn valid_data_len(data: Option<&[u8]>) -> usize {
    data.map(|d| d.len()).unwrap_or(0)
}

/// Re-export of `safeBtoa`/`safeAtob` JS-string semantics.
pub fn safe_btoa(s: &str, fallback: &str) -> String {
    crypto::safe_btoa(s, fallback)
}

pub fn safe_atob(s: &str, fallback: &str) -> String {
    crypto::safe_atob(s, fallback)
}
