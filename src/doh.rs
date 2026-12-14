//! DoH ported from `src/utils/doh.js` — pure parts: DNS wire build/parse,
//! CIDR random-IP generation, TXT proxy-record parsing, seeded shuffle,
//! and optimal-API/subscription body processing. The fetch calls themselves
//! live in the wasm net module.

use crate::crypto::{decode_gb2312_js, decode_utf8_js};
use crate::helpers::{encode_uri_component, js_trim};
use crate::rng;

pub const CONNECT_TIMEOUT_MS: u32 = 9999;
pub const DOH_BUFFER_MAX_ENTRIES: usize = 256;

pub fn doh_record_type(name: &str) -> u16 {
    match name {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "HTTPS" => 65,
        _ => 1,
    }
}

/// JS `parseInt(s, 10)`: skip leading whitespace, optional sign, ASCII digits.
pub fn js_parse_int(s: &str) -> Option<i64> {
    let t = s.trim_start();
    let b = t.as_bytes();
    let mut i = 0;
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: i64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add((b[i] - b'0') as i64);
        i += 1;
    }
    if i == start {
        return None;
    }
    Some(if neg { -v } else { v })
}

// ---------------------------------------------------------------- DNS wire

pub fn encode_dns_domain(name: &str) -> Vec<u8> {
    let trimmed = if let Some(stripped) = name.strip_suffix('.') {
        stripped
    } else {
        name
    };
    let mut out = Vec::new();
    for label in trimmed.split('.') {
        out.push(label.len() as u8); // JS Uint8Array wraps mod 256
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

pub fn build_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    let qname = encode_dns_domain(domain);
    let mut query = vec![0u8; 12 + qname.len() + 4];
    let id = rng::random_u16();
    query[0..2].copy_from_slice(&id.to_be_bytes());
    query[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    query[4..6].copy_from_slice(&1u16.to_be_bytes());
    query[12..12 + qname.len()].copy_from_slice(&qname);
    let off = 12 + qname.len();
    query[off..off + 2].copy_from_slice(&qtype.to_be_bytes());
    query[off + 2..off + 4].copy_from_slice(&1u16.to_be_bytes());
    query
}

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: String,
    pub rdata: Vec<u8>,
}

fn get_u16(buf: &[u8], off: usize) -> Result<u16, ()> {
    if off + 2 > buf.len() {
        return Err(());
    }
    Ok(((buf[off] as u16) << 8) | buf[off + 1] as u16)
}

fn get_u32(buf: &[u8], off: usize) -> Result<u32, ()> {
    if off + 4 > buf.len() {
        return Err(());
    }
    Ok(((buf[off] as u32) << 24)
        | ((buf[off + 1] as u32) << 16)
        | ((buf[off + 2] as u32) << 8)
        | buf[off + 3] as u32)
}

/// JS `parseDomainName`: returns (name, endPos). Slices clamp like JS subarray.
pub fn parse_dns_name(buf: &[u8], pos: usize) -> (String, usize) {
    let mut labels: Vec<String> = Vec::new();
    let mut p = pos;
    let mut jumped = false;
    let mut end_pos: Option<usize> = None;
    let mut safe = 128i32;
    while p < buf.len() && safe > 0 {
        safe -= 1;
        let len = buf[p] as usize;
        if len == 0 {
            if !jumped {
                end_pos = Some(p + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if !jumped {
                end_pos = Some(p + 2);
            }
            let next = if p + 1 < buf.len() {
                buf[p + 1] as usize
            } else {
                0
            };
            p = ((len & 0x3f) << 8) | next;
            jumped = true;
            continue;
        }
        let start = (p + 1).min(buf.len());
        let end = (p + 1 + len).min(buf.len());
        labels.push(decode_utf8_js(&buf[start..end]));
        p += len + 1;
    }
    (labels.join("."), end_pos.unwrap_or(p + 1))
}

pub fn parse_dns_response(buf: &[u8]) -> Result<Vec<DnsRecord>, ()> {
    let qdcount = get_u16(buf, 4)? as usize;
    let ancount = get_u16(buf, 6)? as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, end) = parse_dns_name(buf, offset);
        offset = end + 4;
    }
    let mut answers = Vec::new();
    let mut i = 0;
    while i < ancount && offset < buf.len() {
        i += 1;
        let (name, name_end) = parse_dns_name(buf, offset);
        offset = name_end;
        let rtype = get_u16(buf, offset)?;
        offset += 2;
        offset += 2; // CLASS
        let ttl = get_u32(buf, offset)?;
        offset += 4;
        let rdlen = get_u16(buf, offset)? as usize;
        offset += 2;
        let rdata_start = offset.min(buf.len());
        let rdata_end = (offset + rdlen).min(buf.len());
        let rdata = buf[rdata_start..rdata_end].to_vec();
        offset += rdlen;
        let data: String = if rtype == 1 && rdlen == 4 {
            format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3])
        } else if rtype == 28 && rdlen == 16 {
            crate::protocol::format_ipv6(&rdata)
        } else if rtype == 16 {
            let mut parts: Vec<String> = Vec::new();
            let mut t_off = 0usize;
            while t_off < rdlen {
                if t_off >= rdata.len() {
                    break;
                }
                let t_len = rdata[t_off] as usize;
                t_off += 1;
                let e = (t_off + t_len).min(rdata.len());
                parts.push(decode_utf8_js(&rdata[t_off.min(rdata.len())..e]));
                t_off += t_len;
            }
            parts.join("")
        } else if rtype == 5 {
            let (cname, _) = parse_dns_name(buf, offset - rdlen);
            cname
        } else {
            rdata.iter().map(|b| format!("{:02x}", b)).collect()
        };
        answers.push(DnsRecord {
            name,
            rtype,
            ttl,
            data,
            rdata,
        });
    }
    Ok(answers)
}

// ---------------------------------------------------------------- CIDR random IPs

fn shifts_js(v: i32, count_f: f64) -> i32 {
    // JS << : ToInt32(v) << (ToUint32(count) mod 32); NaN -> 0 shift.
    let count = if count_f.is_nan() {
        0u32
    } else {
        (count_f as u32) % 32
    };
    v.wrapping_shl(count)
}

pub fn generate_random_ip_from_cidr(cidr: &str) -> String {
    let mut split = cidr.split('/');
    let base_ip = split.next().unwrap_or("");
    let prefix_str = split.next();
    let prefix: f64 = match prefix_str {
        Some(p) => js_parse_int(p).map(|v| v as f64).unwrap_or(f64::NAN),
        None => f64::NAN,
    };
    let host_bits = 32.0 - prefix;
    let mut ip_int: i32 = 0;
    for (i, p) in base_ip.split('.').enumerate() {
        let v = js_parse_int(p).unwrap_or(0) as i32;
        let shift = 24.0 - (i as f64) * 8.0;
        ip_int |= shifts_js(v, shift);
    }
    let random_offset_f = (rng::random_f64() * host_bits.exp2()).floor();
    let random_offset: u32 = if random_offset_f.is_nan() || random_offset_f.is_infinite() {
        0
    } else {
        (random_offset_f % 4294967296.0) as u32
    };
    let mask: u32 = shifts_js(-1, host_bits) as u32;
    let random_ip: u32 = ((ip_int as u32) & mask).wrapping_add(random_offset);
    format!(
        "{}.{}.{}.{}",
        (random_ip >> 24) & 0xff,
        (random_ip >> 16) & 0xff,
        (random_ip >> 8) & 0xff,
        random_ip & 0xff
    )
}

pub const CF_PORTS: [u16; 6] = [443, 2053, 2083, 2087, 2096, 8443];

pub fn isp_name(isp: &str) -> &'static str {
    match isp {
        "cmcc" => "CFChina Mobile optimal",
        "cu" => "CFChina Unicom optimal",
        "ct" => "CFChina Telecom optimal",
        _ => "CFofficial optimal",
    }
}

pub fn generate_random_ips_from_cidrs(
    cidr_list: &[String],
    count: usize,
    specified_port: Option<String>, // None == -1 sentinel (random port)
    cfname: &str,
) -> Vec<String> {
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let cidr = &cidr_list[rng::random_usize_below(cidr_list.len())];
        let ip = generate_random_ip_from_cidr(cidr);
        let port = match &specified_port {
            None => CF_PORTS[rng::random_usize_below(CF_PORTS.len())].to_string(),
            Some(p) => p.clone(),
        };
        out.push(format!("{}:{}#{}{}", ip, port, cfname, index + 1));
    }
    out
}

// ---------------------------------------------------------------- Optimal sub-generator data

/// Process decoded subscription content lines (JS `fetchOptimalSubGeneratorData`
/// inner loop). `content` is a Latin-1 string. Returns Err(message) from a
/// failing `decodeURIComponent`, mirroring the JS outer catch keeping
/// already-accumulated results (caller appends the error entry).
pub fn process_sub_generator_content(
    content: &str,
    optimal_ip: &mut Vec<String>,
    other_nodes_link: &mut String,
) -> Result<(), String> {
    let lines: Vec<&str> = if content.contains("\r\n") {
        content.split("\r\n").collect()
    } else {
        content.split('\n').collect()
    };
    for line in lines {
        if js_trim(line).is_empty() {
            continue;
        }
        if line.contains("00000000-0000-4000-8000-000000000000") && line.contains("example.com") {
            if let Some(address_port) = match_sub_address_port(line) {
                let remark = match line.find('#') {
                    Some(h) if h + 1 < line.len() => {
                        let decoded = crate::helpers::decode_uri_component(&line[h + 1..])
                            .map_err(|_| "URI malformed".to_string())?;
                        format!("#{}", decoded)
                    }
                    _ => String::new(),
                };
                optimal_ip.push(format!("{}{}", address_port, remark));
            }
        } else {
            other_nodes_link.push_str(line);
            other_nodes_link.push('\n');
        }
    }
    Ok(())
}

/// `/:\/\/[^@]+@([^?]+)/` manual equivalent.
fn match_sub_address_port(line: &str) -> Option<String> {
    let scheme_end = line.find("://")? + 3;
    let after = &line[scheme_end..];
    let at = after.find('@')?;
    if at == 0 {
        // [^@]+ requires at least one non-@ char before '@'; a later '@' can
        // serve if everything between is non-@.
        let _ = at;
        return None;
    }
    let rest = &after[at + 1..];
    let cap_end = rest.find('?').unwrap_or(rest.len());
    if cap_end == 0 {
        return None;
    }
    Some(rest[..cap_end].to_string())
}

// ---------------------------------------------------------------- Optimal API body

/// Charset-aware body decode (JS logic): prefer gb2312 when charset says gb*,
/// reject decodings containing U+FFFD; None when nothing decodes cleanly.
pub fn decode_optimal_body(bytes: &[u8], content_type: &str) -> Option<String> {
    let ct = content_type.to_lowercase();
    let charset = extract_charset(&ct);
    let gb_first = charset.contains("gb");
    let order: [fn(&[u8]) -> String; 2] = if gb_first {
        [decode_gb2312_js, decode_utf8_js]
    } else {
        [decode_utf8_js, decode_gb2312_js]
    };
    for decode in order {
        let text = decode(bytes);
        if !text.is_empty() && !text.contains('\u{FFFD}') {
            return Some(text);
        }
    }
    None
}

fn extract_charset(content_type_lower: &str) -> String {
    // /charset=([^\s;]+)/i on the already-lowercased header.
    if let Some(pos) = content_type_lower.find("charset=") {
        let rest = &content_type_lower[pos + 8..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == ';')
            .unwrap_or(rest.len());
        return rest[..end].to_string();
    }
    String::new()
}

/// Base64-looking body preprocessing.
pub fn preprocess_base64_body(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.is_empty()
        && clean.len() % 4 == 0
        && clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        || (!clean.is_empty() && clean.len() % 4 == 0 && is_padded_base64_form(&clean))
    {
        if let Ok(bytes) = crate::crypto::atob_forgiving(&clean) {
            return decode_utf8_js(&bytes);
        }
    }
    text.to_string()
}

fn is_padded_base64_form(clean: &str) -> bool {
    // ^[A-Za-z0-9+/]+={0,2}$
    let b = clean.as_bytes();
    let mut i = 0;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'+' || b[i] == b'/') {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    let eq = b.len() - i;
    eq <= 2 && b[i..].iter().all(|&c| c == b'=')
}

/// Rewrite link lines appending an encoded `[remark]` marker (JS regex replace).
pub fn rewrite_links_with_remark(content: &str, remark: &str) -> String {
    let mut out = String::with_capacity(content.len() + 64);
    for (is_last, line_raw) in split_lines_keep_endings(content) {
        let (line, ending) = if let Some(stripped) = line_raw.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = line_raw.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (line_raw, "")
        };
        let _ = is_last;
        match find_link_scheme(line) {
            Some(start) => {
                let link = &line[start..];
                let marker = if link.contains('#') {
                    encode_uri_component(&format!(" [{}]", remark))
                } else {
                    encode_uri_component(&format!("#[{}]", remark))
                };
                out.push_str(&line[..start]);
                out.push_str(link);
                out.push_str(&marker);
                out.push_str(ending);
            }
            None => {
                out.push_str(line);
                out.push_str(ending);
            }
        }
    }
    out
}

fn split_lines_keep_endings(content: &str) -> Vec<(bool, &str)> {
    let mut parts: Vec<&str> = Vec::new();
    let mut start = 0usize;
    for (i, c) in content.char_indices() {
        if c == '\n' {
            parts.push(&content[start..=i]);
            start = i + 1;
        }
    }
    if start < content.len() {
        parts.push(&content[start..]);
    }
    let n = parts.len();
    parts
        .into_iter()
        .enumerate()
        .map(|(i, p)| (i + 1 == n, p))
        .collect()
}

/// Find first `[a-z][a-z0-9+\-.]*://` (case-insensitive) start index.
fn find_link_scheme(line: &str) -> Option<usize> {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i] as char;
        if c.is_ascii_alphabetic() {
            let mut j = i + 1;
            while j < b.len() {
                let cj = b[j] as char;
                if cj.is_ascii_alphanumeric() || cj == '+' || cj == '-' || cj == '.' {
                    j += 1;
                } else {
                    break;
                }
            }
            if line[j..].starts_with("://") {
                return Some(i);
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    None
}

fn ipv6_pattern_test(s: &str) -> bool {
    // /^[^[\]]*:[^[\]]*:[^[\]]/
    let mut colons = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '[' || c == ']' {
            return false;
        }
        if c == ':' {
            colons += 1;
            if colons == 2 {
                // need one more non-bracket char
                return matches!(chars.next(), Some(nc) if nc != '[' && nc != ']');
            }
        }
    }
    false
}

#[derive(Debug, Default)]
pub struct OptimalTextResult {
    pub results: Vec<String>,
    pub proxy_ip_pool: Vec<String>,
}

/// JS fetchOptimalAPI generic-branch text processing (non-CSV and both CSV
/// shapes). `text` is the original decoded text (not base64-preprocessed).
pub fn process_optimal_text(
    text: &str,
    url_port_param: Option<&str>,
    default_port: &str,
    remark: Option<&str>,
    as_proxy_ip: bool,
) -> OptimalTextResult {
    let mut out = OptimalTextResult::default();
    let trimmed = js_trim(text);
    let lines: Vec<String> = trimmed
        .split('\n')
        .map(|l| js_trim(l).to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let is_csv = lines.len() > 1 && lines[0].contains(',');
    if !is_csv {
        for line in &lines {
            let (host_part, remark_part) = match line.find('#') {
                Some(h) => (&line[..h], &line[h..]),
                None => (line.as_str(), ""),
            };
            let has_port = if host_part.starts_with('[') {
                // /\]:(\d+)$/
                match host_part.rfind("]:") {
                    Some(idx) => {
                        let tail = &host_part[idx + 2..];
                        !tail.is_empty()
                            && tail.bytes().all(|b| b.is_ascii_digit())
                            && idx + 2 + tail.len() == host_part.len()
                    }
                    None => false,
                }
            } else {
                match host_part.rfind(':') {
                    Some(ci) => {
                        let tail = &host_part[ci + 1..];
                        !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
                    }
                    None => false,
                }
            };
            let port = match url_port_param {
                Some(p) if !p.is_empty() => p,
                _ => default_port,
            };
            let ip_item = if has_port {
                line.clone()
            } else {
                format!("{}:{}{}", host_part, port, remark_part)
            };
            match remark {
                Some(r) if !r.is_empty() => {
                    let processed = if ip_item.contains('#') {
                        format!("{} [{}]", ip_item, r)
                    } else {
                        format!("{}#[{}]", ip_item, r)
                    };
                    out.results.push(processed);
                }
                _ => out.results.push(ip_item.clone()),
            }
            if as_proxy_ip {
                let host_only = ip_item.split('#').next().unwrap_or("").to_string();
                out.proxy_ip_pool.push(host_only);
            }
        }
        return out;
    }

    let headers: Vec<String> = lines[0]
        .split(',')
        .map(|h| js_trim(h).to_string())
        .collect();
    let data_lines = &lines[1..];
    let col = |cols: &[String], idx: i64| -> String {
        if idx < 0 {
            "undefined".to_string()
        } else {
            cols.get(idx as usize)
                .cloned()
                .unwrap_or_else(|| "undefined".to_string())
        }
    };
    let idx_of = |name: &str| {
        headers
            .iter()
            .position(|h| h == name)
            .map(|i| i as i64)
            .unwrap_or(-1)
    };

    if headers.iter().any(|h| h == "IPaddress")
        && headers.iter().any(|h| h == "port")
        && headers.iter().any(|h| h == "datacenter")
    {
        let ip_idx = idx_of("IPaddress");
        let port_idx = idx_of("port");
        let remark_idx = if idx_of("country") >= 0 {
            idx_of("country")
        } else if idx_of("city") >= 0 {
            idx_of("city")
        } else {
            idx_of("datacenter")
        };
        let tls_idx = idx_of("TLS");
        for line in data_lines {
            let cols: Vec<String> = line.split(',').map(|c| js_trim(c).to_string()).collect();
            if tls_idx >= 0 {
                let tls_val = cols.get(tls_idx as usize).cloned().unwrap_or_default();
                if tls_val.to_lowercase() != "true" {
                    continue;
                }
            }
            let ip_raw = col(&cols, ip_idx);
            let wrapped_ip = if ipv6_pattern_test(&ip_raw) {
                format!("[{}]", ip_raw)
            } else {
                ip_raw
            };
            let ip_item = format!(
                "{}:{}#{}",
                wrapped_ip,
                col(&cols, port_idx),
                col(&cols, remark_idx)
            );
            match remark {
                Some(r) if !r.is_empty() => out.results.push(format!("{} [{}]", ip_item, r)),
                _ => out.results.push(ip_item),
            }
            if as_proxy_ip {
                out.proxy_ip_pool
                    .push(format!("{}:{}", wrapped_ip, col(&cols, port_idx)));
            }
        }
    } else if headers.iter().any(|h| h.contains("IP"))
        && headers.iter().any(|h| h.contains("delay"))
        && headers.iter().any(|h| h.contains("download speed"))
    {
        let ip_idx = headers.iter().position(|h| h.contains("IP")).unwrap_or(0) as i64;
        let delay_idx = headers
            .iter()
            .position(|h| h.contains("delay"))
            .unwrap_or(0) as i64;
        let speed_idx = headers
            .iter()
            .position(|h| h.contains("download speed"))
            .unwrap_or(0) as i64;
        let port = match url_port_param {
            Some(p) if !p.is_empty() => p,
            _ => default_port,
        };
        for line in data_lines {
            let cols: Vec<String> = line.split(',').map(|c| js_trim(c).to_string()).collect();
            let ip_raw = col(&cols, ip_idx);
            let wrapped_ip = if ipv6_pattern_test(&ip_raw) {
                format!("[{}]", ip_raw)
            } else {
                ip_raw
            };
            let ip_item = format!(
                "{}:{}#CFoptimal {}ms {}MB/s",
                wrapped_ip,
                port,
                col(&cols, delay_idx),
                col(&cols, speed_idx)
            );
            match remark {
                Some(r) if !r.is_empty() => out.results.push(format!("{} [{}]", ip_item, r)),
                _ => out.results.push(ip_item),
            }
            if as_proxy_ip {
                out.proxy_ip_pool.push(format!("{}:{}", wrapped_ip, port));
            }
        }
    }
    out
}

// ---------------------------------------------------------------- resolveAddressPort helpers

pub fn resolve_address_port_str(s: &str) -> (String, i64) {
    let mut address = s.to_string();
    let mut port: i64 = 443;
    if s.contains("]:") {
        let parts: Vec<&str> = s.split("]:").collect();
        address = format!("{}]", parts[0]);
        if let Some(p) = parts.get(1).and_then(|x| js_parse_int(x)) {
            if p != 0 {
                port = p;
            }
        }
    } else if s.matches(':').count() == 1 && !s.starts_with('[') {
        let ci = s.rfind(':').unwrap();
        address = s[..ci].to_string();
        if let Some(p) = js_parse_int(&s[ci + 1..]) {
            if p != 0 {
                port = p;
            }
        }
    }
    (address, port)
}

pub fn parse_txt_proxy_record(txt_data: &[String]) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for data in txt_data {
        let mut d: &str = data;
        if d.starts_with('"') && d.ends_with('"') && d.len() >= 2 {
            d = &d[1..d.len() - 1];
        }
        let replaced = d.replace("\\010", ",").replace('\n', ",");
        for piece in replaced.split(',') {
            let t = js_trim(piece);
            if !t.is_empty() {
                out.push(resolve_address_port_str(t));
            }
        }
    }
    out
}

pub fn is_strict_ipv4_regex(s: &str) -> bool {
    crate::network::is_ip_hostname(s) && !s.contains(':')
}

/// `/^\[?(?:[a-fA-F0-9]{0,4}:){1,7}[a-fA-F0-9]{0,4}\]?$/`
pub fn is_loose_ipv6_regex(s: &str) -> bool {
    let mut t = s;
    if let Some(stripped) = t.strip_prefix('[') {
        t = stripped;
    }
    if let Some(stripped) = t.strip_suffix(']') {
        t = stripped;
    }
    let parts: Vec<&str> = t.split(':').collect();
    if parts.len() < 2 || parts.len() > 8 {
        return false;
    }
    parts
        .iter()
        .all(|p| p.len() <= 4 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn root_domain(target: &str) -> String {
    if target.contains('.') {
        let parts: Vec<&str> = target.split('.').collect();
        let n = parts.len();
        parts[n - 2..].join(".")
    } else {
        target.to_string()
    }
}

/// Seeded shuffle (JS uses an inconsistent comparator over a glibc LCG; the
/// exact permutation is engine-specific, so we Fisher-Yates with the same LCG).
pub fn seeded_shuffle(items: &mut Vec<(String, i64)>, target_domain: &str, uuid: &str) {
    let seed_str = format!("{}{}", root_domain(target_domain), uuid);
    let mut seed: f64 = 0.0;
    for c in seed_str.chars() {
        // JS: [...str] code points, charCodeAt(0) = first UTF-16 unit.
        seed += c as u32 as f64;
    }
    let next = |seed: &mut f64| -> f64 {
        let v = (*seed * 1103515245.0 + 12345.0).trunc();
        let m = v.rem_euclid(4294967296.0);
        *seed = (m as u64 & 0x7fff_ffff) as f64;
        *seed / 0x7fff_ffff as f64
    };
    if items.len() <= 1 {
        return;
    }
    for i in (1..items.len()).rev() {
        let r = next(&mut seed);
        let j = ((r * (i + 1) as f64).floor() as usize).min(i);
        items.swap(i, j);
    }
}
