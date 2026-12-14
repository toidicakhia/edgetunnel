//! Proxy parameter parsing ported from `src/proxy/config.js`
//! (the fuller `getProxyParams`) and `src/core/proxy.js`
//! (`createRequestTCPConnector` is Workers-only and lives in the wasm layer).
//!
//! Supported chain types for dialing: socks5 / http / https.
//! turn / sstp are parsed (so `proxy_type` is set, disabling the speedtest
//! shortcut as in JS) but have no dialer — see wasm dial module.

use crate::crypto::base64_secret_decode;
use crate::helpers::{decode_uri_component, js_trim, replace_first};
use crate::protocol::parse_trojan_proxy_address;
use serde_json::Value;

#[derive(Debug, Clone, Default)]
pub struct ChainProxyParams {
    pub username: Option<String>,
    pub password: Option<String>,
    pub hostname: String,
    pub port: f64,
}

#[derive(Debug, Clone)]
pub struct ProxyContext {
    pub trojan_proxy_address: Option<(String, u16)>,
    pub proxy_ip: String,
    pub proxy_type: Option<String>,
    pub proxy_account: String,
    pub proxy_global: bool,
    pub proxy_params: ChainProxyParams,
    pub proxy_fallback: bool,
}

impl Default for ProxyContext {
    fn default() -> Self {
        ProxyContext {
            trojan_proxy_address: None,
            proxy_ip: String::new(),
            proxy_type: None,
            proxy_account: String::new(),
            proxy_global: false,
            proxy_params: ChainProxyParams::default(),
            proxy_fallback: true,
        }
    }
}

pub fn proxy_default_port(typ: &str) -> f64 {
    match typ.to_lowercase().as_str() {
        "socks5" => 1080.0,
        "http" => 80.0,
        "https" => 443.0,
        "turn" => 3478.0,
        "sstp" => 443.0,
        _ => 80.0,
    }
}

struct SearchParams<'a> {
    pairs: &'a [(String, String)],
}

impl<'a> SearchParams<'a> {
    fn get(&self, name: &str) -> Option<String> {
        self.pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }
    fn has(&self, name: &str) -> bool {
        self.pairs.iter().any(|(k, _)| k == name)
    }
}

/// JS `url.searchParams.get` truthiness helper: returns value if non-empty.
fn get_truthy(sp: &SearchParams, name: &str) -> Option<String> {
    sp.get(name).filter(|v| !v.is_empty())
}

pub fn get_socks5_account(address_in: &str, default_port: f64) -> Result<ChainProxyParams, String> {
    // trim, strip scheme://, cut at '#', trim again
    let mut s = js_trim(address_in).to_string();
    for scheme in ["socks5://", "http://", "https://", "turn://", "sstp://"] {
        let lower = s.to_lowercase();
        if lower.starts_with(scheme) {
            s = s[scheme.len()..].to_string();
            break;
        }
    }
    if let Some(hash) = s.find('#') {
        s.truncate(hash);
    }
    let mut address = js_trim(&s).to_string();

    let first_at = address.rfind('@');
    if let Some(at) = first_at {
        let mut auth = address[..at].replace("%3D", "=");
        if !auth.contains(':') && is_base64_form(&auth) {
            let bytes = crate::crypto::atob_forgiving(&auth)
                .map_err(|_| "InvalidCharacterError".to_string())?;
            auth = bytes.iter().map(|&b| b as char).collect();
        }
        address = format!("{}@{}", auth, &address[at + 1..]);
    }

    let at_index = address.rfind('@');
    let host_part_full = match at_index {
        Some(at) => address[at + 1..].to_string(),
        None => address.clone(),
    };
    let host_part = host_part_full.split('/').next().unwrap_or("").to_string();
    let auth_part = match at_index {
        Some(at) => address[..at].to_string(),
        None => String::new(),
    };
    let (username, password) = if !auth_part.is_empty() {
        let mut it = auth_part.split(':');
        let u = it.next().map(|s| s.to_string());
        let p = it.next().map(|s| s.to_string());
        (u, p)
    } else {
        (None, None)
    };
    if !auth_part.is_empty() {
        match &password {
            None => return Err(
                "Invalid SOCKS address format：auth section must be \"username:password\" form of"
                    .to_string(),
            ),
            Some(p) if p.is_empty() => return Err(
                "Invalid SOCKS address format：auth section must be \"username:password\" form of"
                    .to_string(),
            ),
            _ => {}
        }
    }

    let mut hostname = host_part.clone();
    let mut port = default_port;
    if host_part.contains("]:") {
        let mut it = host_part.splitn(2, "]:");
        let ipv6_host = it.next().unwrap_or("");
        let ipv6_port = it.next().unwrap_or("");
        hostname = format!("{}]", ipv6_host);
        port = number_from_digits(ipv6_port);
    } else if !host_part.starts_with('[') {
        let parts: Vec<&str> = host_part.split(':').collect();
        if parts.len() == 2 {
            hostname = parts[0].to_string();
            port = number_from_digits(parts[1]);
        }
    }
    if port.is_nan() {
        return Err("Invalid SOCKS address format：Port must be a number".to_string());
    }
    if hostname.contains(':') && !(hostname.starts_with('[') && hostname.ends_with(']')) {
        return Err(
            "Invalid SOCKS address format: IPv6 address must be enclosed in brackets, e.g. [2001:db8::1]"
                .to_string(),
        );
    }
    Ok(ChainProxyParams {
        username,
        password,
        hostname,
        port,
    })
}

fn number_from_digits(s: &str) -> f64 {
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        0.0 // JS Number("") === 0
    } else {
        digits.parse::<f64>().unwrap_or(f64::NAN)
    }
}

fn is_base64_form(s: &str) -> bool {
    // /^(?:[A-Z0-9+/]{4})*(?:[A-Z0-9+/]{2}==|[A-Z0-9+/]{3}=)?$/i
    let b = s.as_bytes();
    if b.len() % 4 != 0 {
        return false;
    }
    let mut eq = 0;
    while eq < b.len() && b[b.len() - 1 - eq] == b'=' {
        eq += 1;
    }
    if eq > 2 {
        return false;
    }
    let body = &b[..b.len() - eq];
    if body
        .iter()
        .any(|&c| !(c.is_ascii_alphanumeric() || c == b'+' || c == b'/'))
    {
        return false;
    }
    match eq {
        0 => true,
        1 => body.len() % 4 == 3,
        _ => body.len() % 4 == 2,
    }
}

fn extract_path_value(value: &str) -> String {
    if !value.contains("://") {
        match value.find('/') {
            Some(idx) if idx > 0 => value[..idx].to_string(),
            _ => value.to_string(),
        }
    } else {
        let parts: Vec<&str> = value.split("://").collect();
        if parts.len() != 2 {
            return value.to_string();
        }
        match parts[1].find('/') {
            Some(idx) if idx > 0 => format!("{}://{}", parts[0], &parts[1][..idx]),
            _ => value.to_string(),
        }
    }
}

/// Match `(socks5|http|https|turn|sstp)://(.+)$` case-insensitively at start.
fn parse_proxy_url_prefix(value: &str) -> Option<(String, String)> {
    let lower = value.to_lowercase();
    for scheme in ["socks5", "http", "https", "turn", "sstp"] {
        let pat = format!("{}://", scheme);
        if let Some(rest) = lower.strip_prefix(&pat) {
            if !rest.is_empty() {
                let account = value[value.len() - rest.len()..]
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .to_string();
                return Some((scheme.to_string(), account));
            }
        }
    }
    None
}

/// Find `/(type):/?/?(capture)` (case-insensitive) in pathname.
fn match_scheme_path(pathname: &str) -> Option<(String, String)> {
    let bytes = pathname.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            for (word, mapped) in [
                ("socks5", "socks5"),
                ("socks", "socks5"),
                ("sock", "socks5"),
                ("http", "http"),
                ("https", "https"),
                ("turn", "turn"),
                ("sstp", "sstp"),
            ] {
                let after = &pathname[i + 1..];
                if after.len() > word.len()
                    && after[..word.len()].eq_ignore_ascii_case(word)
                    && after.as_bytes()[word.len()] == b':'
                {
                    let mut j = word.len() + 1;
                    // :\/?\/?  — optional one or two slashes
                    let ab = after.as_bytes();
                    if j < ab.len() && ab[j] == b'/' {
                        j += 1;
                        if j < ab.len() && ab[j] == b'/' {
                            j += 1;
                        }
                    }
                    let cap_start = j;
                    let cap: String = after[cap_start..]
                        .chars()
                        .take_while(|c| *c != '/' && *c != '?' && *c != '#' && !c.is_whitespace())
                        .collect();
                    if !cap.is_empty() {
                        return Some((
                            mapped.to_string(),
                            cap.split('/').next().unwrap_or("").to_string(),
                        ));
                    }
                    let _ = mapped;
                }
            }
            // also plain "sock" mapping handled above via word list
        }
        i += 1;
    }
    None
}

/// Match `/(g?s5|socks5|g?http|g?https|g?turn|g?sstp)=([^/?#\s]+)` case-insensitively.
fn match_named_path(pathname: &str) -> Option<(String, String)> {
    let bytes = pathname.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            let after = &pathname[i + 1..];
            let lower_after = after.to_lowercase();
            // candidates in regex alternation order: g?s5, socks5, g?http, g?https, g?turn, g?sstp
            let candidates: Vec<String> = vec![
                "s5".into(),
                "gs5".into(),
                "socks5".into(),
                "http".into(),
                "ghttp".into(),
                "https".into(),
                "ghttps".into(),
                "turn".into(),
                "gturn".into(),
                "sstp".into(),
                "gsstp".into(),
            ];
            // JS tries g?s5 (gs5|s5) first, then socks5, then g?http, g?https...
            for cand in candidates {
                if lower_after.starts_with(&format!("{}=", cand)) {
                    let cap_raw = &after[cand.len() + 1..];
                    let cap: String = cap_raw
                        .chars()
                        .take_while(|c| *c != '/' && *c != '?' && *c != '#' && !c.is_whitespace())
                        .collect();
                    if cap.is_empty() {
                        continue;
                    }
                    let mapped = if cand.contains("sstp") {
                        "sstp"
                    } else if cand.contains("turn") {
                        "turn"
                    } else if cand.contains("https") {
                        "https"
                    } else if cand.contains("http") {
                        "http"
                    } else {
                        "socks5"
                    };
                    let account = cap.split('/').next().unwrap_or("").to_string();
                    return Some((format!("{}|{}", cand, mapped), account));
                }
            }
        }
        i += 1;
    }
    None
}

/// Match `/(proxyip[.=]|pyip=|ip=)([^?#\s]+)` on lowercased pathname.
fn match_proxyip_path(path_lower: &str) -> Option<String> {
    let bytes = path_lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            let after = &path_lower[i + 1..];
            for pat in ["proxyip=", "proxyip.", "pyip=", "ip="] {
                if let Some(rest) = after.strip_prefix(pat) {
                    let cap: String = rest
                        .chars()
                        .take_while(|c| *c != '?' && *c != '#' && !c.is_whitespace())
                        .collect();
                    if !cap.is_empty() {
                        return Some(cap);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

pub fn get_proxy_params(
    pathname_raw: &str,
    query_pairs: &[(String, String)],
    uuid: &str,
    default_proxy_ip: &str,
    default_proxy_fallback: bool,
) -> Result<ProxyContext, String> {
    let pathname = decode_uri_component(pathname_raw).map_err(|_| "URI malformed".to_string())?;
    let path_lower = pathname.to_lowercase();
    let sp = SearchParams { pairs: query_pairs };

    let mut proxy_ip = default_proxy_ip.to_string();
    let mut enable_proxy: Option<String> = None;
    let mut global_proxy = false;
    let mut account = String::new();
    let mut parsed = ChainProxyParams::default();
    let mut fallback = default_proxy_fallback;

    let mut ctx = ProxyContext {
        proxy_ip: proxy_ip.clone(),
        proxy_fallback: fallback,
        ..Default::default()
    };

    // /video/<base64Secret(JSON)> chain proxy
    if let Some(video_rest) = find_video_path(&pathname) {
        let secret_b64 = video_rest.trim_end_matches('/');
        match base64_secret_decode(secret_b64, uuid)
            .map_err(|_| "InvalidCharacterError".to_string())
            .and_then(|plain| serde_json::from_str::<Value>(&plain).map_err(|e| e.to_string()))
            .and_then(|json| {
                let typ = json
                    .as_object()
                    .and_then(|o| o.get("type"))
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => crate::helpers::js_to_string(other),
                    })
                    .unwrap_or_default();
                if typ.is_empty()
                    || proxy_default_port(&typ) <= 0.0
                        && !matches!(
                            typ.to_lowercase().as_str(),
                            "socks5" | "http" | "https" | "turn" | "sstp"
                        )
                {
                    return Err("chainproxyTypeinvalid".to_string());
                }
                let hostname = json.as_object().and_then(|o| o.get("hostname")).cloned();
                let port_v = json.as_object().and_then(|o| o.get("port")).cloned();
                let truthy =
                    |v: &Option<Value>| v.as_ref().map(crate::helpers::js_truthy).unwrap_or(false);
                if !truthy(&hostname) || !truthy(&port_v) {
                    return Err("Chain proxy missing hostname or port".to_string());
                }
                let port_num = match &port_v {
                    Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
                    Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(f64::NAN),
                    Some(other) => crate::helpers::js_to_string(other)
                        .parse::<f64>()
                        .unwrap_or(f64::NAN),
                    None => f64::NAN,
                };
                if port_num.is_nan() {
                    return Err("chain proxyPort invalid".to_string());
                }
                let get_str = |k: &str| -> Option<String> {
                    json.as_object()
                        .and_then(|o| o.get(k))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                };
                Ok(ChainProxyParams {
                    username: get_str("username"),
                    password: get_str("password"),
                    hostname: hostname
                        .as_ref()
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    port: port_num,
                })
                .and_then(|p| {
                    account = String::new();
                    proxy_ip = "chain proxy".to_string();
                    fallback = false;
                    global_proxy = true;
                    enable_proxy = Some(typ.to_lowercase());
                    parsed = ChainProxyParams { port: p.port, ..p };
                    Ok(())
                })
            }) {
            Ok(()) => {
                snapshot(
                    &mut ctx,
                    &proxy_ip,
                    &enable_proxy,
                    &account,
                    global_proxy,
                    &parsed,
                    fallback,
                );
                return Ok(ctx);
            }
            Err(e) => {
                eprintln!("parse chainproxyParamsfailed: {}", e);
            }
        }
    }

    account = get_truthy(&sp, "socks5")
        .or_else(|| get_truthy(&sp, "http"))
        .or_else(|| get_truthy(&sp, "https"))
        .or_else(|| get_truthy(&sp, "turn"))
        .or_else(|| get_truthy(&sp, "sstp"))
        .unwrap_or_default();
    global_proxy = sp.has("globalproxy");
    if get_truthy(&sp, "socks5").is_some() {
        enable_proxy = Some("socks5".into());
    } else if get_truthy(&sp, "http").is_some() {
        enable_proxy = Some("http".into());
    } else if get_truthy(&sp, "https").is_some() {
        enable_proxy = Some("https".into());
    } else if get_truthy(&sp, "turn").is_some() {
        enable_proxy = Some("turn".into());
    } else if get_truthy(&sp, "sstp").is_some() {
        enable_proxy = Some("sstp".into());
    }

    // trojan= path (independent, retained)
    if let Some(pos) = find_ci(&pathname, "/trojan=") {
        let rest = &pathname[pos + "/trojan=".len()..];
        let cap: String = rest
            .chars()
            .take_while(|c| *c != '?' && *c != '#' && !c.is_whitespace())
            .collect();
        let cleaned = cap.trim_end_matches('/');
        match parse_trojan_proxy_address(cleaned) {
            Ok(v) => ctx.trojan_proxy_address = Some(v),
            Err(e) => {
                eprintln!("parseTrojanProxyAddressfailed: {}", e);
                ctx.trojan_proxy_address = None;
            }
        }
    }

    fn set_proxy_ip(
        proxy_ip: &mut String,
        enable_proxy: &mut Option<String>,
        fallback: &mut bool,
        v: &str,
    ) {
        *proxy_ip = v.to_string();
        *enable_proxy = None;
        *fallback = false;
    }

    let query_proxy_ip = sp.get("proxyip");
    if let Some(q) = &query_proxy_ip {
        match parse_proxy_url_prefix(q) {
            Some((typ, acc)) => {
                enable_proxy = Some(typ);
                account = acc;
                global_proxy = true;
            }
            None => {
                set_proxy_ip(&mut proxy_ip, &mut enable_proxy, &mut fallback, q);
                snapshot(
                    &mut ctx,
                    &proxy_ip,
                    &enable_proxy,
                    &account,
                    global_proxy,
                    &parsed,
                    fallback,
                );
                return Ok(ctx);
            }
        }
    } else if let Some((typ, acc)) = match_scheme_path(&pathname) {
        enable_proxy = Some(typ);
        account = acc;
        global_proxy = true;
    } else if let Some((cand, acc)) = match_named_path(&pathname) {
        let mut parts = cand.split('|');
        let type_word = parts.next().unwrap_or("");
        let mapped = parts.next().unwrap_or("socks5");
        account = acc;
        enable_proxy = Some(mapped.to_string());
        if type_word.starts_with('g') {
            global_proxy = true;
        }
    } else if let Some(cap) = match_proxyip_path(&path_lower) {
        let path_proxy_value = extract_path_value(&cap);
        match parse_proxy_url_prefix(&path_proxy_value) {
            Some((typ, acc)) => {
                enable_proxy = Some(typ);
                account = acc;
                global_proxy = true;
            }
            None => {
                set_proxy_ip(
                    &mut proxy_ip,
                    &mut enable_proxy,
                    &mut fallback,
                    &path_proxy_value,
                );
                snapshot(
                    &mut ctx,
                    &proxy_ip,
                    &enable_proxy,
                    &account,
                    global_proxy,
                    &parsed,
                    fallback,
                );
                return Ok(ctx);
            }
        }
    }

    if account.is_empty() {
        enable_proxy = None;
        snapshot(
            &mut ctx,
            &proxy_ip,
            &enable_proxy,
            &account,
            global_proxy,
            &parsed,
            fallback,
        );
        return Ok(ctx);
    }

    let default_port = proxy_default_port(enable_proxy.as_deref().unwrap_or(""));
    match get_socks5_account(&account, default_port) {
        Ok(p) => {
            parsed = p;
            if get_truthy(&sp, "socks5").is_some() {
                enable_proxy = Some("socks5".into());
            } else if get_truthy(&sp, "http").is_some() {
                enable_proxy = Some("http".into());
            } else if get_truthy(&sp, "https").is_some() {
                enable_proxy = Some("https".into());
            } else if get_truthy(&sp, "turn").is_some() {
                enable_proxy = Some("turn".into());
            } else if get_truthy(&sp, "sstp").is_some() {
                enable_proxy = Some("sstp".into());
            } else if enable_proxy.is_none() {
                enable_proxy = Some("socks5".into());
            }
        }
        Err(e) => {
            eprintln!("parseSOCKS5address failed: {}", e);
            enable_proxy = None;
        }
    }
    snapshot(
        &mut ctx,
        &proxy_ip,
        &enable_proxy,
        &account,
        global_proxy,
        &parsed,
        fallback,
    );
    Ok(ctx)
}

fn snapshot(
    ctx: &mut ProxyContext,
    proxy_ip: &str,
    enable_proxy: &Option<String>,
    account: &str,
    global_proxy: bool,
    parsed: &ChainProxyParams,
    fallback: bool,
) {
    ctx.proxy_ip = proxy_ip.to_string();
    ctx.proxy_type = enable_proxy.clone();
    ctx.proxy_account = account.to_string();
    ctx.proxy_global = global_proxy;
    ctx.proxy_params = parsed.clone();
    ctx.proxy_fallback = fallback;
}

fn find_video_path(pathname: &str) -> Option<String> {
    // /\/video\/(.+)$/i  — first case-insensitive "/video/"
    let pos = find_ci(pathname, "/video/")?;
    let rest = &pathname[pos + "/video/".len()..];
    // '.' excludes '\n': take up to first newline; require non-empty
    let line = rest.split('\n').next().unwrap_or("");
    if line.is_empty() {
        None
    } else {
        Some(line.to_string())
    }
}

fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if h.len() < n.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

/// Glob matcher with `*` wildcards only (GO2SOCKS5 patterns vs hostname).
pub fn go2socks5_matches(patterns_csv: &str, host: &str) -> bool {
    let host_l = host.to_lowercase();
    for raw in patterns_csv.split(',') {
        let pat = js_trim(raw).to_lowercase();
        if pat.is_empty() {
            continue;
        }
        if glob_match(&pat, &host_l) {
            return true;
        }
    }
    false
}

fn glob_match(pat: &str, text: &str) -> bool {
    // iterative glob with '*' wildcard
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark): (Option<usize>, usize) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Suppress unused warning for replace_first import kept for parity helpers.
#[allow(dead_code)]
fn _unused() {
    let _ = replace_first("", "", "");
}
