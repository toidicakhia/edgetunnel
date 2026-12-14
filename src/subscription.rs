//! Subscription generators ported from `src/subscription/*.js`:
//! link builders, Clash/Sing-box/Surge hot-patchers.

use crate::crypto;
use crate::helpers::{encode_uri_component, js_to_string, random_path, safe_btoa};
use serde_json::{Map, Value};

// ------------------------------------------------------------------ links

/// URLSearchParams (application/x-www-form-urlencoded) component encoding.
pub fn form_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn params_to_string(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode_component(k), form_encode_component(v)))
        .collect::<Vec<_>>()
        .join("&")
}

pub struct VlessLinkParams {
    pub uuid: String,
    pub host: String,
    pub port: u32,
    pub tls: bool,
    pub security: String,
    pub transport: String,
    pub path: String,
    pub host_header: String,
    pub sni: String,
    pub fp: String,
    pub alpn: String,
    pub flow: String,
    pub name: String,
}

pub fn generate_vless_link(p: &VlessLinkParams) -> String {
    let mut params: Vec<(String, String)> = vec![
        ("encryption".into(), "none".into()),
        (
            "security".into(),
            if p.tls {
                if p.security.is_empty() {
                    "tls".into()
                } else {
                    p.security.clone()
                }
            } else {
                "none".into()
            },
        ),
        ("type".into(), p.transport.clone()),
    ];
    if !p.host_header.is_empty() {
        params.push(("host".into(), p.host_header.clone()));
    }
    if !p.path.is_empty() {
        params.push(("path".into(), p.path.clone()));
    }
    if !p.sni.is_empty() {
        params.push(("sni".into(), p.sni.clone()));
    }
    if !p.fp.is_empty() {
        params.push(("fp".into(), p.fp.clone()));
    }
    if !p.alpn.is_empty() {
        params.push(("alpn".into(), p.alpn.clone()));
    }
    if !p.flow.is_empty() {
        params.push(("flow".into(), p.flow.clone()));
    }
    let tag = if !p.name.is_empty() {
        format!("#{}", encode_uri_component(&p.name))
    } else {
        String::new()
    };
    format!(
        "vless://{}@{}:{}?{}{}",
        p.uuid,
        p.host,
        p.port,
        params_to_string(&params),
        tag
    )
}

pub fn generate_trojan_link(p: &VlessLinkParams) -> String {
    let mut params: Vec<(String, String)> = vec![
        (
            "security".into(),
            if p.tls {
                if p.security.is_empty() {
                    "tls".into()
                } else {
                    p.security.clone()
                }
            } else {
                "none".into()
            },
        ),
        ("type".into(), p.transport.clone()),
    ];
    if !p.host_header.is_empty() {
        params.push(("host".into(), p.host_header.clone()));
    }
    if !p.path.is_empty() {
        params.push(("path".into(), p.path.clone()));
    }
    if !p.sni.is_empty() {
        params.push(("sni".into(), p.sni.clone()));
    }
    if !p.fp.is_empty() {
        params.push(("fp".into(), p.fp.clone()));
    }
    if !p.alpn.is_empty() {
        params.push(("alpn".into(), p.alpn.clone()));
    }
    let tag = if !p.name.is_empty() {
        format!("#{}", encode_uri_component(&p.name))
    } else {
        String::new()
    };
    format!(
        "trojan://{}@{}:{}?{}{}",
        p.uuid,
        p.host,
        p.port,
        params_to_string(&params),
        tag
    )
}

pub fn generate_shadowsocks_link(
    method: &str,
    password: &str,
    host: &str,
    port: u32,
    name: &str,
) -> String {
    let user_info = format!("{}:{}", method, password);
    let b64 = safe_btoa(&user_info, &user_info).replace('=', "");
    let tag = if !name.is_empty() {
        format!("#{}", encode_uri_component(name))
    } else {
        String::new()
    };
    format!("ss://{}@{}:{}{}", b64, host, port, tag)
}

pub fn generate_socks5_link(
    host: &str,
    port: u32,
    username: &str,
    password: &str,
    name: &str,
) -> String {
    let auth = if !username.is_empty() && !password.is_empty() {
        format!(
            "{}:{}@",
            encode_uri_component(username),
            encode_uri_component(password)
        )
    } else {
        String::new()
    };
    let tag = if !name.is_empty() {
        format!("#{}", encode_uri_component(name))
    } else {
        String::new()
    };
    format!("socks5://{}{}:{}{}", auth, host, port, tag)
}

/// `buildBase64Subscription(links)`.
pub fn build_base64_subscription(links: &[String]) -> String {
    let valid: Vec<&String> = links.iter().filter(|l| !l.is_empty()).collect();
    let joined = valid
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    // safeBtoa(unescape(encodeURIComponent(joined)), safeBtoa(joined)):
    // unescape(encodeURIComponent(x)) == UTF-8 bytes read as Latin-1.
    let latin1: String = joined.bytes().map(|b| b as char).collect();
    safe_btoa(&latin1, &safe_btoa(&joined, ""))
}

// ------------------------------------------------------------------ surge

pub fn surge_subscription_hot_patch(content: &str, url: &str, config: &Value) -> String {
    let lines: Vec<&str> = if content.contains("\r\n") {
        content.split("\r\n").collect()
    } else {
        content.split('\n').collect()
    };
    let random_path_flag = crate::helpers::cfg_bool(config, "randomPath");
    let cfg_path = crate::helpers::cfg_string(config, "fullNodePath");
    let full_node_path = if random_path_flag {
        random_path(if cfg_path.is_empty() { "/" } else { &cfg_path })
    } else if cfg_path.is_empty() {
        "/".to_string()
    } else {
        cfg_path.clone()
    };
    let skip_cert_display = match config.as_object().and_then(|o| o.get("skipCertVerify")) {
        Some(v) => js_to_string(v),
        None => "undefined".to_string(),
    };
    let mut output = String::new();
    for x in &lines {
        if x.contains("= trojan,") && !x.contains("ws=true") && !x.contains("ws-path=") {
            let host = x
                .split("sni=")
                .nth(1)
                .and_then(|rest| rest.split(',').next())
                .unwrap_or("");
            let old_content = format!("sni={}, skip-cert-verify={}", host, skip_cert_display);
            let new_content = format!(
                "sni={}, skip-cert-verify={}, ws=true, ws-path={}, ws-headers=Host:\"{}\"",
                host,
                skip_cert_display,
                full_node_path.replace(',', "%2C"),
                host
            );
            // JS: replace(new RegExp(oldContent,'g'), newContent) treated as
            // regex; hosts in practice are plain — literal replace-all here.
            let replaced = x.replace(&old_content, &new_content);
            let replaced = crate::helpers::replace_first(&replaced, "[", "");
            let replaced = crate::helpers::replace_first(&replaced, "]", "");
            output.push_str(&replaced);
            output.push('\n');
        } else {
            output.push_str(x);
            output.push('\n');
        }
    }
    let first_nl = output.find('\n').unwrap_or(output.len());
    format!(
        "#!MANAGED-CONFIG {} interval={} strict=false{}",
        url,
        12 * 60 * 60,
        &output[first_nl..]
    )
}

pub type JsonMap = Map<String, Value>;

pub fn obj_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

pub fn obj_get_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    obj_get(v, key).and_then(|x| x.as_str())
}

// ------------------------------------------------------------------ clash

fn find_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() || from > h.len() - n.len() {
        // still allow search when from == len-n
        if !(from == h.len().saturating_sub(n.len()) && h.len() >= n.len()) {
            if h.len() < n.len() || from >= h.len() {
                return None;
            }
        }
    }
    let mut i = from;
    while i + n.len() <= h.len() {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    find_ci(haystack, needle, 0).is_some()
}

fn is_word_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn replace_mode_rule(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let b = text.as_bytes();
    let mut i = 0usize;
    let mut last = 0usize;
    while i + 5 <= b.len() {
        if &b[i..i + 5] == b"mode:" {
            let mut j = i + 5;
            while j < b.len() && (b[j] as char).is_whitespace() {
                j += 1;
            }
            if text[j..].starts_with("Rule") && (j + 4 >= b.len() || !is_word_char(b[j + 4])) {
                out.push_str(&text[last..i]);
                out.push_str("mode: rule");
                i = j + 4;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&text[last..]);
    out
}

fn matched_grpc_network(text: &str) -> bool {
    let b = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(pos) = find_ci(text, "network:", search_from) {
        // lookbehind: skip whitespace backwards
        let mut k = pos;
        while k > 0 && (b[k - 1] as char).is_whitespace() {
            k -= 1;
        }
        let ok_before = k == 0 || matches!(b[k - 1], b',' | b'{' | b'\n');
        if ok_before {
            let mut j = pos + "network:".len();
            while j < b.len() && (b[j] as char).is_whitespace() {
                j += 1;
            }
            // optional quote
            let mut v = j;
            let quote = if v < b.len() && (b[v] == b'"' || b[v] == b'\'') {
                let q = b[v];
                v += 1;
                Some(q)
            } else {
                None
            };
            if text[v..].starts_with("grpc") {
                let after = v + 4;
                let value_end_ok = match quote {
                    Some(q) => after < b.len() && b[after] == q,
                    None => after >= b.len() || !is_word_char(b[after]),
                };
                if value_end_ok {
                    let mut m = if quote.is_some() { after + 1 } else { after };
                    while m < b.len() && (b[m] as char).is_whitespace() {
                        m += 1;
                    }
                    if m >= b.len() || matches!(b[m], b',' | b'}' | b'\n' | b'#') {
                        return true;
                    }
                }
            }
        }
        search_from = pos + 1;
    }
    false
}

fn get_proxy_type(text: &str) -> String {
    // /type:\s*(\w+)/
    if let Some(pos) = text.find("type:") {
        let rest = &text[pos + 5..];
        let rest = rest.trim_start();
        let word: String = rest
            .chars()
            .take_while(|c| is_word_char(*c as u32 as u8) || *c == '_')
            .collect();
        // simpler: ascii word chars
        let word: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !word.is_empty() {
            return word;
        }
        let _ = word;
    }
    "vless".to_string()
}

fn get_credential_value(text: &str, flow: bool) -> Option<String> {
    let field = if get_proxy_type(text) == "trojan" {
        "password"
    } else {
        "uuid"
    };
    let pat = format!("{}:", field);
    let pos = text.find(&pat)?;
    let rest = &text[pos + pat.len()..];
    let rest = rest.trim_start();
    let end = if flow {
        rest.find(|c| c == ',' || c == '}' || c == '\n')
            .unwrap_or(rest.len())
    } else {
        rest.find('\n').unwrap_or(rest.len())
    };
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn add_inline_grpc_user_agent(text: &str, ua_yaml: &str) -> String {
    let Some(pos) = find_ci(text, "grpc-opts:", 0) else {
        return text.to_string();
    };
    let after_colon = pos + "grpc-opts:".len();
    let rest = &text[after_colon..];
    let brace_rel = rest.find('{');
    let Some(brace_rel) = brace_rel else {
        return text.to_string();
    };
    // \s* between colon and brace only
    if !rest[..brace_rel].chars().all(|c| c.is_whitespace()) {
        return text.to_string();
    }
    let brace_abs = after_colon + brace_rel;
    let Some(close_rel) = text[brace_abs..].find('}') else {
        return text.to_string();
    };
    let close_abs = brace_abs + close_rel;
    let inner = &text[brace_abs + 1..close_abs];
    if contains_ci(inner, "grpc-user-agent") {
        // Check /grpc-user-agent\s*:/i anywhere in inner
        let mut from = 0;
        let mut has = false;
        while let Some(p) = find_ci(inner, "grpc-user-agent", from) {
            let after = &inner[p + "grpc-user-agent".len()..];
            if after.trim_start().starts_with(':') {
                has = true;
                break;
            }
            from = p + 1;
        }
        if has {
            return text.to_string();
        }
    }
    let mut content = inner.trim().to_string();
    if content.ends_with(',') {
        content.pop();
        content = content.trim().to_string();
    }
    let patched = if content.is_empty() {
        format!("grpc-user-agent: {}", ua_yaml)
    } else {
        format!("{}, grpc-user-agent: {}", content, ua_yaml)
    };
    let mut out = String::with_capacity(text.len() + 32);
    out.push_str(&text[..pos]);
    out.push_str(&format!("grpc-opts: {{{}}}", patched));
    out.push_str(&text[close_abs + 1..]);
    out
}

fn insert_before_trailing_brace(text: &str, insertion: &str) -> String {
    let b = text.as_bytes();
    // /\}(\s*)$/
    let mut end = b.len();
    while end > 0 && (b[end - 1] as char).is_whitespace() {
        end -= 1;
    }
    if end > 0 && b[end - 1] == b'}' {
        let mut out = String::with_capacity(text.len() + insertion.len());
        out.push_str(&text[..end - 1]);
        out.push_str(insertion);
        out.push('}');
        out.push_str(&text[end..]);
        out
    } else {
        text.to_string()
    }
}

fn add_flow_format_grpc_user_agent(text: &str, ua_yaml: &str) -> String {
    if !matched_grpc_network(text) || contains_ci(text, "grpc-user-agent:") || {
        // /grpc-user-agent\s*:/i check
        let mut has = false;
        let mut from = 0;
        while let Some(p) = find_ci(text, "grpc-user-agent", from) {
            if text[p + "grpc-user-agent".len()..]
                .trim_start()
                .starts_with(':')
            {
                has = true;
                break;
            }
            from = p + 1;
        }
        has
    } {
        return text.to_string();
    }
    if find_ci(text, "grpc-opts:", 0)
        .map(|pos| {
            let rest = &text[pos + "grpc-opts:".len()..];
            let t = rest.trim_start();
            t.starts_with('{')
        })
        .unwrap_or(false)
    {
        return add_inline_grpc_user_agent(text, ua_yaml);
    }
    insert_before_trailing_brace(
        text,
        &format!(", grpc-opts: {{grpc-user-agent: {}}}", ua_yaml),
    )
}

fn line_indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_grpc_opts_line(line: &str) -> bool {
    // ^\s*grpc-opts:\s*(#.*)?$  OR  ^\s*grpc-opts:\s*\{.*\}\s*(#.*)?$
    let t = line.trim_start();
    let Some(rest) = t.strip_prefix("grpc-opts:") else {
        return false;
    };
    let rest = rest.trim_start();
    if rest.is_empty() || rest.starts_with('#') {
        return true;
    }
    if rest.starts_with('{') {
        if let Some(close) = rest.rfind('}') {
            let tail = rest[close + 1..].trim_start();
            return tail.is_empty() || tail.starts_with('#');
        }
    }
    false
}

fn is_grpc_opts_inline_line(line: &str) -> bool {
    let t = line.trim_start();
    let Some(rest) = t.strip_prefix("grpc-opts:") else {
        return false;
    };
    let rest = rest.trim_start();
    if !rest.starts_with('{') {
        return false;
    }
    if let Some(close) = rest.rfind('}') {
        let tail = rest[close + 1..].trim_start();
        return tail.is_empty() || tail.starts_with('#');
    }
    false
}

fn add_block_format_grpc_user_agent(
    lines: &mut Vec<String>,
    top_level_indent: usize,
    ua_yaml: &str,
) {
    let indent_str = " ".repeat(top_level_indent);
    let mut grpc_opts_index: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if line_indent(line) != top_level_indent {
            continue;
        }
        if is_grpc_opts_line(line) {
            grpc_opts_index = Some(idx);
            break;
        }
    }
    let Some(grpc_opts_index) = grpc_opts_index else {
        let mut insert_index: Option<usize> = None;
        for j in (0..lines.len()).rev() {
            if !lines[j].trim().is_empty() {
                insert_index = Some(j);
                break;
            }
        }
        if let Some(idx) = insert_index {
            lines.splice(
                idx + 1..idx + 1,
                [
                    format!("{}grpc-opts:", indent_str),
                    format!("{}  grpc-user-agent: {}", indent_str, ua_yaml),
                ],
            );
        }
        return;
    };
    if is_grpc_opts_inline_line(&lines[grpc_opts_index]) {
        if !contains_ci(&lines[grpc_opts_index], "grpc-user-agent:") {
            let patched = add_inline_grpc_user_agent(&lines[grpc_opts_index].clone(), ua_yaml);
            lines[grpc_opts_index] = patched;
        }
        return;
    }
    let mut block_end = lines.len();
    let mut child_indent = top_level_indent + 2;
    let mut has_ua = false;
    for idx in (grpc_opts_index + 1)..lines.len() {
        let line = &lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line_indent(line);
        if indent <= top_level_indent {
            block_end = idx;
            break;
        }
        if indent > top_level_indent && child_indent == top_level_indent + 2 {
            child_indent = indent;
        }
        // /^grpc-user-agent\s*:/
        if let Some(rest) = trimmed.strip_prefix("grpc-user-agent") {
            if rest.trim_start().starts_with(':') {
                has_ua = true;
            }
        }
    }
    if !has_ua {
        let new_line = format!("{}grpc-user-agent: {}", " ".repeat(child_indent), ua_yaml);
        lines.insert(block_end, new_line);
    }
}

fn add_block_format_ech_opts(
    lines: &mut Vec<String>,
    top_level_indent: usize,
    ech_sni: Option<&str>,
) {
    let mut insert_index: Option<usize> = None;
    for j in (0..lines.len()).rev() {
        if !lines[j].trim().is_empty() {
            insert_index = Some(j);
            break;
        }
    }
    let Some(idx) = insert_index else {
        return;
    };
    let indent = " ".repeat(top_level_indent);
    let mut ech_lines = vec![
        format!("{}ech-opts:", indent),
        format!("{}  enable: true", indent),
    ];
    if let Some(sni) = ech_sni {
        if !sni.is_empty() {
            ech_lines.push(format!("{}  query-server-name: {}", indent, sni));
        }
    }
    lines.splice(idx + 1..idx + 1, ech_lines);
}

fn insert_nameserver_policy(yaml: &str, hosts_entries: &str) -> String {
    // Existing policy: line starting with exactly two spaces + "nameserver-policy:"
    let lines: Vec<&str> = yaml.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with("  nameserver-policy:")
            && line[2 + "nameserver-policy:".len()..].trim().is_empty()
        {
            let mut out_lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
            out_lines.insert(i + 1, hosts_entries.to_string());
            return out_lines.join("\n");
        }
    }
    let mut out_lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    let mut dns_end: Option<usize> = None;
    let mut in_dns = false;
    for (idx, line) in out_lines.iter().enumerate() {
        if regex_dns_line(line) {
            in_dns = true;
            continue;
        }
        if in_dns
            && line
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic())
                .unwrap_or(false)
        {
            dns_end = Some(idx);
            break;
        }
    }
    let block = format!("  nameserver-policy:\n{}", hosts_entries);
    match dns_end {
        Some(idx) => out_lines.insert(idx, block),
        None => out_lines.push(block),
    }
    out_lines.join("\n")
}

fn regex_dns_line(line: &str) -> bool {
    // /^dns:\s*$/
    let t = line.strip_suffix(['\r']).unwrap_or(line);
    t.trim_start().starts_with("dns:") && t.trim().eq("dns:")
}

const CLASH_BASE_DNS_BLOCK: &str = "dns:\n  enable: true\n  default-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29\n    - 114.114.114.114\n  use-hosts: true\n  nameserver:\n    - https://sm2.doh.pub/dns-query\n    - https://dns.alidns.com/dns-query\n  fallback:\n    - 8.8.4.4\n    - 208.67.220.220\n  fallback-filter:\n    geoip: true\n    geoip-code: CN\n    ipcidr:\n      - 240.0.0.0/4\n      - 127.0.0.1/32\n      - 0.0.0.0/32\n    domain:\n      - '+.google.com'\n      - '+.facebook.com'\n      - '+.youtube.com'\n";

pub fn clash_subscription_hot_patch(content: &str, config: &Value) -> String {
    let uuid: Option<String> = obj_get_str(config, "UUID").map(|s| s.to_string());
    let ech_enable = crate::helpers::cfg_bool(config, "ECH");
    let mut hosts: Vec<String> = match obj_get(config, "HOSTS") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    };
    let ech_sni: Option<String> = obj_get(config, "ECHConfig")
        .and_then(|o| o.as_object().and_then(|m| m.get("SNI")))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let ech_dns: Option<String> = obj_get(config, "ECHConfig")
        .and_then(|o| o.as_object().and_then(|m| m.get("DNS")))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let need_ech = uuid.is_some() && ech_enable;
    let grpc_ua_raw: Option<String> = obj_get_str(config, "gRPCUserAgent")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let need_grpc =
        obj_get_str(config, "transportProtocol") == Some("grpc") && grpc_ua_raw.is_some();
    let grpc_ua_yaml: Option<String> = grpc_ua_raw
        .as_ref()
        .map(|ua| serde_json::to_string(ua).unwrap());

    let mut clash_yaml = replace_mode_rule(content);

    if !has_dns_block(&clash_yaml) {
        clash_yaml = format!("{}{}", CLASH_BASE_DNS_BLOCK, clash_yaml);
    }
    if let Some(sni) = &ech_sni {
        if !hosts.contains(sni) {
            hosts.push(sni.clone());
        }
    }
    if ech_enable && !hosts.is_empty() {
        let entries = hosts
            .iter()
            .map(|h| format!("    \"{}\": {}", h, ech_dns.clone().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join("\n");
        clash_yaml = insert_nameserver_policy(&clash_yaml, &entries);
    }
    if !need_ech && !need_grpc {
        return clash_yaml;
    }
    let uuid_trim = uuid.clone().unwrap_or_default().trim().to_string();
    let ua_yaml = grpc_ua_yaml.clone().unwrap_or_default();

    let lines: Vec<String> = clash_yaml.split('\n').map(|s| s.to_string()).collect();
    let mut processed: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim();
        if trimmed.starts_with("- {") {
            let mut full_node = line.clone();
            let mut brace_count: i64 =
                line.matches('{').count() as i64 - line.matches('}').count() as i64;
            while brace_count > 0 && i + 1 < lines.len() {
                i += 1;
                full_node.push('\n');
                full_node.push_str(&lines[i]);
                brace_count +=
                    lines[i].matches('{').count() as i64 - lines[i].matches('}').count() as i64;
            }
            if need_grpc {
                full_node = add_flow_format_grpc_user_agent(&full_node, &ua_yaml);
            }
            if need_ech
                && get_credential_value(&full_node, true).as_deref() == Some(uuid_trim.as_str())
            {
                let insertion = match &ech_sni {
                    Some(sni) => {
                        format!(", ech-opts: {{enable: true, query-server-name: {}}}", sni)
                    }
                    None => ", ech-opts: {enable: true}".to_string(),
                };
                full_node = insert_before_trailing_brace(&full_node, &insertion);
            }
            processed.push(full_node);
            i += 1;
        } else if trimmed.starts_with("- name:") {
            let mut node_lines: Vec<String> = vec![line.clone()];
            let base_indent = line_indent(line);
            let top_level_indent = base_indent + 2;
            i += 1;
            while i < lines.len() {
                let next_line = &lines[i];
                let next_trimmed = next_line.trim();
                if next_trimmed.is_empty() {
                    node_lines.push(next_line.clone());
                    i += 1;
                    break;
                }
                let next_indent = line_indent(next_line);
                if next_indent <= base_indent && next_trimmed.starts_with("- ") {
                    break;
                }
                if next_indent < base_indent && !next_trimmed.is_empty() {
                    break;
                }
                node_lines.push(next_line.clone());
                i += 1;
            }
            let node_text = node_lines.join("\n");
            if need_grpc && matched_grpc_network(&node_text) {
                add_block_format_grpc_user_agent(&mut node_lines, top_level_indent, &ua_yaml);
            }
            let node_text2 = node_lines.join("\n");
            if need_ech
                && get_credential_value(&node_text2, false).as_deref() == Some(uuid_trim.as_str())
            {
                add_block_format_ech_opts(&mut node_lines, top_level_indent, ech_sni.as_deref());
            }
            processed.extend(node_lines);
        } else {
            processed.push(line.clone());
            i += 1;
        }
    }
    processed.join("\n")
}

fn has_dns_block(yaml: &str) -> bool {
    // /^dns:\s*(?:\n|$)/m
    yaml.split('\n').any(|line| regex_dns_line(line))
}

// ------------------------------------------------------------------ sing-box

use std::collections::HashMap;

fn sb_to_array(v: Option<&Value>) -> Vec<Value> {
    match v {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a.clone(),
        Some(other) => vec![other.clone()],
    }
}

fn sb_ensure_route(root: &mut Value) -> &mut Map<String, Value> {
    let obj = root.as_object_mut().expect("root object");
    let entry = obj
        .entry("route".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    entry.as_object_mut().unwrap()
}

fn sb_get_dns_rule_server(rule: &Value) -> Option<String> {
    if !rule.is_object() {
        return None;
    }
    obj_get_str(rule, "server").map(|s| s.to_string())
}

fn sb_add_rule_set(root: &mut Value, typ: &str, code: &str) -> Option<String> {
    if code.is_empty() {
        return None;
    }
    let tag = format!("{}-{}", typ, code);
    // Snapshot legacy options + existing rule_set first (borrow management).
    let (mut rule_set, legacy_detour) = {
        let route = sb_ensure_route(root);
        let rs = match route.get("rule_set") {
            Some(Value::Array(a)) => a.clone(),
            other => sb_to_array(other),
        };
        let legacy_key = if typ == "geoip" { "geoip" } else { "geosite" };
        let detour = route
            .get(legacy_key)
            .and_then(|o| o.as_object().and_then(|m| m.get("download_detour")))
            .cloned()
            .filter(|v| crate::helpers::js_truthy(v));
        (rs, detour)
    };
    let exists = rule_set
        .iter()
        .any(|item| obj_get_str(item, "tag") == Some(tag.as_str()));
    if !exists {
        let mut entry = Map::new();
        entry.insert("tag".into(), Value::String(tag.clone()));
        entry.insert("type".into(), Value::String("remote".into()));
        entry.insert("format".into(), Value::String("binary".into()));
        entry.insert(
            "url".into(),
            Value::String(format!(
                "https://raw.githubusercontent.com/SagerNet/sing-{}/rule-set/{}.srs",
                typ, tag
            )),
        );
        if let Some(d) = legacy_detour {
            entry.insert("download_detour".into(), d);
        }
        rule_set.push(Value::Object(entry));
        // experimental.cache_file.enabled ??= true
        let root_obj = root.as_object_mut().unwrap();
        let experimental = root_obj
            .entry("experimental".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !experimental.is_object() {
            *experimental = Value::Object(Map::new());
        }
        let exp_obj = experimental.as_object_mut().unwrap();
        let cache_file = exp_obj
            .entry("cache_file".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !cache_file.is_object() {
            *cache_file = Value::Object(Map::new());
        }
        let cf_obj = cache_file.as_object_mut().unwrap();
        match cf_obj.get("enabled") {
            None | Some(Value::Null) => {
                cf_obj.insert("enabled".into(), Value::Bool(true));
            }
            _ => {}
        }
    }
    let route = sb_ensure_route(root);
    route.insert("rule_set".into(), Value::Array(rule_set));
    Some(tag)
}

fn sb_migrate_rule_set_field(root: &mut Value, rule: &mut Value) {
    if !rule.is_object() {
        return;
    }
    if obj_get_str(rule, "type") == Some("logical") {
        if let Some(Value::Array(rules)) = rule.as_object_mut().and_then(|o| o.get_mut("rules")) {
            if rules.iter().all(|r| r.is_object()) {
                for child in rules.iter_mut() {
                    sb_migrate_rule_set_field(root, child);
                }
                return;
            }
        }
    }
    let mut tags: Vec<String> = Vec::new();
    let geoips = sb_to_array(obj_get(rule, "geoip"));
    for g in &geoips {
        if let Some(gs) = g.as_str() {
            if gs.to_lowercase() == "private" {
                rule.as_object_mut()
                    .unwrap()
                    .insert("ip_is_private".into(), Value::Bool(true));
            } else if let Some(t) = sb_add_rule_set(root, "geoip", gs) {
                tags.push(t);
            }
        }
    }
    let source_geoips = sb_to_array(obj_get(rule, "source_geoip"));
    for g in &source_geoips {
        if let Some(gs) = g.as_str() {
            if let Some(t) = sb_add_rule_set(root, "geoip", gs) {
                tags.push(t);
            }
            rule.as_object_mut()
                .unwrap()
                .insert("rule_set_ip_cidr_match_source".into(), Value::Bool(true));
        }
    }
    let geosites = sb_to_array(obj_get(rule, "geosite"));
    for g in &geosites {
        if let Some(gs) = g.as_str() {
            if let Some(t) = sb_add_rule_set(root, "geosite", gs) {
                tags.push(t);
            }
        }
    }
    if !tags.is_empty() {
        let existing = sb_to_array(obj_get(rule, "rule_set"));
        let mut merged: Vec<Value> = existing
            .into_iter()
            .filter(|v: &Value| crate::helpers::js_truthy(v))
            .collect();
        for t in tags {
            let tv = Value::String(t);
            if !merged.contains(&tv) {
                merged.push(tv);
            }
        }
        rule.as_object_mut()
            .unwrap()
            .insert("rule_set".into(), Value::Array(merged));
    }
    let obj = rule.as_object_mut().unwrap();
    obj.remove("geoip");
    obj.remove("source_geoip");
    obj.remove("geosite");
}

fn sb_migrate_dns_rule(root: &mut Value, rule: &mut Value, rcode_map: &HashMap<String, String>) {
    sb_migrate_rule_set_field(root, rule);
    if !rule.is_object() {
        return;
    }
    if obj_get_str(rule, "type") == Some("logical") {
        let is_rules_array = matches!(obj_get(rule, "rules"), Some(Value::Array(_)));
        if is_rules_array {
            if let Some(Value::Array(rules)) = rule.as_object_mut().and_then(|o| o.get_mut("rules"))
            {
                for child in rules.iter_mut() {
                    sb_migrate_dns_rule(root, child, rcode_map);
                }
            }
            return;
        }
    }
    let server_tag = sb_get_dns_rule_server(rule);
    if let Some(tag) = &server_tag {
        if let Some(rcode) = rcode_map.get(tag) {
            let obj = rule.as_object_mut().unwrap();
            for key in [
                "server",
                "strategy",
                "disable_cache",
                "rewrite_ttl",
                "client_subnet",
                "timeout",
            ] {
                obj.remove(key);
            }
            obj.insert("action".into(), Value::String("predefined".into()));
            obj.insert("rcode".into(), Value::String(rcode.clone()));
            return;
        }
    }
    if server_tag.is_some() {
        let has_action = obj_get(rule, "action")
            .map(crate::helpers::js_truthy)
            .unwrap_or(false);
        if !has_action {
            rule.as_object_mut()
                .unwrap()
                .insert("action".into(), Value::String("route".into()));
        }
    }
}

fn sb_reference_reject(v: &Value) -> bool {
    match v {
        Value::String(s) => s == "REJECT",
        Value::Array(a) => a.iter().any(sb_reference_reject),
        Value::Object(o) => o.values().any(sb_reference_reject),
        _ => false,
    }
}

pub fn singbox_subscription_hot_patch(content: &str, config: &Value) -> Result<String, String> {
    let uuid: Option<String> = obj_get_str(config, "UUID").map(|s| s.to_string());
    let fingerprint: String = {
        let f = obj_get_str(config, "Fingerprint").unwrap_or("");
        if f.is_empty() {
            "chrome".to_string()
        } else {
            f.to_string()
        }
    };
    let ech_enable = crate::helpers::cfg_bool(config, "ECH");
    let ech_sni: String = obj_get(config, "ECHConfig")
        .and_then(|o| o.as_object().and_then(|m| m.get("SNI")))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("cloudflare-ech.com")
        .to_string();

    let text = crate::helpers::replace_first(content, "1.1.1.1", "8.8.8.8");
    let text = crate::helpers::replace_first(&text, "1.0.0.1", "8.8.4.4");

    let mut root: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if !root.is_object() {
        // JS would operate on properties of the parsed value; non-object roots
        // stringify back mostly unchanged. Keep behaviour simple.
        return Ok(serde_json::to_string_pretty(&root).unwrap());
    }

    // TUN inbound migration
    let inbound_len = match obj_get(&root, "inbounds") {
        Some(Value::Array(a)) => a.len(),
        _ => 0,
    };
    for idx in 0..inbound_len {
        // Work on a clone to satisfy the borrow checker; written back below.
        let mut inbound = match obj_get(&root, "inbounds") {
            Some(Value::Array(a)) => a[idx].clone(),
            _ => continue,
        };
        if !inbound.is_object() || obj_get_str(&inbound, "type") != Some("tun") {
            continue;
        }
        for (target_key, source_keys) in [
            ("address", vec!["inet4_address", "inet6_address"]),
            (
                "route_address",
                vec!["inet4_route_address", "inet6_route_address"],
            ),
            (
                "route_exclude_address",
                vec!["inet4_route_exclude_address", "inet6_route_exclude_address"],
            ),
        ] {
            let mut values = sb_to_array(obj_get(&inbound, target_key));
            for sk in &source_keys {
                values.extend(sb_to_array(obj_get(&inbound, sk)));
            }
            if !values.is_empty() {
                let mut dedup: Vec<Value> = Vec::new();
                for v in values {
                    if !dedup.contains(&v) {
                        dedup.push(v);
                    }
                }
                inbound
                    .as_object_mut()
                    .unwrap()
                    .insert(target_key.to_string(), Value::Array(dedup));
            }
            let io = inbound.as_object_mut().unwrap();
            for sk in &source_keys {
                io.remove(*sk);
            }
        }
        let mut added: Vec<Value> = Vec::new();
        if let Some(tag) = obj_get_str(&inbound, "tag").map(|s| s.to_string()) {
            if let Some(strategy) = obj_get(&inbound, "domain_strategy").cloned() {
                if crate::helpers::js_truthy(&strategy) {
                    let mut r = Map::new();
                    r.insert("inbound".into(), Value::String(tag.clone()));
                    r.insert("action".into(), Value::String("resolve".into()));
                    r.insert("strategy".into(), strategy);
                    added.push(Value::Object(r));
                }
            }
            let sniff = obj_get(&inbound, "sniff").cloned();
            if sniff
                .map(|v| crate::helpers::js_truthy(&v))
                .unwrap_or(false)
            {
                let mut r = Map::new();
                r.insert("inbound".into(), Value::String(tag.clone()));
                r.insert("action".into(), Value::String("sniff".into()));
                if let Some(t) = obj_get(&inbound, "sniff_timeout").cloned() {
                    r.insert("timeout".into(), t);
                }
                added.push(Value::Object(r));
            }
        }
        {
            let io = inbound.as_object_mut().unwrap();
            io.remove("sniff");
            io.remove("sniff_timeout");
            io.remove("domain_strategy");
        }
        // write inbound back
        if let Some(Value::Array(a)) = root.as_object_mut().unwrap().get_mut("inbounds") {
            a[idx] = inbound;
        }
        if !added.is_empty() {
            let existing = {
                let route = sb_ensure_route(&mut root);
                sb_to_array(route.get("rules"))
            };
            let mut merged = added;
            merged.extend(existing);
            let route = sb_ensure_route(&mut root);
            route.insert("rules".into(), Value::Array(merged));
        }
    }

    // Route rules patch
    let has_route_rules = matches!(obj_get(&root, "route"), Some(Value::Object(_)))
        && matches!(
            obj_get(&root, "route").and_then(|r| obj_get(r, "rules")),
            Some(Value::Array(_))
        );
    if has_route_rules {
        fn patch_route_rule(root: &mut Value, rule: &mut Value) {
            sb_migrate_rule_set_field(root, rule);
            let is_logical = obj_get_str(rule, "type") == Some("logical")
                && matches!(obj_get(rule, "rules"), Some(Value::Array(_)));
            if is_logical {
                if let Some(Value::Array(rules)) =
                    rule.as_object_mut().and_then(|o| o.get_mut("rules"))
                {
                    for child in rules.iter_mut() {
                        patch_route_rule(root, child);
                    }
                }
            } else if rule.is_object() {
                let has_outbound = obj_get(rule, "outbound")
                    .map(crate::helpers::js_truthy)
                    .unwrap_or(false);
                let has_action = obj_get(rule, "action")
                    .map(crate::helpers::js_truthy)
                    .unwrap_or(false);
                if has_outbound && !has_action {
                    rule.as_object_mut()
                        .unwrap()
                        .insert("action".into(), Value::String("route".into()));
                }
            }
        }
        let rules_len = match obj_get(&root, "route").and_then(|r| obj_get(r, "rules")) {
            Some(Value::Array(a)) => a.len(),
            _ => 0,
        };
        for idx in 0..rules_len {
            let mut rule = match obj_get(&root, "route").and_then(|r| obj_get(r, "rules")) {
                Some(Value::Array(a)) => a[idx].clone(),
                _ => break,
            };
            patch_route_rule(&mut root, &mut rule);
            if let Some(Value::Array(rules)) = root
                .as_object_mut()
                .unwrap()
                .get_mut("route")
                .and_then(|r| r.as_object_mut())
                .and_then(|o| o.get_mut("rules"))
            {
                rules[idx] = rule;
            }
        }
    }

    // DNS migration
    let dns_is_object = matches!(obj_get(&root, "dns"), Some(Value::Object(_)));
    if dns_is_object {
        sb_migrate_dns(&mut root);
    }

    // route.geoip/geosite cleanup + ntp detour
    if let Some(route) = obj_get(&root, "route").cloned() {
        if route.is_object() {
            let route_obj = root
                .as_object_mut()
                .unwrap()
                .get_mut("route")
                .unwrap()
                .as_object_mut()
                .unwrap();
            route_obj.remove("geoip");
            route_obj.remove("geosite");
        }
    }
    {
        let ntp_detour_direct = obj_get(&root, "ntp")
            .and_then(|n| n.as_object().and_then(|o| o.get("detour")))
            .map(|v| v.as_str() == Some("DIRECT"))
            .unwrap_or(false);
        if ntp_detour_direct {
            if let Some(ntp) = root.as_object_mut().unwrap().get_mut("ntp") {
                if let Some(o) = ntp.as_object_mut() {
                    o.remove("detour");
                }
            }
        }
    }

    // REJECT outbound injection
    {
        let outbounds_len = match obj_get(&root, "outbounds") {
            Some(Value::Array(a)) => a.len(),
            _ => 0,
        };
        if outbounds_len > 0 {
            let tags: Vec<String> = match obj_get(&root, "outbounds") {
                Some(Value::Array(a)) => a
                    .iter()
                    .filter_map(|o| obj_get_str(o, "tag").map(|s| s.to_string()))
                    .collect(),
                _ => Vec::new(),
            };
            if !tags.iter().any(|t| t == "REJECT") {
                let probe = serde_json::json!({
                    "outbounds": obj_get(&root, "outbounds").cloned().unwrap_or(Value::Null),
                    "route": obj_get(&root, "route").cloned().unwrap_or(Value::Null),
                });
                if sb_reference_reject(&probe) {
                    if let Some(Value::Array(a)) =
                        root.as_object_mut().unwrap().get_mut("outbounds")
                    {
                        let mut entry = Map::new();
                        entry.insert("type".into(), Value::String("block".into()));
                        entry.insert("tag".into(), Value::String("REJECT".into()));
                        a.push(Value::Object(entry));
                    }
                }
            }
        }
    }

    // UUID TLS hot patch
    if let Some(uuid_str) = &uuid {
        if let Some(Value::Array(outbounds)) = obj_get(&root, "outbounds").cloned() {
            let mut patched = outbounds;
            for outbound in patched.iter_mut() {
                if !outbound.is_object() {
                    continue;
                }
                let matches_uuid = obj_get_str(outbound, "uuid") == Some(uuid_str.as_str())
                    || obj_get_str(outbound, "password") == Some(uuid_str.as_str());
                if !matches_uuid {
                    continue;
                }
                let tls_missing_or_falsy = obj_get(outbound, "tls")
                    .map(|v| !crate::helpers::js_truthy(v))
                    .unwrap_or(true);
                if tls_missing_or_falsy {
                    let mut tls = Map::new();
                    tls.insert("enabled".into(), Value::Bool(true));
                    outbound
                        .as_object_mut()
                        .unwrap()
                        .insert("tls".into(), Value::Object(tls));
                }
                let tls_is_object = matches!(obj_get(outbound, "tls"), Some(Value::Object(_)));
                if tls_is_object {
                    if !fingerprint.is_empty() {
                        let mut utls = Map::new();
                        utls.insert("enabled".into(), Value::Bool(true));
                        utls.insert("fingerprint".into(), Value::String(fingerprint.clone()));
                        outbound
                            .as_object_mut()
                            .unwrap()
                            .get_mut("tls")
                            .unwrap()
                            .as_object_mut()
                            .unwrap()
                            .insert("utls".into(), Value::Object(utls));
                    }
                    if ech_enable {
                        let mut ech = Map::new();
                        ech.insert("enabled".into(), Value::Bool(true));
                        ech.insert("query_server_name".into(), Value::String(ech_sni.clone()));
                        outbound
                            .as_object_mut()
                            .unwrap()
                            .get_mut("tls")
                            .unwrap()
                            .as_object_mut()
                            .unwrap()
                            .insert("ech".into(), Value::Object(ech));
                    }
                }
            }
            root.as_object_mut()
                .unwrap()
                .insert("outbounds".into(), Value::Array(patched));
        }
    }

    Ok(serde_json::to_string_pretty(&root).unwrap())
}

fn sb_migrate_dns(root: &mut Value) {
    // legacy fakeip snapshot
    let legacy_fakeip: Option<Value> = obj_get(&root, "dns")
        .and_then(|d| obj_get(d, "fakeip"))
        .filter(|v| v.is_object())
        .cloned();

    let mut rcode_map: HashMap<String, String> = HashMap::new();
    let mut has_fakeip_server = false;

    // servers migration (work on a cloned vec, then write back)
    let servers_snapshot: Vec<Value> =
        match obj_get(&root, "dns").and_then(|d| obj_get(d, "servers")) {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
    let has_servers_array = matches!(
        obj_get(&root, "dns").and_then(|d| obj_get(d, "servers")),
        Some(Value::Array(_))
    );
    if has_servers_array {
        let mut migrated: Vec<Value> = Vec::new();
        for original in &servers_snapshot {
            if !original.is_object() {
                migrated.push(original.clone());
                continue;
            }
            let mut server = original.as_object().unwrap().clone();
            let raw_address = server
                .get("address")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mut parsed_address: Option<Map<String, Value>> = None;
            let mut parsed_rcode = String::new();
            if !raw_address.is_empty() {
                let lower = raw_address.to_lowercase();
                if lower == "fakeip" {
                    parsed_address = Some(single_type_map("fakeip"));
                } else if lower == "local" {
                    parsed_address = Some(single_type_map("local"));
                } else if lower.starts_with("rcode://") {
                    parsed_address = Some(single_type_map("rcode"));
                    parsed_rcode = raw_address["rcode://".len()..].to_lowercase();
                } else if lower.starts_with("dhcp://") {
                    let iface = &raw_address["dhcp://".len()..];
                    let mut m = single_type_map("dhcp");
                    if !iface.is_empty() && iface.to_lowercase() != "auto" {
                        m.insert("interface".into(), Value::String(iface.to_string()));
                    }
                    parsed_address = Some(m);
                } else {
                    if let Ok(u) = url::Url::parse(&raw_address) {
                        let typ = match u.scheme() {
                            "tcp" => Some("tcp"),
                            "udp" => Some("udp"),
                            "tls" => Some("tls"),
                            "quic" => Some("quic"),
                            "https" => Some("https"),
                            "h3" => Some("h3"),
                            _ => None,
                        };
                        if let Some(t) = typ {
                            let host_str = u.host_str().unwrap_or("");
                            let parsed_server = strip_sb_brackets(host_str);
                            let server_val = if !parsed_server.is_empty() {
                                parsed_server.to_string()
                            } else if let Some(h) = u.host_str() {
                                if let Some(p) = u.port() {
                                    format!("{}:{}", h, p)
                                } else {
                                    h.to_string()
                                }
                            } else {
                                raw_address.clone()
                            };
                            let mut m = Map::new();
                            m.insert("type".into(), Value::String(t.to_string()));
                            m.insert("server".into(), Value::String(server_val));
                            if let Some(p) = u.port() {
                                m.insert("server_port".into(), Value::Number(p.into()));
                            }
                            if (t == "https" || t == "h3")
                                && !u.path().is_empty()
                                && u.path() != "/dns-query"
                            {
                                m.insert("path".into(), Value::String(u.path().to_string()));
                            }
                            parsed_address = Some(m);
                        }
                    }
                    if parsed_address.is_none() {
                        let mut m = Map::new();
                        m.insert("type".into(), Value::String("udp".into()));
                        m.insert("server".into(), Value::String(raw_address.clone()));
                        parsed_address = Some(m);
                    }
                }
            }

            let parsed_type = parsed_address.as_ref().and_then(|m| {
                m.get("type")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });

            if parsed_type.as_deref() == Some("rcode") {
                let rcode = match parsed_rcode.as_str() {
                    "success" => "NOERROR",
                    "format_error" => "FORMERR",
                    "server_failure" => "SERVFAIL",
                    "name_error" => "NXDOMAIN",
                    "not_implemented" => "NOTIMP",
                    "refused" => "REFUSED",
                    _ => "NOERROR",
                };
                if let Some(tag) = server
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    rcode_map.insert(tag.to_string(), rcode.to_string());
                    let alt = if let Some(stripped) = tag.strip_prefix("dns_") {
                        stripped.to_string()
                    } else {
                        format!("dns_{}", tag)
                    };
                    rcode_map.insert(alt, rcode.to_string());
                }
                continue;
            }

            if let Some(pa) = parsed_address {
                server.remove("address");
                for (k, v) in pa {
                    server.insert(k, v);
                }
            }
            if server.get("address_resolver").is_some() && server.get("domain_resolver").is_none() {
                let v = server.remove("address_resolver").unwrap();
                server.insert("domain_resolver".into(), v);
            } else {
                server.remove("address_resolver");
            }
            if server.get("address_strategy").is_some() && server.get("domain_strategy").is_none() {
                let v = server.remove("address_strategy").unwrap();
                server.insert("domain_strategy".into(), v);
            } else {
                server.remove("address_strategy");
            }
            if server.get("detour").and_then(|v| v.as_str()) == Some("DIRECT") {
                server.remove("detour");
            }
            if server.get("type").and_then(|v| v.as_str()) == Some("fakeip") {
                has_fakeip_server = true;
                if let Some(lf) = &legacy_fakeip {
                    for key in ["inet4_range", "inet6_range"] {
                        if let Some(v) = obj_get(lf, key) {
                            if !server.contains_key(key) {
                                server.insert(key.to_string(), v.clone());
                            }
                        }
                    }
                }
            }
            migrated.push(Value::Object(server));
        }
        // write back
        if let Some(dns_obj) = root
            .as_object_mut()
            .and_then(|o| o.get_mut("dns"))
            .and_then(|d| d.as_object_mut())
        {
            dns_obj.insert("servers".into(), Value::Array(migrated));
        }
    }

    // legacy fakeip server creation
    if let Some(lf) = &legacy_fakeip {
        let enabled_not_false = obj_get(lf, "enabled")
            .map(|v| v.as_bool() != Some(false))
            .unwrap_or(true);
        if !has_fakeip_server && enabled_not_false {
            // JS: legacyFakeIP.enabled !== false (truthiness of undefined passes)
            let enabled_ok = !matches!(obj_get(lf, "enabled"), Some(Value::Bool(false)));
            if enabled_ok {
                let mut fake = Map::new();
                fake.insert("type".into(), Value::String("fakeip".into()));
                fake.insert("tag".into(), Value::String("fakeip".into()));
                let rules_snapshot: Vec<Value> =
                    match obj_get(&root, "dns").and_then(|d| obj_get(d, "rules")) {
                        Some(Value::Array(a)) => a.clone(),
                        _ => Vec::new(),
                    };
                for rule in &rules_snapshot {
                    if let Some(tag) = sb_get_dns_rule_server(rule) {
                        if tag.to_lowercase().contains("fakeip") {
                            fake.insert("tag".into(), Value::String(tag));
                            break;
                        }
                    }
                }
                for key in ["inet4_range", "inet6_range"] {
                    if let Some(v) = obj_get(lf, key) {
                        fake.insert(key.to_string(), v.clone());
                    }
                }
                if let Some(dns_obj) = root
                    .as_object_mut()
                    .and_then(|o| o.get_mut("dns"))
                    .and_then(|d| d.as_object_mut())
                {
                    match dns_obj.get_mut("servers") {
                        Some(Value::Array(a)) => a.push(Value::Object(fake)),
                        _ => {
                            dns_obj
                                .insert("servers".into(), Value::Array(vec![Value::Object(fake)]));
                        }
                    }
                }
            }
        }
    }

    // DNS rules migration
    let rules_snapshot: Vec<Value> = match obj_get(&root, "dns").and_then(|d| obj_get(d, "rules")) {
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    };
    let has_rules = matches!(
        obj_get(&root, "dns").and_then(|d| obj_get(d, "rules")),
        Some(Value::Array(_))
    );
    if has_rules {
        let option_fields = [
            "outbound",
            "server",
            "action",
            "strategy",
            "disable_cache",
            "rewrite_ttl",
            "client_subnet",
            "timeout",
        ];
        let mut migrated_rules: Vec<Value> = Vec::new();
        for rule_orig in &rules_snapshot {
            let mut rule = rule_orig.clone();
            let server_tag = sb_get_dns_rule_server(&rule);
            let outbound_vals = sb_to_array(obj_get(&rule, "outbound"));
            let outbound_any = outbound_vals.iter().any(|v| v.as_str() == Some("any"));
            let is_any_rule = rule.is_object()
                && obj_get_str(&rule, "type") != Some("logical")
                && server_tag.is_some()
                && outbound_any
                && rule
                    .as_object()
                    .unwrap()
                    .keys()
                    .all(|k| option_fields.contains(&k.as_str()));
            if is_any_rule {
                let tag = server_tag.clone().unwrap();
                let route = sb_ensure_route(root);
                if !route.contains_key("default_domain_resolver") {
                    let mut resolver = Map::new();
                    resolver.insert("server".into(), Value::String(tag));
                    for key in [
                        "strategy",
                        "disable_cache",
                        "rewrite_ttl",
                        "client_subnet",
                        "timeout",
                    ] {
                        if let Some(v) = obj_get(&rule, key) {
                            resolver.insert(key.to_string(), v.clone());
                        }
                    }
                    let val = if resolver.len() == 1 {
                        resolver.get("server").cloned().unwrap()
                    } else {
                        Value::Object(resolver)
                    };
                    route.insert("default_domain_resolver".into(), val);
                }
                continue;
            }
            sb_migrate_dns_rule(root, &mut rule, &rcode_map);
            migrated_rules.push(rule);
        }
        if let Some(dns_obj) = root
            .as_object_mut()
            .and_then(|o| o.get_mut("dns"))
            .and_then(|d| d.as_object_mut())
        {
            dns_obj.insert("rules".into(), Value::Array(migrated_rules));
        }
    }

    if let Some(dns_obj) = root
        .as_object_mut()
        .and_then(|o| o.get_mut("dns"))
        .and_then(|d| d.as_object_mut())
    {
        dns_obj.remove("fakeip");
        dns_obj.remove("independent_cache");
    }
}

fn single_type_map(t: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("type".into(), Value::String(t.to_string()));
    m
}

fn strip_sb_brackets(host: &str) -> &str {
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        &host[1..host.len() - 1]
    } else {
        host
    }
}

// ------------------------------------------------------------------ mixed subscription building (router /sub)

/// Classification of ADD.txt entries in the router mixed-subscription builder.
pub fn classify_add_entries(list: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut optimal_api: Vec<String> = Vec::new();
    let mut optimal_ip: Vec<String> = Vec::new();
    let mut other_nodes: Vec<String> = Vec::new();
    for element in list {
        if element.to_lowercase().starts_with("sub://") {
            optimal_api.push(element.clone());
            continue;
        }
        let remark_pos = element.find('#');
        let address_part = match remark_pos {
            Some(p) => &element[..p],
            None => element.as_str(),
        };
        let remark_part = match remark_pos {
            Some(p) => &element[p..],
            None => "",
        };
        if let Some(host) = find_sub_equals_host(element) {
            if host.contains('.') {
                let as_proxy = element.to_lowercase().contains("proxyip=true");
                let mut pushed = format!("sub://{}", host);
                if as_proxy {
                    pushed.push_str("?proxyip=true");
                }
                if let Some(hash) = element.find('#') {
                    pushed.push('#');
                    pushed.push_str(&element[hash + 1..]);
                }
                optimal_api.push(pushed);
                continue;
            }
        }
        if address_part.to_lowercase().starts_with("https://") {
            optimal_api.push(element.clone());
        } else if address_part.contains("://") {
            if let Some(hash) = element.find('#') {
                let (addr, remark) = element.split_at(hash);
                let decoded = crate::helpers::decode_uri_component(&remark[1..])
                    .unwrap_or_else(|_| remark[1..].to_string());
                other_nodes.push(format!("{}#{}", addr, encode_uri_component(&decoded)));
            } else {
                other_nodes.push(element.clone());
            }
        } else if address_part.contains('*') {
            optimal_ip.push(format!(
                "{}{}",
                crate::helpers::replace_wildcard_with_random_chars(address_part),
                remark_part
            ));
        } else {
            optimal_ip.push(element.clone());
        }
    }
    (optimal_api, optimal_ip, other_nodes)
}

/// `/sub\s*=\s*([^\s&#]+)/i` — returns the captured host token.
fn find_sub_equals_host(element: &str) -> Option<String> {
    let lower = element.to_lowercase();
    let mut search_from = 0usize;
    while let Some(pos) = find_sub_word(&lower, search_from) {
        let after = &element[pos + 3..];
        let after_trim = after.trim_start_matches(|c: char| c.is_whitespace());
        if let Some(rest) = after_trim.strip_prefix('=') {
            let rest = rest.trim_start_matches(|c: char| c.is_whitespace());
            let captured: String = rest
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '&' && *c != '#')
                .collect();
            if !captured.is_empty() {
                return Some(captured);
            }
            return None;
        }
        search_from = pos + 1;
    }
    None
}

fn find_sub_word(lower: &str, from: usize) -> Option<usize> {
    let mut i = from;
    let b = lower.as_bytes();
    while i + 3 <= b.len() {
        if &lower[i..i + 3] == "sub" {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn dedup_preserve(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for it in items {
        if !out.contains(&it) {
            out.push(it);
        }
    }
    out
}

/// Per-node address parse: /^(\[[\da-fA-F:]+\]|[\d.]+|[domain])(?::(\d+))?(?:#(.+))?$/
fn parse_node_address(raw: &str) -> Option<(String, String, String)> {
    // remark split at first '#': JS regex #(.+)$ greedy to end; '#' in
    // address part would be part of remark as regex anchors $ — the regex
    // matches remark from the first '#'? '(.+)' after # can include '#'.
    let (addr_port, remark_opt) = match raw.find('#') {
        Some(h) => (&raw[..h], Some(raw[h + 1..].to_string())),
        None => (raw, None),
    };
    if addr_port.is_empty() {
        return None;
    }
    // port split: bracketed IPv6 [..]:(port) or last ':' with all-digit tail
    // and a valid host part before it.
    let (host, port) = if addr_port.starts_with('[') {
        match addr_port.find("]:") {
            Some(close) => {
                let host = &addr_port[..close + 1];
                let tail = &addr_port[close + 2..];
                if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
                    (host.to_string(), tail.to_string())
                } else {
                    return None;
                }
            }
            None => {
                if valid_node_host(addr_port) {
                    (addr_port.to_string(), "443".to_string())
                } else {
                    return None;
                }
            }
        }
    } else {
        match addr_port.rfind(':') {
            Some(ci) => {
                let tail = &addr_port[ci + 1..];
                let head = &addr_port[..ci];
                if !tail.is_empty()
                    && tail.bytes().all(|b| b.is_ascii_digit())
                    && valid_node_host(head)
                {
                    (head.to_string(), tail.to_string())
                } else if valid_node_host(addr_port) {
                    (addr_port.to_string(), "443".to_string())
                } else {
                    return None;
                }
            }
            None => {
                if valid_node_host(addr_port) {
                    (addr_port.to_string(), "443".to_string())
                } else {
                    return None;
                }
            }
        }
    };
    let remark = remark_opt.unwrap_or_else(|| host.clone());
    Some((host, port, remark))
}

fn valid_node_host(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        return !inner.is_empty() && inner.chars().all(|c| c.is_ascii_hexdigit() || c == ':');
    }
    if s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        // IPv4-ish [\d.]+ branch (JS regex allows this loosely)
        return true;
    }
    // domain labels
    s.split('.').all(|label| {
        !label.is_empty()
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// Build mixed subscription node links (router.js flatMap builders).
/// `proxy_ip_pool` is accepted for signature parity; JS's pool-path branch
/// is dead code, so the pool never affects the output.
pub fn build_mixed_links(
    config: &Value,
    full_optimal_ips: &[String],
    _proxy_ip_pool: &[String],
    as_optimal: bool,
    is_loon_or_surge: bool,
) -> String {
    let transport = crate::config::get_transport_protocol_config(config);
    let ech_link_param = ech_param(config);
    let tls_fragment_param = match obj_get_str(config, "TLSFragment") {
        Some("Shadowrocket") => format!(
            "&fragment={}",
            encode_uri_component("1,40-60,30-50,tlshello")
        ),
        Some("Happ") => format!("&fragment={}", encode_uri_component("3,1,tlshello")),
        _ => String::new(),
    };
    let fingerprint = crate::helpers::js_field_string(config, "Fingerprint");
    let full_node_path_base = crate::helpers::cfg_string(config, "fullNodePath");
    let ss_cfg = obj_get(config, "SS").cloned().unwrap_or(Value::Null);
    let ss_tls = obj_get(&ss_cfg, "TLS")
        .map(crate::helpers::js_truthy)
        .unwrap_or(false);
    let ss_cipher = crate::helpers::js_field_string(&ss_cfg, "cipherMethod");
    let protocol_type_raw = crate::helpers::cfg_string(config, "protocolType");
    let placeholder = "00000000-0000-4000-8000-000000000000";

    let mut all_links: Vec<String> = Vec::new();
    for raw_address in full_optimal_ips {
        let Some((addr, port, remark)) = parse_node_address(raw_address) else {
            continue;
        };
        let mut full_node_path = full_node_path_base.clone();
        if is_loon_or_surge {
            full_node_path = full_node_path.replace(',', "%2C");
        }
        let transport_path =
            crate::config::get_transport_path_param_value(config, &full_node_path, as_optimal);
        let build_vless = |suffix: &str| -> String {
            let ps = if suffix.is_empty() {
                remark.clone()
            } else {
                format!("{} - {}", remark, suffix)
            };
            format!(
                "vless://{}@{}:{}?security=tls&type={}{}&{}=example.com&fp={}&sni=example.com&{}={}{}&encryption=none#{}",
                placeholder,
                addr,
                port,
                transport.typ,
                ech_link_param,
                transport.domain_field_name,
                fingerprint,
                transport.path_field_name,
                encode_uri_component(&transport_path),
                tls_fragment_param,
                encode_uri_component(&ps)
            )
        };
        let build_trojan = |suffix: &str| -> String {
            let ps = if suffix.is_empty() {
                remark.clone()
            } else {
                format!("{} - {}", remark, suffix)
            };
            format!(
                "trojan://{}@{}:{}?security=tls&type={}{}&{}=example.com&fp={}&sni=example.com&{}={}{}#{}",
                placeholder,
                addr,
                port,
                transport.typ,
                ech_link_param,
                transport.domain_field_name,
                fingerprint,
                transport.path_field_name,
                encode_uri_component(&transport_path),
                tls_fragment_param,
                encode_uri_component(&ps)
            )
        };
        let build_vmess = |suffix: &str| -> Option<String> {
            if as_optimal {
                return None;
            }
            let ps = if suffix.is_empty() {
                remark.clone()
            } else {
                format!("{} - {}", remark, suffix)
            };
            let tls_ports = ["443", "2053", "2083", "2087", "2096", "8443"];
            let is_tls = tls_ports.contains(&port.as_str());
            Some(crate::vmess::generate_vmess_link(
                &crate::vmess::VmessLinkParams {
                    host: addr.clone(),
                    port: port.clone(),
                    uuid: placeholder.into(),
                    security: "auto".into(),
                    net: if crate::helpers::cfg_string(config, "transportProtocol") == "grpc" {
                        "grpc".into()
                    } else {
                        "ws".into()
                    },
                    path: transport_path.clone(),
                    host_header: "example.com".into(),
                    tls: if is_tls { "tls".into() } else { String::new() },
                    sni: if is_tls {
                        "example.com".into()
                    } else {
                        String::new()
                    },
                    fp: if is_tls {
                        let f = crate::helpers::cfg_string(config, "Fingerprint");
                        if f.is_empty() {
                            "chrome".into()
                        } else {
                            f
                        }
                    } else {
                        String::new()
                    },
                    ps,
                },
            ))
        };
        let build_ss = |suffix: &str| -> Option<String> {
            if as_optimal {
                return None;
            }
            let ps = if suffix.is_empty() {
                remark.clone()
            } else {
                format!("{} - {}", remark, suffix)
            };
            let mut ss_port = port.clone();
            if !ss_tls {
                let tls_ports = [443i64, 2053, 2083, 2087, 2096, 8443];
                let non_tls = [80i64, 2052, 2082, 2086, 2095, 8080];
                if let Ok(pn) = port.parse::<i64>() {
                    if let Some(pos) = tls_ports.iter().position(|&x| x == pn) {
                        ss_port = non_tls[pos].to_string();
                    }
                }
            }
            let path_with_enc = if full_node_path.contains('?') {
                crate::helpers::replace_first(&full_node_path, "?", &format!("?enc={}&", ss_cipher))
            } else {
                format!("{}?enc={}", full_node_path, ss_cipher)
            };
            let escaped = path_with_enc.replace('=', "\\=").replace(',', "\\,");
            let ss_node_path = format!("{};mux=0", escaped);
            let userinfo = format!("{}:{}", ss_cipher, placeholder);
            let b64 = crypto::base64_encode(userinfo.as_bytes());
            let plugin_path = if crate::helpers::cfg_bool(config, "randomPath") {
                crate::helpers::random_path(&ss_node_path)
            } else {
                ss_node_path.clone()
            };
            let plugin = format!(
                "ray-plugin;mode=websocket;host=example.com;path={}{}",
                plugin_path,
                if ss_tls { ";tls" } else { "" }
            );
            Some(format!(
                "ss://{}@{}:{}?plugin=v2{}{}{}#{}",
                b64,
                addr,
                ss_port,
                encode_uri_component(&plugin),
                ech_link_param,
                tls_fragment_param,
                encode_uri_component(&ps)
            ))
        };

        let protocol_type = decide_protocol_type(config);
        match protocol_type.as_str() {
            "all" => {
                all_links.push(build_vless("VLESS"));
                all_links.push(build_trojan("Trojan"));
                if let Some(l) = build_vmess("VMess") {
                    all_links.push(l);
                }
                if let Some(l) = build_ss("SS") {
                    all_links.push(l);
                }
            }
            "vmess" => {
                if let Some(l) = build_vmess("") {
                    all_links.push(l);
                }
            }
            "ss" => {
                if let Some(l) = build_ss("") {
                    all_links.push(l);
                }
            }
            "trojan" => {
                all_links.push(build_trojan(""));
            }
            _ => {
                all_links.push(build_vless(""));
            }
        }
        let _ = &protocol_type_raw;
    }
    all_links.join("\n")
}

fn decide_protocol_type(config: &Value) -> String {
    // Router-level protocolType selection is applied by the caller via
    // config.protocolType override there; here mirror the inner selection:
    // (caller sets config["protocolType"] to the effective value first.)
    let pt = crate::helpers::cfg_string(config, "protocolType");
    let surge_context = false;
    let _ = surge_context;
    if pt.is_empty() {
        "all".to_string()
    } else {
        pt
    }
}

pub fn ech_param(config: &Value) -> String {
    if !crate::helpers::cfg_bool(config, "ECH") {
        return String::new();
    }
    let ech_cfg = obj_get(config, "ECHConfig").cloned().unwrap_or(Value::Null);
    let sni_part = match obj_get(&ech_cfg, "SNI") {
        Some(v) if crate::helpers::js_truthy(v) => format!("{}+", crate::helpers::js_to_string(v)),
        _ => String::new(),
    };
    let dns_part = match obj_get(&ech_cfg, "DNS") {
        Some(v) => crate::helpers::js_to_string(v),
        None => "undefined".to_string(),
    };
    format!(
        "&ech={}",
        encode_uri_component(&format!("{}{}", sni_part, dns_part))
    )
}

/// Personalize mixed content: replace placeholder UUID + example.com hosts.
pub fn personalize_mixed_subscription(content: &str, config: &Value) -> String {
    let uuid_real = crate::helpers::js_field_string(config, "UUID");
    let placeholder = "00000000-0000-4000-8000-000000000000";
    let mut text = content.replace(placeholder, &uuid_real);
    let placeholder_b64 = crypto::base64_encode(placeholder.as_bytes());
    let real_b64 = crypto::base64_encode(uuid_real.as_bytes());
    text = text.replace(&placeholder_b64, &real_b64);

    let hosts: Vec<String> = match obj_get(config, "HOSTS") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    };
    if hosts.is_empty() {
        return text;
    }
    // shuffled HOSTS (JS sort random comparator; Fisher-Yates here)
    let mut shuffled = hosts.clone();
    for i in (1..shuffled.len()).rev() {
        let j = crate::rng::random_usize_below(i + 1);
        shuffled.swap(i, j);
    }
    // Replace example.com pairwise: every pair shares one randomized host.
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut current_host: Option<String> = None;
    let mut rest = text.as_str();
    while let Some(pos) = rest.find("example.com") {
        out.push_str(&rest[..pos]);
        if count % 2 == 0 {
            let original = &shuffled[(count / 2) % shuffled.len()];
            current_host = Some(crate::helpers::replace_wildcard_with_random_chars(original));
        }
        out.push_str(current_host.as_deref().unwrap_or(""));
        count += 1;
        rest = &rest[pos + "example.com".len()..];
    }
    out.push_str(rest);
    let mut text = out;

    // VMess lines: decode base64 JSON, patch id/host/sni, re-encode.
    if text.contains("vmess://") {
        let mut vmess_idx = 0usize;
        let lines: Vec<String> = text
            .split('\n')
            .map(|line| {
                if !line.starts_with("vmess://") {
                    return line.to_string();
                }
                let b64 = line["vmess://".len()..].trim();
                let Ok(bytes) = crypto::atob_forgiving(b64) else {
                    return line.to_string();
                };
                let json_str: String = bytes.iter().map(|&b| b as char).collect();
                let Ok(mut obj) = serde_json::from_str::<Value>(&json_str) else {
                    return line.to_string();
                };
                if obj_get_str(&obj, "id") == Some(placeholder) {
                    if let Some(o) = obj.as_object_mut() {
                        o.insert("id".into(), Value::String(uuid_real.clone()));
                    }
                }
                let original = &shuffled[vmess_idx % shuffled.len()];
                let current = crate::helpers::replace_wildcard_with_random_chars(original);
                vmess_idx += 1;
                if let Some(o) = obj.as_object_mut() {
                    if o.get("host").and_then(|v| v.as_str()) == Some("example.com") {
                        o.insert("host".into(), Value::String(current.clone()));
                    }
                    if o.get("sni").and_then(|v| v.as_str()) == Some("example.com") {
                        let tls = o.get("tls").and_then(|v| v.as_str()).unwrap_or("");
                        o.insert(
                            "sni".into(),
                            Value::String(if tls == "tls" {
                                current.clone()
                            } else {
                                String::new()
                            }),
                        );
                    }
                }
                format!(
                    "vmess://{}",
                    crypto::base64_encode(obj.to_string().as_bytes())
                )
            })
            .collect();
        text = lines.join("\n");
    }
    text
}
