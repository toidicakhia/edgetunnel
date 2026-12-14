//! Workers network glue: env/KV access, fetch helpers, DoH queries with
//! cache, proxy-IP resolution, optimal-IP/subscription fetching, and
//! Cloudflare usage queries. Pure parsing lives in the core modules.

use crate::config::{
    apply_usage, default_usage, extract_account_id, usage_from_graphql, UsageRequest,
};
use crate::constants::FEATURE_CODE_DICT;
use crate::crypto::atob_forgiving;
use crate::doh::{self, DnsRecord};
use crate::helpers::{js_to_string, js_trim, parse_to_array_str};
use crate::network::identify_isp;
use crate::state::Settings;
use futures::StreamExt as _;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;
use url::Url;
use worker::{Env, Fetch, Headers, Method, Request, RequestInit, Response};

// ------------------------------------------------------------------ env/KV

pub fn env_var(env: &Env, name: &str) -> Option<String> {
    env.var(name).ok().map(|v| v.to_string())
}

pub fn env_var_any(env: &Env, names: &[&str]) -> Option<String> {
    for n in names {
        if let Some(v) = env_var(env, n) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

pub async fn kv_get(env: &Env, key: &str) -> Option<String> {
    let kv = env.kv("KV").ok()?;
    match kv.get(key).text().await {
        Ok(v) => v,
        Err(_) => None,
    }
}

pub async fn kv_put(env: &Env, key: &str, value: &str) {
    if let Ok(kv) = env.kv("KV") {
        if let Ok(builder) = kv.put(key, value) {
            let _ = builder.execute().await;
        }
    }
}

pub fn has_kv(env: &Env) -> bool {
    env.kv("KV").is_ok()
}

// ------------------------------------------------------------------ time

pub fn now_millis() -> u64 {
    worker::Date::now().as_millis()
}

/// JS `Date.toISOString()` for a millis timestamp (UTC).
pub fn iso_from_millis(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let millis = ms % 1000;
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    let (hh, mm, ss) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    let (y, mo, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y, mo, d, hh, mm, ss, millis
    )
}

fn civil_from_days(z_in: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days, epoch 1970-01-01.
    let z = z_in + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub async fn sleep_ms(ms: u64) {
    worker::Delay::from(Duration::from_millis(ms)).await;
}

pub async fn race_timeout<F, T>(fut: F, ms: u64, timeout_msg: &str) -> Result<T, String>
where
    F: std::future::Future<Output = T>,
{
    use futures::FutureExt as _;
    let fut = Box::pin(fut);
    let delay = Box::pin(worker::Delay::from(Duration::from_millis(ms)));
    match futures::future::select(fut, delay).await {
        futures::future::Either::Left((v, _)) => Ok(v),
        futures::future::Either::Right((_, _)) => Err(timeout_msg.to_string()),
    }
}

// ------------------------------------------------------------------ fetch helpers

pub struct FetchOutcome {
    pub status: u16,
    pub headers: Headers,
    pub body: Vec<u8>,
}

pub async fn fetch_bytes(
    url_str: &str,
    method: Method,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
) -> Result<FetchOutcome, String> {
    let mut req = Request::new(url_str, method).map_err(|e| e.to_string())?;
    for (k, v) in &headers {
        let _ = req.headers_mut().map(|h| h.set(k, v));
    }
    if let Some(bytes) = body {
        let mut init = RequestInit::new();
        init.with_method(req.method());
        init.with_headers(req.headers().clone());
        init.with_body(Some(js_sys::Uint8Array::from(bytes.as_slice()).into()));
        req = Request::new_with_init(url_str, &init).map_err(|e| e.to_string())?;
    }
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status_code();
    let headers = resp.headers().clone();
    let bytes = resp.bytes().await.unwrap_or_default();
    Ok(FetchOutcome {
        status,
        headers,
        body: bytes,
    })
}

pub async fn fetch_json_value(
    url_str: &str,
    headers: Vec<(String, String)>,
) -> Result<Value, String> {
    let out = fetch_bytes(url_str, Method::Get, headers, None).await?;
    if !(200..300).contains(&out.status) {
        return Err(format!("http {}", out.status));
    }
    serde_json::from_slice(&out.body).map_err(|e| e.to_string())
}

pub fn header_get(headers: &Headers, name: &str) -> Option<String> {
    headers.get(name).ok().flatten()
}

// ------------------------------------------------------------------ DoH

struct DohCacheEntry {
    data: Vec<String>,
    expiry_ms: u64,
}

fn doh_cache() -> &'static Mutex<Vec<(String, DohCacheEntry)>> {
    static CACHE: std::sync::OnceLock<Mutex<Vec<(String, DohCacheEntry)>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

pub async fn doh_query(
    domain: &str,
    record_type: &str,
    service: &str,
    settings: &Settings,
) -> Vec<DnsRecord> {
    let normalized_domain = js_trim(domain)
        .to_lowercase()
        .strip_suffix('.')
        .map(|s| s.to_string())
        .unwrap_or_else(|| js_trim(domain).to_lowercase());
    let normalized_type = js_trim(record_type).to_uppercase();
    let buffer_key = format!("{}:{}", normalized_domain, normalized_type);
    let qtype = doh::doh_record_type(&normalized_type);
    let now = now_millis();

    {
        let cache = doh_cache().lock().unwrap();
        if let Some((_, entry)) = cache.iter().find(|(k, _)| *k == buffer_key) {
            if now < entry.expiry_ms {
                return entry
                    .data
                    .iter()
                    .map(|d| DnsRecord {
                        name: String::new(),
                        rtype: qtype,
                        ttl: 0,
                        data: d.clone(),
                        rdata: Vec::new(),
                    })
                    .collect();
            }
        }
    }

    let query = doh::build_dns_query(&normalized_domain, qtype);
    let outcome = fetch_bytes(
        service,
        Method::Post,
        vec![
            ("Content-Type".into(), "application/dns-message".into()),
            ("Accept".into(), "application/dns-message".into()),
        ],
        Some(query),
    )
    .await;
    let outcome = match outcome {
        Ok(o) => o,
        Err(e) => {
            worker::console_error!(
                "[doHQuery] query failed {} {} via {}: {}",
                domain,
                record_type,
                service,
                e
            );
            return Vec::new();
        }
    };
    if !(200..300).contains(&outcome.status) {
        worker::console_warn!(
            "[doHQuery] request failed {} {} via {} response code:{}",
            domain,
            record_type,
            service,
            outcome.status
        );
        return Vec::new();
    }
    let answers = match doh::parse_dns_response(&outcome.body) {
        Ok(a) => a,
        Err(_) => {
            worker::console_error!(
                "[doHQuery] query failed {} {} (parse error)",
                domain,
                record_type
            );
            return Vec::new();
        }
    };

    let related: Vec<&DnsRecord> = answers.iter().filter(|a| a.rtype == qtype).collect();
    let min_ttl = related.iter().map(|a| a.ttl).min().unwrap_or(0) as u64;
    let buffer_ttl = min_ttl.max(300);
    let buffer_data: Vec<String> = related.iter().map(|a| a.data.clone()).collect();
    if !buffer_data.is_empty() || answers.is_empty() {
        let mut cache = doh_cache().lock().unwrap();
        if cache.len() >= doh::DOH_BUFFER_MAX_ENTRIES {
            let now2 = now_millis();
            cache.retain(|(_, e)| now2 < e.expiry_ms);
            if cache.len() >= doh::DOH_BUFFER_MAX_ENTRIES {
                cache.remove(0);
            }
        }
        let expiry = now_millis() + buffer_ttl * 1000;
        if let Some((_, entry)) = cache.iter_mut().find(|(k, _)| *k == buffer_key) {
            entry.data = buffer_data;
            entry.expiry_ms = expiry;
        } else {
            cache.push((
                buffer_key,
                DohCacheEntry {
                    data: buffer_data,
                    expiry_ms: expiry,
                },
            ));
        }
    }
    settings.log(&format!(
        "[doHQuery] {} {} -> {} records",
        domain,
        record_type,
        answers.len()
    ));
    answers
}

pub async fn resolve_address_port(
    proxy_ip: &str,
    target_domain: &str,
    uuid: &str,
    settings: &Settings,
) -> Vec<(String, i64)> {
    let lowered = proxy_ip.to_lowercase();
    let entries = parse_to_array_str(&lowered);
    let mut all: Vec<(String, i64)> = Vec::new();
    for single in &entries {
        let (address, default_port) = doh::resolve_address_port_str(single);
        let mut port = default_port;
        if single.contains(".tp") {
            if let Some(pos) = single.find(".tp") {
                let rest = &single[pos + 3..];
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !digits.is_empty() {
                    // JS: port = parseInt(match[1]) with no fallback (may be 0)
                    port = digits.parse::<i64>().unwrap_or(0);
                }
            }
        }
        if is_ip_literal(&address) {
            all.push((address, port));
            continue;
        }
        let (txt_records, a_records) = futures::join!(
            doh_query(
                &address,
                "TXT",
                "https://cloudflare-dns.com/dns-query",
                settings
            ),
            doh_query(
                &address,
                "A",
                "https://cloudflare-dns.com/dns-query",
                settings
            )
        );
        let txt_data: Vec<String> = txt_records
            .into_iter()
            .filter(|r| r.rtype == 16)
            .map(|r| r.data)
            .collect();
        let txt_addrs = doh::parse_txt_proxy_record(&txt_data);
        if !txt_addrs.is_empty() {
            all.extend(txt_addrs);
            continue;
        }
        let ipv4_list: Vec<String> = a_records
            .into_iter()
            .filter(|r| r.rtype == 1)
            .map(|r| r.data)
            .collect();
        if !ipv4_list.is_empty() {
            for ip in ipv4_list {
                all.push((ip, port));
            }
            continue;
        }
        let aaaa = doh_query(
            &address,
            "AAAA",
            "https://cloudflare-dns.com/dns-query",
            settings,
        )
        .await;
        let ipv6_list: Vec<String> = aaaa
            .into_iter()
            .filter(|r| r.rtype == 28)
            .map(|r| format!("[{}]", r.data))
            .collect();
        if !ipv6_list.is_empty() {
            for ip in ipv6_list {
                all.push((ip, port));
            }
        } else {
            all.push((address, port));
        }
    }
    all.sort_by(|a, b| a.0.cmp(&b.0));
    doh::seeded_shuffle(&mut all, target_domain, uuid);
    all.truncate(8);
    all
}

fn is_ip_literal(address: &str) -> bool {
    // strict IPv4 regex OR loose IPv6 regex from resolveAddressPort
    let strict_v4 = {
        let parts: Vec<&str> = address.split('.').collect();
        parts.len() == 4
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.len() <= 3
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u32>().map(|v| v <= 255).unwrap_or(false)
            })
    };
    strict_v4 || doh::is_loose_ipv6_regex(address)
}

// ------------------------------------------------------------------ random IPs

pub async fn generate_random_ips(
    cn_isp_param: Option<String>,
    cf_country: Option<&str>,
    cf_asn: Option<&str>,
    cf_org: Option<&str>,
    count: usize,
    specified_port: Option<String>, // None == JS numeric -1 sentinel
) -> Result<Vec<String>, String> {
    let isp_file_id = match cn_isp_param {
        Some(ref p) if ["ct", "cu", "cmcc", "cf"].contains(&p.as_str()) => p.clone(),
        _ => identify_isp(cf_country, cf_asn, cf_org).to_string(),
    };
    let cidr_url = if isp_file_id == "cf" {
        format!(
            "https://raw.githubusercontent.com/{}/{}/main/CF-CIDR.txt",
            FEATURE_CODE_DICT[1], FEATURE_CODE_DICT[1]
        )
    } else {
        format!(
            "https://raw.githubusercontent.com/{}/{}/main/CF-CIDR/{}.txt",
            FEATURE_CODE_DICT[1], FEATURE_CODE_DICT[1], isp_file_id
        )
    };
    let cfname = doh::isp_name(&isp_file_id);
    let cidr_list: Vec<String> = match fetch_bytes(&cidr_url, Method::Get, Vec::new(), None).await {
        Ok(out) if (200..300).contains(&out.status) => {
            parse_to_array_str(&String::from_utf8_lossy(&out.body))
        }
        _ => vec!["104.16.0.0/13".to_string()],
    };
    if cidr_list.is_empty() {
        return Err("generateRandomIPFromCIDR: undefined cidr".to_string());
    }
    Ok(doh::generate_random_ips_from_cidrs(
        &cidr_list,
        count,
        specified_port,
        cfname,
    ))
}

// ------------------------------------------------------------------ optimal sub generator

pub async fn fetch_optimal_sub_generator_data(host_in: &str) -> (Vec<String>, String) {
    let mut optimal_ip: Vec<String> = Vec::new();
    let mut other_nodes = String::new();
    let mut formatted = host_in.to_string();
    // replace ^sub:// (ci) with https://
    if formatted.len() >= 6 && formatted[..6].eq_ignore_ascii_case("sub://") {
        formatted = format!("https://{}", &formatted[6..]);
    }
    if let Some(h) = formatted.find('#') {
        formatted.truncate(h);
    }
    if let Some(q) = formatted.find('?') {
        formatted.truncate(q);
    }
    if !(formatted.to_lowercase().starts_with("http://")
        || formatted.to_lowercase().starts_with("https://"))
    {
        formatted = format!("https://{}", formatted);
    }
    let parsed = crate::helpers::try_parse_url(&formatted);
    let Some(url) = parsed else {
        optimal_ip.push(format!(
            "127.0.0.1:1234#{}optimal subscription generator format error: Invalid URL",
            host_in
        ));
        return (optimal_ip, other_nodes);
    };
    let origin = url.origin().ascii_serialization();
    let sub_url = format!(
        "{}/sub?host=example.com&uuid=00000000-0000-4000-8000-000000000000",
        origin
    );
    let ua = "v2rayN/edgetunnel (https://github.com/cmliu/edgetunnel)";
    match fetch_bytes(
        &sub_url,
        Method::Get,
        vec![("User-Agent".into(), ua.into())],
        None,
    )
    .await
    {
        Ok(out) => {
            if !(200..300).contains(&out.status) {
                optimal_ip.push(format!(
                    "127.0.0.1:1234#{}optimal subscription generator error:{}",
                    host_in,
                    status_text(out.status)
                ));
                return (optimal_ip, other_nodes);
            }
            let text = String::from_utf8_lossy(&out.body).into_owned();
            match atob_forgiving(&text) {
                Ok(bytes) => {
                    let content: String = bytes.iter().map(|&b| b as char).collect();
                    if let Err(e) = doh::process_sub_generator_content(
                        &content,
                        &mut optimal_ip,
                        &mut other_nodes,
                    ) {
                        optimal_ip.push(format!(
                            "127.0.0.1:1234#{}optimal subscription generator error:{}",
                            host_in, e
                        ));
                    }
                }
                Err(_) => {
                    optimal_ip.push(format!(
                        "127.0.0.1:1234#{}optimal subscription generator error:InvalidCharacterError",
                        host_in
                    ));
                }
            }
        }
        Err(e) => {
            optimal_ip.push(format!(
                "127.0.0.1:1234#{}optimal subscription generator error:{}",
                host_in, e
            ));
        }
    }
    (optimal_ip, other_nodes)
}

pub fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

// ------------------------------------------------------------------ fetchOptimalAPI

fn dedup_push(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

pub async fn fetch_optimal_api(
    urls: &[String],
    default_port: &str,
    timeout_ms: u64,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut results: Vec<String> = Vec::new();
    let mut proxy_pool: Vec<String> = Vec::new();
    let mut link_content = String::new();

    if urls.is_empty() {
        return (results, Vec::new(), proxy_pool);
    }

    for url in urls {
        let hash_index = url.find('#');
        let url_without_hash: String = match hash_index {
            Some(h) => url[..h].to_string(),
            None => url.clone(),
        };
        let remark_name: Option<String> = match hash_index {
            Some(h) => match crate::helpers::decode_uri_component(&url[h + 1..]) {
                Ok(s) => {
                    if s.is_empty() {
                        None
                    } else {
                        Some(s)
                    }
                }
                Err(_) => continue, // JS: allSettled skips this URL
            },
            None => None,
        };
        let optimal_ip_as_proxy = url.to_lowercase().contains("proxyip=true");

        if url_without_hash.to_lowercase().starts_with("sub://") {
            let (optimal_ip, other_nodes) =
                fetch_optimal_sub_generator_data(&url_without_hash).await;
            for ip in &optimal_ip {
                match &remark_name {
                    Some(r) => {
                        let processed = if ip.contains('#') {
                            format!("{} [{}]", ip, r)
                        } else {
                            format!("{}#[{}]", ip, r)
                        };
                        dedup_push(&mut results, processed);
                    }
                    None => dedup_push(&mut results, ip.clone()),
                }
                if optimal_ip_as_proxy {
                    dedup_push(
                        &mut proxy_pool,
                        ip.split('#').next().unwrap_or("").to_string(),
                    );
                }
            }
            if !other_nodes.is_empty() {
                match &remark_name {
                    Some(r) => {
                        link_content.push_str(&doh::rewrite_links_with_remark(&other_nodes, r));
                    }
                    None => link_content.push_str(&other_nodes),
                }
            }
            continue;
        }

        // Generic URL branch with header timeout.
        let fetch_fut = fetch_bytes(&url_without_hash, Method::Get, Vec::new(), None);
        let outcome = match race_timeout(fetch_fut, timeout_ms, "aborted").await {
            Ok(Ok(o)) => o,
            _ => continue,
        };
        let content_type = header_get(&outcome.headers, "content-type").unwrap_or_default();
        let Some(text) = doh::decode_optimal_body(&outcome.body, &content_type) else {
            worker::console_error!("Failed to decode response: no clean decode");
            continue;
        };
        if text.trim().is_empty() {
            continue;
        }
        let preprocessed = doh::preprocess_base64_body(&text);
        let before_hash = preprocessed.split('#').next().unwrap_or("");
        if before_hash.contains("://") {
            match &remark_name {
                Some(r) => {
                    link_content.push_str(&doh::rewrite_links_with_remark(&preprocessed, r));
                    link_content.push('\n');
                }
                None => {
                    link_content.push_str(&preprocessed);
                    link_content.push('\n');
                }
            }
            continue;
        }
        let parsed_url = match Url::parse(&url_without_hash) {
            Ok(u) => u,
            Err(_) => continue,
        };
        let port_param = parsed_url
            .query_pairs()
            .find(|(k, _)| k == "port")
            .map(|(_, v)| v.into_owned());
        let processed = doh::process_optimal_text(
            &text,
            port_param.as_deref(),
            default_port,
            remark_name.as_deref(),
            optimal_ip_as_proxy,
        );
        for r in processed.results {
            dedup_push(&mut results, r);
        }
        for p in processed.proxy_ip_pool {
            dedup_push(&mut proxy_pool, p);
        }
    }

    let link_array: Vec<String> = if link_content.trim().is_empty() {
        Vec::new()
    } else {
        let mut seen: Vec<String> = Vec::new();
        for raw_line in link_content.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.trim().is_empty() {
                continue;
            }
            dedup_push(&mut seen, line.to_string());
        }
        seen
    };
    (results, link_array, proxy_pool)
}

// ------------------------------------------------------------------ Cloudflare usage

const USAGE_QUERY: &str = "query getBillingMetrics($AccountID: String!, $filter: AccountWorkersInvocationsAdaptiveFilter_InputObject) {\n\t\t\t\t\tviewer { accounts(filter: {accountTag: $AccountID}) {\n\t\t\t\t\t\tpagesFunctionsInvocationsAdaptiveGroups(limit: 1000, filter: $filter) { sum { requests } }\n\t\t\t\t\t\tworkersInvocationsAdaptive(limit: 10000, filter: $filter) { sum { requests } }\n\t\t\t\t\t} }\n\t\t\t\t}";

fn cf_value_to_header(v: &Option<Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(other) => js_to_string(other),
    }
}

pub async fn get_cloudflare_usage(
    email: &Option<Value>,
    global_key: &Option<Value>,
    account_id_in: &Option<Value>,
    api_token: &Option<Value>,
    settings: &Settings,
) -> Value {
    let fail = default_usage();
    let account_truthy = account_id_in
        .as_ref()
        .map(crate::helpers::js_truthy)
        .unwrap_or(false);
    let email_truthy = email
        .as_ref()
        .map(crate::helpers::js_truthy)
        .unwrap_or(false);
    let key_truthy = global_key
        .as_ref()
        .map(crate::helpers::js_truthy)
        .unwrap_or(false);
    if !account_truthy && (!email_truthy || !key_truthy) {
        return fail;
    }
    let mut account_id: Option<String> = match account_id_in {
        Some(Value::String(s)) if account_truthy => Some(s.clone()),
        Some(v) if account_truthy => Some(js_to_string(v)),
        _ => None,
    };
    if account_id.is_none() {
        let headers = vec![
            ("Content-Type".into(), "application/json".into()),
            ("X-AUTH-EMAIL".into(), cf_value_to_header(email)),
            ("X-AUTH-KEY".into(), cf_value_to_header(global_key)),
        ];
        let outcome = match fetch_bytes(
            "https://api.cloudflare.com/client/v4/accounts",
            Method::Get,
            headers,
            None,
        )
        .await
        {
            Ok(o) => o,
            Err(e) => {
                worker::console_error!("getUsageError: {}", e);
                return fail;
            }
        };
        if !(200..300).contains(&outcome.status) {
            worker::console_error!("getUsageError: account fetch failed: {}", outcome.status);
            return fail;
        }
        let json: Value = match serde_json::from_slice(&outcome.body) {
            Ok(v) => v,
            Err(e) => {
                worker::console_error!("getUsageError: {}", e);
                return fail;
            }
        };
        let email_lower = cf_value_to_header(email).to_lowercase();
        match extract_account_id(&json, &email_lower) {
            Ok(id) => account_id = Some(id),
            Err(e) => {
                worker::console_error!("getUsageError: {}", e);
                return fail;
            }
        }
    }
    let account_id = account_id.unwrap_or_default();
    let now_ms = now_millis();
    let midnight_ms = now_ms - (now_ms % 86400000);
    let token_truthy = api_token
        .as_ref()
        .map(crate::helpers::js_truthy)
        .unwrap_or(false);
    let headers: Vec<(String, String)> = if token_truthy {
        vec![
            ("Content-Type".into(), "application/json".into()),
            (
                "Authorization".into(),
                format!("Bearer {}", cf_value_to_header(api_token)),
            ),
        ]
    } else {
        vec![
            ("Content-Type".into(), "application/json".into()),
            ("X-AUTH-EMAIL".into(), cf_value_to_header(email)),
            ("X-AUTH-KEY".into(), cf_value_to_header(global_key)),
        ]
    };
    let graphql_body = serde_json::json!({
        "query": USAGE_QUERY,
        "variables": {
            "AccountID": account_id,
            "filter": {
                "datetime_geq": iso_from_millis(midnight_ms),
                "datetime_leq": iso_from_millis(now_ms),
            }
        }
    });
    let body_bytes = serde_json::to_vec(&graphql_body).unwrap_or_default();
    let outcome = match fetch_bytes(
        "https://api.cloudflare.com/client/v4/graphql",
        Method::Post,
        headers,
        Some(body_bytes),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            worker::console_error!("getUsageError: {}", e);
            return fail;
        }
    };
    if !(200..300).contains(&outcome.status) {
        worker::console_error!("getUsageError: query failed: {}", outcome.status);
        return fail;
    }
    let result: Value = match serde_json::from_slice(&outcome.body) {
        Ok(v) => v,
        Err(e) => {
            worker::console_error!("getUsageError: {}", e);
            return fail;
        }
    };
    if let Some(errors) = result
        .as_object()
        .and_then(|o| o.get("errors"))
        .and_then(|v| v.as_array())
    {
        if let Some(first) = errors.first() {
            let msg = first
                .as_object()
                .and_then(|o| o.get("message"))
                .map(js_to_string)
                .unwrap_or_else(|| "undefined".to_string());
            worker::console_error!("getUsageError: {}", msg);
            return fail;
        }
    }
    let usage = usage_from_graphql(&result);
    if usage["success"] == Value::Bool(true) {
        settings.log(&format!(
            "statisticsresult - Pages: {}, Workers: {}, total: {}, upper limit: 100000",
            usage["pages"], usage["workers"], usage["total"]
        ));
    }
    usage
}

// ------------------------------------------------------------------ readConfigJSON glue

pub async fn read_config_json(
    env: &Env,
    hostname: &str,
    user_id: &str,
    ua: &str,
    reset: bool,
    settings: &Settings,
) -> Result<Value, String> {
    let start = now_millis();
    let kv_config = kv_get(env, "config.json").await;
    let kv_cf = kv_get(env, "cf.json").await;
    let inputs = crate::config::ReadConfigInputs {
        kv_config,
        kv_cf,
        env_host: env_var(env, "HOST"),
        env_path: env_var(env, "PATH"),
        hostname: hostname.to_string(),
        user_id: user_id.to_string(),
        ua: ua.to_string(),
        reset,
        now_iso: iso_from_millis(now_millis()),
        load_time_ms: String::new(), // filled below before build? JS measures whole call; approximate with elapsed at build time
    };
    let mut inputs = inputs;
    inputs.load_time_ms = format!("{:.2}ms", (now_millis() - start) as f64);
    let built = crate::config::build_read_config(&inputs);
    if let Some(pretty) = &built.put_config_json {
        kv_put(env, "config.json", pretty).await;
    }
    if built.put_cf_json {
        let init = crate::config::init_cf_json();
        kv_put(
            env,
            "cf.json",
            &serde_json::to_string_pretty(&Value::Object(init)).unwrap_or_default(),
        )
        .await;
    }
    let mut config = built.config;
    match &built.usage_request {
        Some(UsageRequest::UsageApi(url)) => {
            if let Ok(out) = fetch_bytes(url, Method::Get, Vec::new(), None).await {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&out.body) {
                    if crate::helpers::js_truthy(&parsed) {
                        apply_usage(&mut config, parsed);
                    }
                }
            }
        }
        Some(UsageRequest::CfUsage {
            email,
            global_api_key,
            account_id,
            api_token,
        }) => {
            let usage =
                get_cloudflare_usage(email, global_api_key, account_id, api_token, settings).await;
            apply_usage(&mut config, usage);
        }
        None => {}
    }
    // loadTime should reflect nearly the whole operation in JS; recompute.
    if let Some(o) = config.as_object_mut() {
        o.insert(
            "loadTime".into(),
            Value::String(format!("{:.2}ms", (now_millis() - start) as f64)),
        );
    }
    Ok(config)
}
