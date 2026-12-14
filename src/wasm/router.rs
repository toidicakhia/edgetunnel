//! Fetch entry point and routing, ported from `src/router.js`.

use crate::config::{self, get_xhttp_padding_identifiers};
use crate::constants::{DEFAULT_ENCRYPTION_SECRET, FEATURE_CODE_DICT, PLACEHOLDER_UUID, VERSION};
use crate::crypto::md5_md5;
use crate::helpers::{
    encode_uri_component, js_f64_to_string, js_field_string, js_get, js_to_string, js_truthy,
    parse_to_array_str, replace_wildcard_with_random_chars,
};
use crate::network::identify_isp;
use crate::protocol::is_valid_uuid_v4;
use crate::proxy_params::get_proxy_params;
use crate::rng;
use crate::state::Settings;
use crate::subscription;
use crate::wasm::handlers::{handle_grpc_request, handle_ws_request, handle_xhttp_request};
use crate::wasm::html;
use crate::wasm::net::{self, env_var, env_var_any, has_kv, kv_get, kv_put};
use serde_json::{json, Value};
use url::Url;
use worker::{event, Context, Env, Headers, Method, Request, Response};

fn header_get(req: &Request, name: &str) -> Option<String> {
    req.headers().get(name).ok().flatten()
}

fn query_get(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn query_has(url: &Url, name: &str) -> bool {
    url.query_pairs().any(|(k, _)| k == name)
}

fn query_pairs_vec(url: &Url) -> Vec<(String, String)> {
    url.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn json_resp(
    value: &Value,
    status: u16,
    pretty: bool,
    content_type: &str,
) -> Result<Response, String> {
    let body = if pretty {
        serde_json::to_string_pretty(value).map_err(|e| e.to_string())?
    } else {
        value.to_string()
    };
    text_resp(&body, status, &[("Content-Type", content_type)])
}

fn text_resp(body: &str, status: u16, headers: &[(&str, &str)]) -> Result<Response, String> {
    let mut hdrs = Headers::new();
    for (k, v) in headers {
        let _ = hdrs.set(k, v);
    }
    let mut resp = Response::from_bytes(body.as_bytes().to_vec()).map_err(|e| e.to_string())?;
    resp = resp.with_status(status).with_headers(hdrs);
    Ok(resp)
}

fn html_resp(body: &str, status: u16) -> Result<Response, String> {
    text_resp(
        body,
        status,
        &[
            ("Content-Type", "text/html; charset=UTF-8"),
            ("Cache-Control", "no-store, no-cache, must-revalidate"),
        ],
    )
}

fn redirect_resp(
    location: &str,
    status: u16,
    extra_headers: &[(&str, &str)],
) -> Result<Response, String> {
    let mut hdrs = Headers::new();
    let _ = hdrs.set("Location", location);
    for (k, v) in extra_headers {
        let _ = hdrs.set(k, v);
    }
    let resp = Response::empty()
        .map_err(|e| e.to_string())?
        .with_status(status)
        .with_headers(hdrs);
    Ok(resp)
}

fn auth_cookie(req: &Request) -> Option<String> {
    let cookies = header_get(req, "Cookie").unwrap_or_default();
    for part in cookies.split(';') {
        let t = part.trim();
        if let Some(rest) = t.strip_prefix("auth=") {
            // JS: .split('=')[1] — value up to next '='
            return Some(rest.split('=').next().unwrap_or("").to_string());
        }
    }
    None
}

fn js_number(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() {
        return Some(0.0);
    }
    t.parse::<f64>().ok()
}

/// Safe cf property access. The worker crate's `Cf` getters unwrap JS
/// values and panic when a property is absent/mistyped in production
/// (miniflare always provides them), so read via Reflect instead.
fn cf_prop(req: &Request, key: &str) -> Option<wasm_bindgen::JsValue> {
    let cf_val =
        js_sys::Reflect::get(req.inner().as_ref(), &wasm_bindgen::JsValue::from_str("cf")).ok()?;
    if cf_val.is_undefined() || cf_val.is_null() {
        return None;
    }
    let v = js_sys::Reflect::get(&cf_val, &wasm_bindgen::JsValue::from_str(key)).ok()?;
    if v.is_undefined() || v.is_null() {
        None
    } else {
        Some(v)
    }
}

fn cf_str(req: &Request, key: &str) -> Option<String> {
    cf_prop(req, key).and_then(|v| v.as_string())
}

fn cf_u32(req: &Request, key: &str) -> Option<u32> {
    cf_prop(req, key).and_then(|v| v.as_f64()).map(|f| f as u32)
}

fn cf_fields(req: &Request) -> (Option<String>, Option<String>, Option<String>) {
    (
        cf_str(req, "country"),
        cf_u32(req, "asn").map(|a| a.to_string()),
        cf_str(req, "asOrganization"),
    )
}

fn build_settings(env: &Env, req: &Request) -> Settings {
    let debug = matches!(env_var(env, "DEBUG").as_deref(), Some("1") | Some("true"));
    let preload = matches!(
        env_var(env, "PRELOAD_RACE_DIAL").as_deref(),
        Some("1") | Some("true")
    );
    let tcp_env = env_var(env, "TCP_CONCURRENT_DIAL");
    let mut tcp: usize = match tcp_env.as_deref().and_then(js_number) {
        Some(n) if n != 0.0 && n.is_finite() => n.max(1.0) as usize,
        _ => 2,
    };
    if tcp_env.as_deref().map(|s| s.is_empty()).unwrap_or(true) && tcp != 1 {
        let (country, asn, org) = cf_fields(req);
        if identify_isp(country.as_deref(), asn.as_deref(), org.as_deref()) == "cmcc" {
            tcp = 1;
        }
    }
    let proxy_tcp: usize = match env_var(env, "PROXY_CONCURRENT_DIAL")
        .as_deref()
        .and_then(js_number)
    {
        Some(n) if n != 0.0 && n.is_finite() => n.max(1.0) as usize,
        _ => 1,
    };
    Settings {
        debug_logging: debug,
        preload_race_dial: preload,
        tcp_concurrent_dial: tcp.max(1),
        proxy_concurrent_dial: proxy_tcp.max(1),
    }
}

fn strip_url_text(raw: &str) -> String {
    // remove %5C and backslash (JS regex replace on request.url)
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            continue;
        }
        if c == '%' {
            let mut look = chars.clone();
            if look.next() == Some('5') {
                if matches!(look.next(), Some('C') | Some('c')) {
                    chars.next();
                    chars.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

fn prepare_url(raw: &str) -> Result<Url, String> {
    let cleaned = strip_url_text(raw);
    let anchor_idx = cleaned.find('#');
    let (main, anchor_part) = match anchor_idx {
        Some(i) => (&cleaned[..i], &cleaned[i..]),
        None => (cleaned.as_str(), ""),
    };
    let combined: String = if !main.contains('?') {
        // find first %3f case-insensitive
        let lower = main.to_lowercase();
        if let Some(pos) = lower.find("%3f") {
            format!("{}?{}{}", &main[..pos], &main[pos + 3..], anchor_part)
        } else {
            cleaned.clone()
        }
    } else {
        cleaned.clone()
    };
    Url::parse(&combined).map_err(|e| e.to_string())
}

fn version_check(request_uuid: &str, user_id: &str) -> bool {
    if !is_valid_uuid_v4(request_uuid) {
        return false;
    }
    let sum = |s: &str| -> i64 {
        s.chars()
            .take(8)
            .map(|c| {
                let code = c as i64;
                if code <= 57 {
                    code - 48
                } else {
                    code - 87
                }
            })
            .sum()
    };
    sum(request_uuid) == sum(user_id)
        && request_uuid[request_uuid.len() - 12..] == user_id[user_id.len() - 12..]
}

fn cf_request_json(req: &Request) -> Value {
    let mut m = serde_json::Map::new();
    let mut put_str = |m: &mut serde_json::Map<String, Value>, k: &str, v: Option<String>| {
        if let Some(s) = v {
            if !s.is_empty() {
                m.insert(k.to_string(), Value::String(s));
            }
        }
    };
    put_str(&mut m, "colo", cf_str(req, "colo"));
    if let Some(asn) = cf_u32(req, "asn") {
        m.insert("asn".into(), json!(asn));
    }
    put_str(&mut m, "country", cf_str(req, "country"));
    put_str(&mut m, "city", cf_str(req, "city"));
    put_str(&mut m, "continent", cf_str(req, "continent"));
    put_str(&mut m, "asOrganization", cf_str(req, "asOrganization"));
    put_str(&mut m, "httpProtocol", cf_str(req, "httpProtocol"));
    put_str(&mut m, "tlsVersion", cf_str(req, "tlsVersion"));
    put_str(&mut m, "tlsCipher", cf_str(req, "tlsCipher"));
    Value::Object(m)
}

#[event(fetch)]
pub async fn main(mut req: Request, env: Env, _ctx: Context) -> Result<Response, worker::Error> {
    handle_fetch(&mut req, &env)
        .await
        .map_err(worker::Error::from)
}

async fn handle_fetch(req: &mut Request, env: &Env) -> Result<Response, String> {
    let raw_url = req.url().map_err(|e| e.to_string())?.to_string();
    let url = prepare_url(&raw_url)?;
    let ua = header_get(req, "User-Agent").unwrap_or_else(|| "null".to_string());
    let upgrade = header_get(req, "Upgrade")
        .unwrap_or_default()
        .to_lowercase();
    let content_type = header_get(req, "content-type")
        .unwrap_or_default()
        .to_lowercase();
    let method = req.method();

    let admin_password = env_var_any(
        env,
        &[
            "ADMIN", "admin", "PASSWORD", "password", "pswd", "TOKEN", "KEY", "UUID", "uuid",
        ],
    );
    let encryption_secret = env_var(env, "KEY")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ENCRYPTION_SECRET.to_string());
    let admin_for_md5 = admin_password
        .clone()
        .unwrap_or_else(|| "undefined".to_string());
    let user_id_md5 = md5_md5(&format!("{}{}", admin_for_md5, encryption_secret));
    let env_uuid = env_var_any(env, &["UUID", "uuid"]);
    let user_id: String = match &env_uuid {
        Some(u) if is_valid_uuid_v4(u) => u.to_lowercase(),
        _ => {
            let m = &user_id_md5;
            format!(
                "{}-{}-4{}-8{}-{}",
                &m[0..8],
                &m[8..12],
                &m[13..16],
                &m[17..20],
                &m[20..]
            )
        }
    };

    let hosts: Vec<String> = match env_var(env, "HOST").filter(|s| !s.is_empty()) {
        Some(h) => parse_to_array_str(&h)
            .iter()
            .map(|x| {
                let lower = x.to_lowercase();
                let stripped = lower
                    .strip_prefix("https://")
                    .or_else(|| lower.strip_prefix("http://"))
                    .unwrap_or(&lower);
                stripped
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .collect(),
        None => vec![url.host_str().unwrap_or("").to_string()],
    };
    let host = hosts.first().cloned().unwrap_or_default();
    let path_str = url.path().to_string();
    let case_sensitive_path = path_str.strip_prefix('/').unwrap_or("").to_string();
    let access_path = case_sensitive_path.to_lowercase();

    let settings = build_settings(env, req);

    let colo = cf_str(req, "colo")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "sjc".to_string());
    // JS template: `${colo}.${dict0}.${dict1}SsSs.nEt`.toLowerCase()
    let mut default_proxy_ip = format!(
        "{}.{}.{}SsSs.nEt",
        colo, FEATURE_CODE_DICT[0], FEATURE_CODE_DICT[1]
    )
    .to_lowercase();
    let mut default_proxy_fallback = true;
    if let Some(proxyip_env) = env_var(env, "PROXYIP").filter(|s| !s.is_empty()) {
        let list = parse_to_array_str(&proxyip_env);
        default_proxy_ip = if list.is_empty() {
            String::new()
        } else {
            list[rng::random_usize_below(list.len())].clone()
        };
        default_proxy_fallback = false;
    }

    let access_ip = [
        "CF-Connecting-IP",
        "True-Client-IP",
        "X-Real-IP",
        "X-Forwarded-For",
        "Fly-Client-IP",
        "X-Appengine-Remote-Addr",
        "X-Cluster-Client-IP",
    ]
    .iter()
    .find_map(|h| header_get(req, h).filter(|v| !v.is_empty()))
    .unwrap_or_else(|| "unknownIP".to_string());

    // /version
    if access_path == "version" {
        let request_uuid = query_get(&url, "uuid").unwrap_or_default().to_lowercase();
        if version_check(&request_uuid, &user_id) {
            let digits: String = VERSION.chars().filter(|c| c.is_ascii_digit()).collect();
            let body = format!("{{\"Version\":{}}}", digits);
            return text_resp(
                &body,
                200,
                &[("Content-Type", "application/json;charset=utf-8")],
            );
        }
        // fallthrough to camouflage
        return camouflage(req, &url, env, &access_ip).await;
    }

    // WebSocket proxy
    if admin_password.is_some() && upgrade == "websocket" {
        settings.log(&format!(
            "[WebSocket] Matched request: {}{}",
            url.path(),
            url.query().map(|q| format!("?{}", q)).unwrap_or_default()
        ));
        let proxy_ctx = get_proxy_params(
            url.path(),
            &query_pairs_vec(&url),
            &user_id,
            &default_proxy_ip,
            default_proxy_fallback,
        )?;
        return handle_ws_request(req, user_id.clone(), url.clone(), proxy_ctx, settings).await;
    }

    // gRPC / XHTTP proxy
    if admin_password.is_some()
        && !access_path.starts_with("admin/")
        && access_path != "login"
        && method == Method::Post
    {
        let proxy_ctx = get_proxy_params(
            url.path(),
            &query_pairs_vec(&url),
            &user_id,
            &default_proxy_ip,
            default_proxy_fallback,
        )?;
        let (pad_head, pad_key) = get_xhttp_padding_identifiers(&user_id);
        let matched_xhttp = req
            .headers()
            .get(&pad_head)
            .ok()
            .flatten()
            .map(|v| !v.is_empty())
            .unwrap_or(false)
            || query_get(&url, &pad_key)
                .map(|v| !v.is_empty())
                .unwrap_or(false);
        if !matched_xhttp && content_type.starts_with("application/grpc") {
            settings.log(&format!("[gRPC] Matched request: {}", url.path()));
            return handle_grpc_request(req, user_id.clone(), proxy_ctx, settings).await;
        }
        settings.log(&format!("[XHTTP] Matched request: {}", url.path()));
        return handle_xhttp_request(req, user_id.clone(), proxy_ctx, settings, url.clone()).await;
    }

    // else branch
    if url.scheme() == "http" {
        let mut https_url = url.clone();
        let _ = https_url.set_scheme("https");
        let resp = Response::redirect_with_status(https_url, 301).map_err(|e| e.to_string())?;
        return Ok(resp);
    }
    let Some(admin_pw) = admin_password.clone() else {
        return html_resp(html::no_admin_page(), 404);
    };

    if has_kv(env) {
        // quick subscription by KEY path
        if case_sensitive_path == encryption_secret
            && encryption_secret != DEFAULT_ENCRYPTION_SECRET
        {
            let token = md5_md5(&format!("{}{}", host, user_id));
            let mut pairs: Vec<(String, String)> = Vec::new();
            let mut replaced = false;
            for (k, v) in query_pairs_vec(&url) {
                if k == "token" {
                    if !replaced {
                        pairs.push(("token".into(), token.clone()));
                        replaced = true;
                    }
                } else {
                    pairs.push((k, v));
                }
            }
            if !replaced {
                pairs.push(("token".into(), token));
            }
            let qs = pairs
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        subscription::form_encode_component(k),
                        subscription::form_encode_component(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&");
            return text_resp(
                &format!("Redirecting..."),
                302,
                &[("Location", &format!("/sub?{}", qs))],
            );
            // note: status via with_status in text_resp is the 2nd arg (302) — location header set above
        }

        if access_path == "login" {
            let expected = md5_md5(&format!("{}{}{}", ua, encryption_secret, admin_pw));
            if auth_cookie(req).as_deref() == Some(expected.as_str()) {
                return redirect_resp("/admin", 302, &[]);
            }
            if method == Method::Post {
                let body_text = req.text().await.map_err(|e| e.to_string())?;
                let params = form_parse(&body_text);
                let input_password = params.get("password").cloned().unwrap_or_default();
                let expected_pw = admin_pw.replace(['\r', '\n'], "");
                if input_password == expected_pw {
                    let cookie = format!(
                        "auth={}; Path=/; Max-Age=86400; HttpOnly; Secure; SameSite=Lax",
                        expected
                    );
                    let mut resp = json_resp(
                        &json!({"success": true}),
                        200,
                        false,
                        "application/json;charset=utf-8",
                    )?;
                    let _ = resp.headers_mut().set("Set-Cookie", &cookie);
                    return Ok(resp);
                }
                return json_resp(
                    &json!({"success": false, "error": "Invalid password"}),
                    401,
                    false,
                    "application/json;charset=utf-8",
                );
            }
            return html_resp(html::login_page(), 200);
        }

        if access_path == "admin" || access_path.starts_with("admin/") {
            let expected = md5_md5(&format!("{}{}{}", ua, encryption_secret, admin_pw));
            if auth_cookie(req).as_deref() != Some(expected.as_str()) {
                return redirect_resp("/login", 302, &[]);
            }
            if case_sensitive_path == "admin/getCloudflareUsage" {
                let usage = net::get_cloudflare_usage(
                    &query_get(&url, "Email").map(Value::String),
                    &query_get(&url, "GlobalAPIKey").map(Value::String),
                    &query_get(&url, "AccountID").map(Value::String),
                    &query_get(&url, "APIToken").map(Value::String),
                    &settings,
                )
                .await;
                return json_resp(&usage, 200, true, "application/json");
            }
            if case_sensitive_path == "admin/getADDAPI" {
                if let Some(target_url) = query_get(&url, "url") {
                    match Url::parse(&target_url) {
                        Ok(_) => {
                            let port_param =
                                query_get(&url, "port").unwrap_or_else(|| "443".into());
                            let (res0, res1, _) =
                                net::fetch_optimal_api(&[target_url.clone()], &port_param, 3000)
                                    .await;
                            let chosen = if !res0.is_empty() { res0 } else { res1 };
                            let mut decoded: Vec<String> = Vec::new();
                            let mut decode_err: Option<String> = None;
                            for item in chosen {
                                match decode_remark(&item) {
                                    Ok(d) => decoded.push(d),
                                    Err(e) => {
                                        decode_err = Some(e);
                                        break;
                                    }
                                }
                            }
                            if let Some(e) = decode_err {
                                return json_resp(
                                    &json!({"msg": format!("validateOptimalAPI failed: {}", e), "error": e}),
                                    500,
                                    true,
                                    "application/json;charset=utf-8",
                                );
                            }
                            return json_resp(
                                &json!({"success": true, "data": decoded}),
                                200,
                                true,
                                "application/json;charset=utf-8",
                            );
                        }
                        Err(e) => {
                            return json_resp(
                                &json!({"msg": format!("validateOptimalAPI failed: {}", e), "error": e.to_string()}),
                                500,
                                true,
                                "application/json;charset=utf-8",
                            );
                        }
                    }
                }
                return json_resp(
                    &json!({"success": false, "data": []}),
                    403,
                    true,
                    "application/json;charset=utf-8",
                );
            }

            let mut config =
                net::read_config_json(env, &host, &user_id, &ua, false, &settings).await?;

            if access_path == "admin/init" {
                match net::read_config_json(env, &host, &user_id, &ua, true, &settings).await {
                    Ok(mut cfg) => {
                        if let Some(o) = cfg.as_object_mut() {
                            o.insert(
                                "init".into(),
                                Value::String("Config reset to defaults".into()),
                            );
                        }
                        config = cfg;
                        return json_resp(&config, 200, true, "application/json;charset=utf-8");
                    }
                    Err(e) => {
                        return json_resp(
                            &json!({"msg": format!("Config reset failed，failure reason：{}", e), "error": e}),
                            500,
                            true,
                            "application/json;charset=utf-8",
                        );
                    }
                }
            }

            if method == Method::Post {
                if access_path == "admin/config.json" {
                    let new_config: Value = match req.json().await {
                        Ok(v) => v,
                        Err(e) => {
                            return json_resp(
                                &json!({"error": format!("Failed to save config: {}", e)}),
                                500,
                                false,
                                "application/json;charset=utf-8",
                            );
                        }
                    };
                    let has_uuid = js_get(&new_config, "UUID").map(js_truthy).unwrap_or(false);
                    let has_host = js_get(&new_config, "HOST").map(js_truthy).unwrap_or(false);
                    if !has_uuid || !has_host {
                        return json_resp(
                            &json!({"error": "Config incomplete"}),
                            400,
                            false,
                            "application/json;charset=utf-8",
                        );
                    }
                    let pretty = serde_json::to_string_pretty(&new_config).unwrap_or_default();
                    kv_put(env, "config.json", &pretty).await;
                    return json_resp(
                        &json!({"success": true, "message": "Config saved"}),
                        200,
                        false,
                        "application/json;charset=utf-8",
                    );
                } else if access_path == "admin/cf.json" {
                    let new_config: Value = match req.json().await {
                        Ok(v) => v,
                        Err(e) => {
                            return json_resp(
                                &json!({"error": format!("Failed to save config: {}", e)}),
                                500,
                                false,
                                "application/json;charset=utf-8",
                            );
                        }
                    };
                    let mut cf = config::init_cf_json();
                    let is_init = js_get(&new_config, "init") == Some(&Value::Bool(true));
                    if !is_init {
                        let truthy_str = |k: &str| -> Option<Value> {
                            js_get(&new_config, k).filter(|v| js_truthy(v)).cloned()
                        };
                        if truthy_str("Email").is_some() && truthy_str("GlobalAPIKey").is_some() {
                            cf.insert("Email".into(), truthy_str("Email").unwrap());
                            cf.insert("GlobalAPIKey".into(), truthy_str("GlobalAPIKey").unwrap());
                        } else if truthy_str("AccountID").is_some()
                            && truthy_str("APIToken").is_some()
                        {
                            cf.insert("AccountID".into(), truthy_str("AccountID").unwrap());
                            cf.insert("APIToken".into(), truthy_str("APIToken").unwrap());
                        } else if let Some(u) = truthy_str("UsageAPI") {
                            cf.insert("UsageAPI".into(), u);
                        } else {
                            return json_resp(
                                &json!({"error": "Config incomplete"}),
                                400,
                                false,
                                "application/json;charset=utf-8",
                            );
                        }
                    }
                    let pretty =
                        serde_json::to_string_pretty(&Value::Object(cf)).unwrap_or_default();
                    kv_put(env, "cf.json", &pretty).await;
                    return json_resp(
                        &json!({"success": true, "message": "Config saved"}),
                        200,
                        false,
                        "application/json;charset=utf-8",
                    );
                } else if case_sensitive_path == "admin/ADD.txt" {
                    let custom = req.text().await.map_err(|e| e.to_string())?;
                    kv_put(env, "ADD.txt", &custom).await;
                    return json_resp(
                        &json!({"success": true, "message": "Custom IPs saved"}),
                        200,
                        false,
                        "application/json;charset=utf-8",
                    );
                } else {
                    return json_resp(
                        &json!({"error": "Unsupported POST path"}),
                        404,
                        false,
                        "application/json;charset=utf-8",
                    );
                }
            } else if access_path == "admin/config.json" {
                return json_resp(&config, 200, true, "application/json");
            } else if case_sensitive_path == "admin/ADD.txt" {
                let mut local = kv_get(env, "ADD.txt")
                    .await
                    .unwrap_or_else(|| "null".to_string());
                if local == "null" {
                    let specified = specified_port_value(&config);
                    let (country, asn, org) = cf_fields(req);
                    match net::generate_random_ips(
                        query_get(&url, "cnIspCode"),
                        country.as_deref(),
                        asn.as_deref(),
                        org.as_deref(),
                        16,
                        specified,
                    )
                    .await
                    {
                        Ok(list) => local = list.join("\n"),
                        Err(e) => return Err(e),
                    }
                }
                let asn_header = cf_u32(req, "asn")
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "0".into());
                let mut resp =
                    text_resp(&local, 200, &[("Content-Type", "text/plain;charset=utf-8")])?;
                let _ = resp.headers_mut().set("asn", &asn_header);
                return Ok(resp);
            } else if access_path == "admin/cf.json" {
                let cf_val = cf_request_json(req);
                return json_resp(&cf_val, 200, true, "application/json;charset=utf-8");
            }
            return html_resp(html::admin_page(), 200);
        }

        if access_path == "logout" || is_valid_uuid_v4(&access_path) {
            let mut resp = redirect_resp("/login", 302, &[])?;
            let _ = resp
                .headers_mut()
                .set("Set-Cookie", "auth=; Path=/; Max-Age=0; HttpOnly");
            return Ok(resp);
        }

        if access_path == "sub" {
            if let Some(resp) = handle_sub(req, env, &url, &host, &user_id, &ua, &settings).await? {
                return Ok(resp);
            }
            // fallthrough to camouflage below
        } else if access_path == "locations" {
            let expected = md5_md5(&format!("{}{}{}", ua, encryption_secret, admin_pw));
            if auth_cookie(req).as_deref() == Some(expected.as_str()) {
                let mut loc_req =
                    Request::new("https://speed.cloudflare.com/locations", Method::Get)
                        .map_err(|e| e.to_string())?;
                let _ = loc_req
                    .headers_mut()
                    .map(|h| h.set("Referer", "https://speed.cloudflare.com/"));
                let resp = worker::Fetch::Request(loc_req)
                    .send()
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(resp);
            }
        } else if access_path == "robots.txt" {
            return text_resp(
                "User-agent: *\nDisallow: /",
                200,
                &[("Content-Type", "text/plain; charset=UTF-8")],
            );
        }
    } else if env_uuid.is_none() {
        return html_resp(html::no_kv_page(), 404);
    }

    camouflage(req, &url, env, &access_ip).await
}

fn specified_port_value(config: &Value) -> Option<String> {
    let local = js_get(config, "optSubGenerator")
        .and_then(|o| js_get(o, "localIPDB"))
        .and_then(|o| js_get(o, "specifiedPort"));
    match local {
        None | Some(Value::Null) => None, // -1 sentinel
        Some(Value::Number(n)) if n.as_f64() == Some(-1.0) => None,
        Some(v) => Some(js_to_string(v)),
    }
}

fn decode_remark(item: &str) -> Result<String, String> {
    match item.find('#') {
        Some(h) => {
            let decoded = crate::helpers::decode_uri_component(&item[h + 1..])
                .map_err(|_| "URI malformed".to_string())?;
            Ok(format!("{}#{}", &item[..h], decoded))
        }
        None => Ok(item.to_string()),
    }
}

fn form_parse(body: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut it = pair.splitn(2, '=');
        let k = it.next().unwrap_or("");
        let v = it.next().unwrap_or("");
        out.entry(form_decode(k)).or_insert(form_decode(v));
    }
    out
}

fn form_decode(s: &str) -> String {
    // URLSearchParams value decoding: '+' -> space, percent-decode lossy.
    let replaced: String = s.chars().map(|c| if c == '+' { ' ' } else { c }).collect();
    let bytes: Vec<u8> = percent_decode_bytes(&replaced);
    String::from_utf8_lossy(&bytes).into_owned()
}

fn percent_decode_bytes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

async fn handle_sub(
    req: &Request,
    env: &Env,
    url: &Url,
    host: &str,
    user_id: &str,
    ua: &str,
    settings: &Settings,
) -> Result<Option<Response>, String> {
    let subscription_token = md5_md5(&format!("{}{}", host, user_id));
    let ua_lower = ua.to_lowercase();
    let best_sub = matches!(
        env_var(env, "BEST_SUB").as_deref(),
        Some("1") | Some("true")
    );
    let as_optimal = best_sub
        && query_get(url, "host").as_deref() == Some("example.com")
        && query_get(url, "uuid").as_deref() == Some(PLACEHOLDER_UUID)
        && ua_lower.contains(&format!(
            "tunnel (https://github.com/{}/edge",
            FEATURE_CODE_DICT[1]
        ));
    let request_token = query_get(url, "token");
    let user_requesting = request_token.as_deref() == Some(subscription_token.as_str());
    if !user_requesting && !as_optimal {
        return Ok(None);
    }

    let config = net::read_config_json(env, host, user_id, ua, false, settings).await?;

    let mut headers: Vec<(String, String)> = vec![
        ("content-type".into(), "text/plain; charset=utf-8".into()),
        ("Profile-Update-Interval".into(), "24".into()),
        (
            "Profile-web-page-url".into(),
            format!("{}://{}/admin", url.scheme(), url.host_str().unwrap_or("")),
        ),
        ("Cache-Control".into(), "no-store".into()),
    ];
    // Subscription-Userinfo from CF usage
    if let Some(usage) = js_get(&config, "CF").and_then(|c| js_get(c, "Usage")) {
        if js_get(usage, "success").map(js_truthy).unwrap_or(false) {
            let pages = js_get(usage, "pages")
                .map(js_num_str)
                .unwrap_or_else(|| "0".into());
            let workers = js_get(usage, "workers")
                .map(js_num_str)
                .unwrap_or_else(|| "0".into());
            let max_v = js_get(usage, "max").and_then(|v| v.as_f64());
            let total = match max_v {
                Some(m) if m.is_finite() => js_f64_to_string(m / 1000.0 * 1024.0),
                _ => "102400".to_string(),
            };
            headers.push((
                "Subscription-Userinfo".into(),
                format!(
                    "upload={}; download={}; total={}; expire=4102329600",
                    pages, workers, total
                ),
            ));
        }
    }
    if !ua_lower.contains("mozilla") {
        let subname = js_get(&config, "optSubGenerator")
            .map(|o| js_field_string(o, "SUBNAME"))
            .unwrap_or_else(|| "undefined".into());
        headers.push((
            "Content-Disposition".into(),
            format!(
                "attachment; filename*=utf-8''{}",
                encode_uri_component(&subname)
            ),
        ));
    }

    let subscription_type: String = if query_has(url, "target") {
        query_get(url, "target").unwrap_or_default()
    } else if query_has(url, "clash")
        || ua_lower.contains("clash")
        || ua_lower.contains("meta")
        || ua_lower.contains("mihomo")
    {
        "clash".into()
    } else if query_has(url, "sb")
        || query_has(url, "singbox")
        || ua_lower.contains("singbox")
        || ua_lower.contains("sing-box")
    {
        "singbox".into()
    } else if query_has(url, "surge") || ua_lower.contains("surge") {
        "surge&ver=4".into()
    } else if query_has(url, "quanx") || ua_lower.contains("quantumult") {
        "quanx".into()
    } else if query_has(url, "loon") || ua_lower.contains("loon") {
        "loon".into()
    } else {
        "mixed".into()
    };

    let requested_protocol = query_get(url, "protocol")
        .filter(|s| !s.is_empty())
        .or_else(|| query_get(url, "proto").filter(|s| !s.is_empty()));
    let config_protocol = js_get(&config, "protocolType")
        .filter(|v| js_truthy(v))
        .map(js_to_string);
    let effective_protocol: String = if let Some(rp) = requested_protocol {
        rp.to_lowercase()
    } else if (query_has(url, "surge") || ua_lower.contains("surge"))
        && !matches!(
            config_protocol.as_deref(),
            Some("ss") | Some("vmess") | Some("all")
        )
    {
        "trojan".into()
    } else {
        config_protocol.clone().unwrap_or_else(|| "all".into())
    };

    let mut subscription_content = String::new();
    if subscription_type == "mixed" {
        let add_txt = kv_get(env, "ADD.txt").await;
        let full_list: Vec<String> = match add_txt {
            Some(s) if !s.is_empty() => parse_to_array_str(&s),
            _ => {
                let specified = specified_port_value(&config);
                let (country, asn, org) = cf_fields(req);
                net::generate_random_ips(
                    query_get(url, "cnIspCode"),
                    country.as_deref(),
                    asn.as_deref(),
                    org.as_deref(),
                    16,
                    specified,
                )
                .await?
            }
        };
        let (optimal_api, optimal_ip, other_nodes) = subscription::classify_add_entries(&full_list);
        let (api_ips, api_links, proxy_pool) =
            net::fetch_optimal_api(&optimal_api, "443", 3000).await;
        let mut merged_other: Vec<String> = other_nodes.clone();
        for l in api_links {
            if !merged_other.contains(&l) {
                merged_other.push(l);
            }
        }
        let other_link = if merged_other.is_empty() {
            String::new()
        } else {
            format!("{}\n", merged_other.join("\n"))
        };
        let mut full_optimal: Vec<String> = Vec::new();
        for ip in optimal_ip.iter().chain(api_ips.iter()) {
            if !full_optimal.contains(ip) {
                full_optimal.push(ip.clone());
            }
        }
        let mut config_for_links = config.clone();
        if let Some(o) = config_for_links.as_object_mut() {
            o.insert(
                "protocolType".into(),
                Value::String(effective_protocol.clone()),
            );
        }
        let is_loon_or_surge = ua_lower.contains("loon") || ua_lower.contains("surge");
        let links = subscription::build_mixed_links(
            &config_for_links,
            &full_optimal,
            &proxy_pool,
            as_optimal,
            is_loon_or_surge,
        );
        subscription_content = format!("{}{}", other_link, links);
    }

    if user_requesting {
        subscription_content =
            subscription::personalize_mixed_subscription(&subscription_content, &config);
    }

    if subscription_type == "mixed"
        && (!ua_lower.contains("mozilla") || query_has(url, "b64") || query_has(url, "base64"))
    {
        subscription_content = crate::crypto::btoa_latin1(&subscription_content)
            .map_err(|_| "InvalidCharacterError".to_string())?;
    }

    let final_content_type: &str = match subscription_type.as_str() {
        "singbox" => {
            subscription_content =
                subscription::singbox_subscription_hot_patch(&subscription_content, &config)?;
            "application/json; charset=utf-8"
        }
        "clash" => {
            subscription_content =
                subscription::clash_subscription_hot_patch(&subscription_content, &config);
            "application/x-yaml; charset=utf-8"
        }
        _ => "text/plain; charset=utf-8",
    };
    // override content-type header
    for h in headers.iter_mut() {
        if h.0.eq_ignore_ascii_case("content-type") {
            h.1 = final_content_type.to_string();
        }
    }
    let mut hdrs = Headers::new();
    for (k, v) in &headers {
        let _ = hdrs.set(k, v);
    }
    let resp = Response::from_bytes(subscription_content.into_bytes())
        .map_err(|e| e.to_string())?
        .with_headers(hdrs);
    Ok(Some(resp))
}

fn js_num_str(v: &Value) -> String {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64() {
                js_f64_to_string(f)
            } else {
                n.to_string()
            }
        }
        _ => js_to_string(v),
    }
}

async fn camouflage(
    req: &mut Request,
    url: &Url,
    env: &Env,
    access_ip: &str,
) -> Result<Response, String> {
    let mut camouflage_url = env_var(env, "URL")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "nginx".into());
    if camouflage_url != "nginx" && camouflage_url != "1101" {
        let mut u = camouflage_url.trim().trim_end_matches('/').to_string();
        if !u.to_lowercase().starts_with("http://") && !u.to_lowercase().starts_with("https://") {
            u = format!("https://{}", u);
        }
        if u.to_lowercase().starts_with("http://") {
            u = format!("https://{}", &u[7..]);
        }
        camouflage_url = match Url::parse(&u) {
            Ok(parsed) => {
                let origin = parsed.origin().ascii_serialization();
                origin
            }
            Err(_) => "nginx".to_string(),
        };
    }
    if camouflage_url == "1101" {
        let host_display = url.host_str().unwrap_or("");
        let body = html::html1101(host_display, access_ip);
        return text_resp(&body, 200, &[("Content-Type", "text/html; charset=UTF-8")]);
    }
    // try origin proxy
    let proxy_result: Result<Response, String> = async {
        let proxy_url =
            Url::parse(&camouflage_url).map_err(|e| format!("invalid camouflage url: {}", e))?;
        let proxy_host = proxy_url.host_str().unwrap_or("").to_string();
        let origin = proxy_url.origin().ascii_serialization();
        let target = format!(
            "{}{}{}",
            origin,
            url.path(),
            url.query().map(|q| format!("?{}", q)).unwrap_or_default()
        );
        let mut headers = req.headers().clone();
        let _ = headers.set("Host", &proxy_host);
        let _ = headers.set("Referer", &origin);
        let _ = headers.set("Origin", &origin);
        // body forwarding (non-GET/HEAD)
        let method = req.method();
        let body_bytes: Option<Vec<u8>> = if method != Method::Get && method != Method::Head {
            match req.bytes().await {
                Ok(b) => Some(b),
                Err(_) => None,
            }
        } else {
            None
        };
        let mut init = worker::RequestInit::new();
        init.with_method(method.clone());
        init.with_headers(headers);
        if let Some(bytes) = body_bytes {
            init.with_body(Some(js_sys::Uint8Array::from(bytes.as_slice()).into()));
        }
        let target_req = Request::new_with_init(&target, &init).map_err(|e| e.to_string())?;
        let mut proxy_resp = worker::Fetch::Request(target_req)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = proxy_resp.status_code();
        let resp_headers = proxy_resp.headers().clone();
        let ct = resp_headers
            .get("content-type")
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_lowercase();
        if ct.contains("text")
            || ct.contains("javascript")
            || ct.contains("json")
            || ct.contains("xml")
        {
            let text = proxy_resp.text().await.map_err(|e| e.to_string())?;
            let replaced = text.replace(&proxy_host, url.host_str().unwrap_or(""));
            let mut hdrs = resp_headers.clone();
            let _ = hdrs.set("Cache-Control", "no-store");
            let resp = Response::from_bytes(replaced.into_bytes())
                .map_err(|e| e.to_string())?
                .with_status(status)
                .with_headers(hdrs);
            Ok(resp)
        } else {
            Ok(proxy_resp)
        }
    }
    .await;

    match proxy_result {
        Ok(resp) => Ok(resp),
        Err(_) => text_resp(
            html::nginx_page(),
            200,
            &[("Content-Type", "text/html; charset=UTF-8")],
        ),
    }
}

// silence unused imports used for parity documentation
#[allow(dead_code)]
fn _unused(_s: &str) -> String {
    replace_wildcard_with_random_chars(_s)
}
