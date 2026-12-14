//! Config ported from `src/utils/config.js` — pure parts operating on
//! `serde_json::Value` (JS objects are dynamic; unknown stored fields must
//! survive). KV reads/writes and usage fetches are performed by the wasm
//! glue; this module returns a plan (`BuiltConfig`) describing them.

use crate::crypto::{btoa_latin1, md5_md5};
use crate::helpers::{
    encode_uri_component, js_field_string, js_get, js_to_string, js_truthy, mask_sensitive_info,
    parse_to_array_str, random_path, replace_first,
};
use crate::vmess::{generate_vmess_link, VmessLinkParams};
use serde_json::{json, Map, Value};

pub const ALI_DOH: &str = "https://dns.alidns.com/dns-query";
pub const ECH_DEFAULT_SNI: &str = "cloudflare-ech.com";

fn js_slice(s: &str, start: usize, end: usize) -> String {
    // JS string slices operate on UTF-16 units; UUIDs are ASCII here, but
    // implement on chars (code units for BMP-identical inputs).
    let chars: Vec<char> = s.chars().collect();
    let start = start.min(chars.len());
    let end = end.min(chars.len());
    if start >= end {
        return String::new();
    }
    chars[start..end].iter().collect()
}

/// `getXHTTPPaddingIdentifiers(uuid)`.
pub fn get_xhttp_padding_identifiers(uuid: &str) -> (String, String) {
    let head = js_slice(uuid, 1, 7);
    let key = format!("_{}", js_slice(uuid, 25, 31));
    (head, key)
}

#[derive(Debug, Clone)]
pub struct TransportProtocolConfig {
    pub typ: String,
    pub path_field_name: String,
    pub domain_field_name: String,
}

pub fn get_transport_protocol_config(config: &Value) -> TransportProtocolConfig {
    let is_grpc = js_get(config, "transportProtocol").and_then(|v| v.as_str()) == Some("grpc");
    let uuid_str = match js_get(config, "UUID") {
        Some(v) => js_to_string(v),
        None => "undefined".to_string(),
    };
    let (head, key) = get_xhttp_padding_identifiers(&uuid_str);
    let transport_protocol = js_get(config, "transportProtocol")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let typ = if is_grpc {
        if js_get(config, "gRPCmode").and_then(|v| v.as_str()) == Some("multi") {
            "grpc&mode=multi".to_string()
        } else {
            "grpc&mode=gun".to_string()
        }
    } else if transport_protocol == "xhttp" {
        let mut obfs = Map::new();
        obfs.insert("xPaddingObfsMode".into(), Value::Bool(true));
        obfs.insert("xPaddingMethod".into(), Value::String("tokenish".into()));
        obfs.insert(
            "xPaddingPlacement".into(),
            Value::String("queryInHeader".into()),
        );
        obfs.insert("xPaddingHeader".into(), Value::String(head));
        obfs.insert("xPaddingKey".into(), Value::String(key));
        let extra = encode_uri_component(&Value::Object(obfs).to_string());
        format!("xhttp&mode=stream-one&extra={}", extra)
    } else {
        "ws".to_string()
    };
    TransportProtocolConfig {
        typ,
        path_field_name: if is_grpc { "serviceName" } else { "path" }.to_string(),
        domain_field_name: if is_grpc { "authority" } else { "host" }.to_string(),
    }
}

pub fn get_transport_path_param_value(config: &Value, node_path: &str, as_optimal: bool) -> String {
    let path_value = if as_optimal {
        "/".to_string()
    } else if js_get(config, "randomPath").map(js_truthy).unwrap_or(false) {
        random_path(node_path)
    } else {
        node_path.to_string()
    };
    if js_get(config, "transportProtocol").and_then(|v| v.as_str()) != Some("grpc") {
        return path_value;
    }
    let split = path_value.split('?').next().unwrap_or("");
    if split.is_empty() {
        "/".to_string()
    } else {
        split.to_string()
    }
}

/// `maskSensitiveInfo` on a JSON value (non-strings pass through unchanged).
pub fn mask_sensitive_value(v: &Value) -> Value {
    match v {
        Value::String(s) if !s.is_empty() => Value::String(mask_sensitive_info(s, 3, 2)),
        other => other.clone(),
    }
}

fn obj_mut(v: &mut Value) -> &mut Map<String, Value> {
    v.as_object_mut().expect("config object")
}

fn get_field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    js_get(v, key)
}

fn field_truthy(v: &Value, key: &str) -> bool {
    get_field(v, key).map(js_truthy).unwrap_or(false)
}

pub fn default_config(hostname: &str, user_id: &str, ua: &str, now_iso: &str) -> Value {
    let mut opt = Map::new();
    let mut local_ipdb = Map::new();
    local_ipdb.insert("specifiedPort".into(), json!(-1));
    opt.insert("localIPDB".into(), Value::Object(local_ipdb));
    opt.insert("SUBNAME".into(), Value::String("edgetunnel".into()));
    opt.insert(
        "TOKEN".into(),
        Value::String(md5_md5(&format!("{}{}", hostname, user_id))),
    );
    let mut ech = Map::new();
    ech.insert("DNS".into(), Value::String(ALI_DOH.into()));
    ech.insert("SNI".into(), Value::String(ECH_DEFAULT_SNI.into()));
    let mut ss = Map::new();
    ss.insert("cipherMethod".into(), Value::String("aes-128-gcm".into()));
    ss.insert("TLS".into(), Value::Bool(true));
    let mut cf = init_cf_json();
    cf.insert("Usage".into(), default_usage());
    let mut m = Map::new();
    m.insert("TIME".into(), Value::String(now_iso.to_string()));
    m.insert("HOST".into(), Value::String(hostname.to_string()));
    m.insert("HOSTS".into(), json!([hostname]));
    m.insert("UUID".into(), Value::String(user_id.to_string()));
    m.insert("PATH".into(), Value::String("/".into()));
    m.insert("protocolType".into(), Value::String("all".into()));
    m.insert("transportProtocol".into(), Value::String("ws".into()));
    m.insert("gRPCmode".into(), Value::String("gun".into()));
    m.insert("gRPCUserAgent".into(), Value::String(ua.to_string()));
    m.insert("skipCertVerify".into(), Value::Bool(false));
    m.insert("enable0RTT".into(), Value::Bool(false));
    m.insert("TLSFragment".into(), Value::Null);
    m.insert("randomPath".into(), Value::Bool(false));
    m.insert("ECH".into(), Value::Bool(false));
    m.insert("ECHConfig".into(), Value::Object(ech));
    m.insert("SS".into(), Value::Object(ss));
    m.insert("Fingerprint".into(), Value::String("chrome".into()));
    m.insert("optSubGenerator".into(), Value::Object(opt));
    m.insert("CF".into(), Value::Object(cf));
    Value::Object(m)
}

pub fn init_cf_json() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("Email".into(), Value::Null);
    m.insert("GlobalAPIKey".into(), Value::Null);
    m.insert("AccountID".into(), Value::Null);
    m.insert("APIToken".into(), Value::Null);
    m.insert("UsageAPI".into(), Value::Null);
    m
}

pub fn default_usage() -> Value {
    json!({
        "success": false,
        "pages": 0,
        "workers": 0,
        "total": 0,
        "max": 100000
    })
}

#[derive(Debug, Clone)]
pub enum UsageRequest {
    UsageApi(String),
    CfUsage {
        email: Option<Value>,
        global_api_key: Option<Value>,
        account_id: Option<Value>,
        api_token: Option<Value>,
    },
}

pub struct ReadConfigInputs {
    pub kv_config: Option<String>,
    pub kv_cf: Option<String>,
    pub env_host: Option<String>,
    pub env_path: Option<String>,
    pub hostname: String,
    pub user_id: String,
    pub ua: String,
    pub reset: bool,
    pub now_iso: String,
    pub load_time_ms: String,
}

pub struct BuiltConfig {
    pub config: Value,
    pub put_config_json: Option<String>,
    pub put_cf_json: bool,
    pub usage_request: Option<UsageRequest>,
}

fn normalize_path(path_in: &str) -> String {
    // PATH.replace('//','/') first occurrence
    let p = replace_first(path_in, "//", "/");
    if p == "/" {
        return String::new();
    }
    // .replace(/\/+(?=\?|$)/, '') first matching run
    let bytes = p.as_bytes();
    let mut out = p.clone();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'/' {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] == b'?' {
                out = format!("{}{}", &p[..start], &p[i..]);
                break;
            }
        } else {
            i += 1;
        }
    }
    // .replace(/\/+$/, '')
    out.trim_end_matches('/').to_string()
}

pub fn build_read_config(inputs: &ReadConfigInputs) -> BuiltConfig {
    let hostname = inputs.hostname.as_str();
    let user_id = inputs.user_id.as_str();
    let default_cfg = default_config(hostname, user_id, &inputs.ua, &inputs.now_iso);

    let kv_config_str = inputs.kv_config.clone().unwrap_or_default();
    let mut put_config_json: Option<String> = None;
    let mut config: Value = if kv_config_str.is_empty() || inputs.reset {
        put_config_json =
            Some(serde_json::to_string_pretty(&default_cfg).unwrap_or_else(|_| "{}".to_string()));
        default_cfg.clone()
    } else {
        match serde_json::from_str::<Value>(&kv_config_str) {
            Ok(v) if v.is_object() => v,
            _ => default_cfg.clone(),
        }
    };

    // optSubGenerator fallback (legacy field name)
    if !field_truthy(&config, "optSubGenerator") {
        let legacy = get_field(&config, "optimalSubscriptionGeneration").cloned();
        let chosen = match legacy {
            Some(v) if js_truthy(&v) => v,
            _ => get_field(&default_cfg, "optSubGenerator").cloned().unwrap(),
        };
        obj_mut(&mut config).insert("optSubGenerator".into(), chosen);
    }
    if !field_truthy(&config, "CF") {
        obj_mut(&mut config).insert("CF".into(), get_field(&default_cfg, "CF").cloned().unwrap());
    }
    if !field_truthy(&config, "gRPCUserAgent") {
        obj_mut(&mut config).insert("gRPCUserAgent".into(), Value::String(inputs.ua.clone()));
    }
    obj_mut(&mut config).insert("HOST".into(), Value::String(hostname.to_string()));
    if !field_truthy(&config, "HOSTS") {
        obj_mut(&mut config).insert("HOSTS".into(), json!([hostname]));
    }
    if let Some(env_host) = &inputs.env_host {
        if !env_host.is_empty() {
            let hosts: Vec<Value> = parse_to_array_str(env_host)
                .iter()
                .map(|h| {
                    let lower = h.to_lowercase();
                    let stripped = lower
                        .strip_prefix("https://")
                        .or_else(|| lower.strip_prefix("http://"))
                        .unwrap_or(&lower);
                    let before_slash = stripped.split('/').next().unwrap_or("");
                    let before_colon = before_slash.split(':').next().unwrap_or("");
                    Value::String(before_colon.to_string())
                })
                .collect();
            obj_mut(&mut config).insert("HOSTS".into(), Value::Array(hosts));
        }
    }
    obj_mut(&mut config).insert("UUID".into(), Value::String(user_id.to_string()));
    if !field_truthy(&config, "randomPath") {
        obj_mut(&mut config).insert("randomPath".into(), Value::Bool(false));
    }
    if !field_truthy(&config, "enable0RTT") {
        obj_mut(&mut config).insert("enable0RTT".into(), Value::Bool(false));
    }
    if let Some(env_path) = &inputs.env_path {
        if !env_path.is_empty() {
            let p = if env_path.starts_with('/') {
                env_path.clone()
            } else {
                format!("/{}", env_path)
            };
            obj_mut(&mut config).insert("PATH".into(), Value::String(p));
        } else if !field_truthy(&config, "PATH") {
            obj_mut(&mut config).insert("PATH".into(), Value::String("/".into()));
        }
    } else if !field_truthy(&config, "PATH") {
        obj_mut(&mut config).insert("PATH".into(), Value::String("/".into()));
    }
    if !field_truthy(&config, "gRPCmode") {
        obj_mut(&mut config).insert("gRPCmode".into(), Value::String("gun".into()));
    }
    if !field_truthy(&config, "SS") {
        let mut ss = Map::new();
        ss.insert("cipherMethod".into(), Value::String("aes-128-gcm".into()));
        ss.insert("TLS".into(), Value::Bool(false));
        obj_mut(&mut config).insert("SS".into(), Value::Object(ss));
    }

    let path_str = js_to_string(
        get_field(&config, "PATH")
            .cloned()
            .as_ref()
            .unwrap_or(&Value::Null),
    );
    let normalized = normalize_path(&path_str);
    let mut split = normalized.split('?');
    let path_part = split.next().unwrap_or("").to_string();
    let query_parts: Vec<&str> = split.collect();
    let query_part = if query_parts.is_empty() {
        String::new()
    } else {
        format!("?{}", query_parts.join("?"))
    };
    let enable_0rtt = field_truthy(&config, "enable0RTT");
    let full_node_path = format!(
        "{}{}{}",
        if path_part.is_empty() {
            "/".to_string()
        } else {
            path_part.clone()
        },
        query_part,
        if enable_0rtt {
            if query_part.is_empty() {
                "?ed=2560".to_string()
            } else {
                "&ed=2560".to_string()
            }
        } else {
            String::new()
        }
    );
    obj_mut(&mut config).insert("fullNodePath".into(), Value::String(full_node_path.clone()));

    // TLSFragment coalesce: if (!TLSFragment && TLSFragment !== null) = null
    {
        let tf = get_field(&config, "TLSFragment").cloned();
        let (is_null, is_falsy) = match &tf {
            None => (false, true),
            Some(Value::Null) => (true, false),
            Some(v) => (false, !js_truthy(v)),
        };
        if is_falsy && !is_null {
            obj_mut(&mut config).insert("TLSFragment".into(), Value::Null);
        }
    }
    let tls_fragment_param = match get_field(&config, "TLSFragment").and_then(|v| v.as_str()) {
        Some("Shadowrocket") => format!(
            "&fragment={}",
            encode_uri_component("1,40-60,30-50,tlshello")
        ),
        Some("Happ") => format!("&fragment={}", encode_uri_component("3,1,tlshello")),
        _ => String::new(),
    };
    if !field_truthy(&config, "Fingerprint") {
        obj_mut(&mut config).insert("Fingerprint".into(), Value::String("chrome".into()));
    }
    if !field_truthy(&config, "ECH") {
        obj_mut(&mut config).insert("ECH".into(), Value::Bool(false));
    }
    if !field_truthy(&config, "ECHConfig") {
        let mut ech = Map::new();
        ech.insert("DNS".into(), Value::String(ALI_DOH.into()));
        ech.insert("SNI".into(), Value::String(ECH_DEFAULT_SNI.into()));
        obj_mut(&mut config).insert("ECHConfig".into(), Value::Object(ech));
    }
    let ech_link_param = if field_truthy(&config, "ECH") {
        let ech_cfg = get_field(&config, "ECHConfig")
            .cloned()
            .unwrap_or(Value::Null);
        let sni_part = match js_get(&ech_cfg, "SNI") {
            Some(v) if js_truthy(v) => format!("{}+", js_to_string(v)),
            _ => String::new(),
        };
        let dns_part = match js_get(&ech_cfg, "DNS") {
            Some(v) => js_to_string(v),
            None => "undefined".to_string(),
        };
        format!(
            "&ech={}",
            encode_uri_component(&format!("{}{}", sni_part, dns_part))
        )
    } else {
        String::new()
    };

    let transport = get_transport_protocol_config(&config);
    let transport_path_value = get_transport_path_param_value(&config, &full_node_path, false);

    // LINK generation
    let link = generate_link_field(
        &config,
        hostname,
        user_id,
        &transport,
        &transport_path_value,
        &full_node_path,
        &ech_link_param,
        &tls_fragment_param,
    );
    obj_mut(&mut config).insert("LINK".into(), Value::String(link));

    // TOKEN recompute
    {
        let token = md5_md5(&format!("{}{}", hostname, user_id));
        let needs_reset = !matches!(
            get_field(&config, "optSubGenerator"),
            Some(Value::Object(_))
        );
        if needs_reset {
            obj_mut(&mut config).insert(
                "optSubGenerator".into(),
                get_field(&default_cfg, "optSubGenerator").cloned().unwrap(),
            );
        }
        if let Some(Value::Object(opt)) = obj_mut(&mut config).get_mut("optSubGenerator") {
            opt.insert("TOKEN".into(), Value::String(token));
        }
    }

    // CF block overwrite + usage plan
    let mut cf = init_cf_json();
    cf.insert("Usage".into(), default_usage());
    obj_mut(&mut config).insert("CF".into(), Value::Object(cf));

    let mut put_cf_json = false;
    let mut usage_request: Option<UsageRequest> = None;
    let kv_cf_str = inputs.kv_cf.clone().unwrap_or_default();
    if kv_cf_str.is_empty() {
        put_cf_json = true;
    } else if let Ok(cf_json) = serde_json::from_str::<Value>(&kv_cf_str) {
        if js_truthy(&cf_json) {
            let usage_api = js_get(&cf_json, "UsageAPI").cloned();
            if usage_api.as_ref().map(js_truthy).unwrap_or(false) {
                usage_request = Some(UsageRequest::UsageApi(js_to_string(
                    usage_api.as_ref().unwrap(),
                )));
            } else {
                let field = |k: &str| js_get(&cf_json, k).cloned();
                let display = |k: &str, mask: bool| -> Value {
                    match field(k) {
                        Some(v) if js_truthy(&v) => {
                            if mask {
                                mask_sensitive_value(&v)
                            } else {
                                v
                            }
                        }
                        _ => Value::Null,
                    }
                };
                if let Some(Value::Object(cf_obj)) = obj_mut(&mut config).get_mut("CF") {
                    cf_obj.insert("Email".into(), display("Email", false));
                    cf_obj.insert("GlobalAPIKey".into(), display("GlobalAPIKey", true));
                    cf_obj.insert("AccountID".into(), display("AccountID", true));
                    cf_obj.insert("APIToken".into(), display("APIToken", true));
                    cf_obj.insert("UsageAPI".into(), Value::Null);
                }
                usage_request = Some(UsageRequest::CfUsage {
                    email: field("Email"),
                    global_api_key: field("GlobalAPIKey"),
                    account_id: field("AccountID"),
                    api_token: field("APIToken"),
                });
            }
        }
    }

    obj_mut(&mut config).insert(
        "loadTime".into(),
        Value::String(inputs.load_time_ms.clone()),
    );

    // localIPDB default
    let needs_local_ipdb = {
        let opt = get_field(&config, "optSubGenerator");
        matches!(opt, Some(Value::Object(_))) && !field_truthy(opt.unwrap(), "localIPDB")
    };
    if needs_local_ipdb {
        if let Some(Value::Object(opt)) = obj_mut(&mut config).get_mut("optSubGenerator") {
            let mut lip = Map::new();
            lip.insert("specifiedPort".into(), json!(-1));
            opt.insert("localIPDB".into(), Value::Object(lip));
        }
    }

    BuiltConfig {
        config,
        put_config_json,
        put_cf_json,
        usage_request,
    }
}

#[allow(clippy::too_many_arguments)]
fn generate_link_field(
    config: &Value,
    host: &str,
    user_id: &str,
    transport: &TransportProtocolConfig,
    transport_path_value: &str,
    full_node_path: &str,
    ech_link_param: &str,
    tls_fragment_param: &str,
) -> String {
    let single = |proto: &str, suffix: &str| -> String {
        let opt = get_field(config, "optSubGenerator")
            .cloned()
            .unwrap_or(Value::Null);
        let subname_base = js_field_string(&opt, "SUBNAME");
        let subname = if suffix.is_empty() {
            subname_base
        } else {
            format!("{} - {}", subname_base, suffix)
        };
        let fingerprint = js_field_string(config, "Fingerprint");
        let ss_cfg = get_field(config, "SS").cloned().unwrap_or(Value::Null);
        match proto {
            "ss" => {
                let cipher = js_field_string(&ss_cfg, "cipherMethod");
                let ss_tls = js_get(&ss_cfg, "TLS").map(js_truthy).unwrap_or(false);
                let userinfo = format!("{}:{}", cipher, user_id);
                let b64 = btoa_latin1(&userinfo)
                    .unwrap_or_else(|_| crate::crypto::base64_encode(userinfo.as_bytes()));
                let path_with_enc = if full_node_path.contains('?') {
                    replace_first(full_node_path, "?", &format!("?enc={}&", cipher))
                } else {
                    format!("{}?enc={}", full_node_path, cipher)
                };
                let plugin = format!(
                    "ray-plugin;mode=websocket;host={};path={}{};mux=0",
                    host,
                    path_with_enc,
                    if ss_tls { ";tls" } else { "" }
                );
                format!(
                    "ss://{}@{}:{}?plugin=v2{}#{}",
                    b64,
                    host,
                    if ss_tls { "443" } else { "80" },
                    format!("{}{}", encode_uri_component(&plugin), ech_link_param),
                    encode_uri_component(&subname)
                )
            }
            "vmess" => generate_vmess_link(&VmessLinkParams {
                host: host.to_string(),
                port: "443".into(),
                uuid: user_id.to_string(),
                security: "auto".into(),
                net: if transport.typ.contains("grpc") {
                    "grpc".into()
                } else {
                    "ws".into()
                },
                path: transport_path_value.to_string(),
                host_header: host.to_string(),
                tls: "tls".into(),
                sni: host.to_string(),
                fp: fingerprint,
                ps: subname,
            }),
            "trojan" => format!(
                "trojan://{}@{}:443?security=tls&type={}{}&{}={}&fp={}&sni={}&{}={}{}#{}",
                user_id,
                host,
                transport.typ,
                ech_link_param,
                transport.domain_field_name,
                host,
                fingerprint,
                host,
                transport.path_field_name,
                encode_uri_component(transport_path_value),
                tls_fragment_param,
                encode_uri_component(&subname)
            ),
            _ => format!(
                "vless://{}@{}:443?security=tls&type={}{}&{}={}&fp={}&sni={}&{}={}{}&encryption=none#{}",
                user_id,
                host,
                transport.typ,
                ech_link_param,
                transport.domain_field_name,
                host,
                fingerprint,
                host,
                transport.path_field_name,
                encode_uri_component(transport_path_value),
                tls_fragment_param,
                encode_uri_component(&subname)
            ),
        }
    };

    let protocol_type = js_get(config, "protocolType")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if protocol_type == "all" {
        [
            single("vless", "VLESS"),
            single("trojan", "Trojan"),
            single("vmess", "VMess"),
            single("ss", "SS"),
        ]
        .join("\n")
    } else {
        let proto = match js_get(config, "protocolType") {
            Some(v) if js_truthy(v) => js_to_string(v),
            _ => "vless".to_string(),
        };
        single(&proto, "")
    }
}

pub fn apply_usage(config: &mut Value, usage: Value) {
    if let Some(cf) = obj_mut(config).get_mut("CF") {
        if let Some(o) = cf.as_object_mut() {
            o.insert("Usage".into(), usage);
        }
    }
}

/// Pre-check from `getCloudflareUsage` step 1.
pub fn usage_precheck(account_id: &Value, email: &Value, global_key: &Value) -> bool {
    !(js_truthy(account_id) || (js_truthy(email) && js_truthy(global_key)))
        || js_truthy(account_id)
        || (js_truthy(email) && js_truthy(global_key))
}

/// Extract AccountID from `/accounts` response.
pub fn extract_account_id(result: &Value, email_lower: &str) -> Result<String, String> {
    let arr = result
        .as_object()
        .and_then(|o| o.get("result"))
        .and_then(|v| v.as_array())
        .ok_or("account not found")?;
    if arr.is_empty() {
        return Err("account not found".to_string());
    }
    let idx = arr.iter().position(|a| {
        a.as_object()
            .and_then(|o| o.get("name"))
            .and_then(|n| n.as_str())
            .map(|n| n.to_lowercase().starts_with(email_lower))
            .unwrap_or(false)
    });
    let chosen = &arr[idx.unwrap_or(0)];
    chosen
        .as_object()
        .and_then(|o| o.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or("account not found".to_string())
}

fn usage_sum(arr: Option<&Value>) -> Result<f64, String> {
    match arr {
        None | Some(Value::Null) => Ok(0.0),
        Some(Value::Array(items)) => {
            let mut total = 0.0f64;
            for item in items {
                let req = item
                    .as_object()
                    .and_then(|o| o.get("sum"))
                    .and_then(|s| s.as_object().and_then(|m| m.get("requests")));
                if let Some(r) = req {
                    if js_truthy(r) {
                        total += r.as_f64().unwrap_or(0.0);
                    }
                }
            }
            Ok(total)
        }
        Some(_) => Err("not an array".to_string()),
    }
}

/// Process GraphQL usage response into the Usage object (failure object on error).
pub fn usage_from_graphql(result: &Value) -> Value {
    let fail = || default_usage();
    if let Some(errors) = result
        .as_object()
        .and_then(|o| o.get("errors"))
        .and_then(|v| v.as_array())
    {
        if !errors.is_empty() {
            return fail();
        }
    }
    let acc = result
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(|d| d.as_object().and_then(|m| m.get("viewer")))
        .and_then(|v| v.as_object().and_then(|m| m.get("accounts")))
        .and_then(|a| a.as_array())
        .and_then(|a| a.first());
    let Some(acc) = acc else {
        return fail();
    };
    let pages = usage_sum(obj_get(acc, "pagesFunctionsInvocationsAdaptiveGroups"));
    let workers = usage_sum(obj_get(acc, "workersInvocationsAdaptive"));
    let (Ok(pages), Ok(workers)) = (pages, workers) else {
        return fail();
    };
    json!({
        "success": true,
        "pages": pages,
        "workers": workers,
        "total": pages + workers,
        "max": 100000
    })
}

fn obj_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}
