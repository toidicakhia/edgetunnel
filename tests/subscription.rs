//! Port of test/subscription.test.js (link generators, clash/singbox
//! hot-patch, readConfig LINK generation). The Router /sub case is covered
//! by the pure subscription-content builder test in router tests later;
//! here we verify the same content-building blocks it relies on.

use edgetunnel::config::{build_read_config, ReadConfigInputs};
use edgetunnel::crypto::atob_forgiving;
use edgetunnel::crypto::decode_utf8_js;
use edgetunnel::subscription::*;
use serde_json::{json, Value};

const UUID: &str = "d342d11e-d424-4583-b36e-524ab1f0afa4";

fn vless_params() -> VlessLinkParams {
    VlessLinkParams {
        uuid: UUID.into(),
        host: "1.1.1.1".into(),
        port: 443,
        tls: true,
        security: "tls".into(),
        transport: "ws".into(),
        path: "/vl-ws".into(),
        host_header: String::new(),
        sni: "example.com".into(),
        fp: "chrome".into(),
        alpn: String::new(),
        flow: String::new(),
        name: "VLESS Node".into(),
    }
}

#[test]
fn link_generators() {
    let vless = generate_vless_link(&vless_params());
    assert!(vless.starts_with("vless://"), "{}", vless);
    assert!(vless.contains("type=ws"));
    assert!(vless.contains("security=tls"));
    assert!(vless.contains("sni=example.com"));
    assert!(vless.contains("path=%2Fvl-ws"), "{}", vless);

    let mut tp = vless_params();
    tp.uuid = "mypassword".into();
    tp.path = "/tr-ws".into();
    tp.name = "Trojan Node".into();
    let trojan = generate_trojan_link(&tp);
    assert!(trojan.starts_with("trojan://"));
    assert!(trojan.contains("mypassword@1.1.1.1:443"));
    assert!(trojan.contains("type=ws"));

    let ss = generate_shadowsocks_link("aes-128-gcm", "sspassword", "1.1.1.1", 443, "SS Node");
    assert!(ss.starts_with("ss://"), "{}", ss);

    let socks = generate_socks5_link("1.1.1.1", 1080, "user", "pass", "SOCKS5 Node");
    assert!(socks.starts_with("socks5://"));
    assert!(socks.contains("user:pass@1.1.1.1:1080"));
}

#[test]
fn base64_subscription_roundtrip() {
    let links = vec![
        "vless://link1".to_string(),
        "trojan://link2".to_string(),
        "vmess://link3".to_string(),
    ];
    let b64 = build_base64_subscription(&links);
    let decoded = decode_utf8_js(&atob_forgiving(&b64).unwrap());
    assert_eq!(decoded, "vless://link1\ntrojan://link2\nvmess://link3");
}

#[test]
fn clash_hotpatch_returns_string_and_dns() {
    let yaml = "\nproxies:\n  - name: test-vless\n    type: vless\n    server: 1.1.1.1\n    port: 443\n    ws-opts:\n      path: /old-path\n";
    let cfg = json!({ "WS": true, "WSConfig": { "Path": "/custom-ws-path" } });
    let patched = clash_subscription_hot_patch(yaml, &cfg);
    assert!(patched.contains("dns:"));
    assert!(patched.contains("name: test-vless"));
}

#[test]
fn clash_empty_content_dns_only() {
    // Router ?clash path: hot-patch of empty content yields DNS block only.
    let patched = clash_subscription_hot_patch("", &json!({}));
    assert!(patched.starts_with("dns:"));
    assert!(!patched.contains("proxies:"));
}

#[test]
fn singbox_hotpatch() {
    let input = json!({
        "dns": { "servers": [{ "tag": "dns-cf", "address": "https://1.1.1.1/dns-query" }] },
        "outbounds": [{
            "type": "vless",
            "tag": "vless-out",
            "server": "1.1.1.1",
            "server_port": 443,
            "uuid": UUID,
            "transport": { "type": "ws", "path": "/my-path" }
        }]
    })
    .to_string();
    let cfg = json!({
        "UUID": UUID,
        "Fingerprint": "chrome",
        "ECH": true,
        "ECHConfig": { "SNI": "cloudflare-ech.com" }
    });
    let patched = singbox_subscription_hot_patch(&input, &cfg).unwrap();
    let parsed: Value = serde_json::from_str(&patched).unwrap();
    assert_eq!(parsed["outbounds"][0]["tls"]["enabled"], Value::Bool(true));
    assert_eq!(
        parsed["outbounds"][0]["tls"]["utls"]["fingerprint"],
        "chrome"
    );
    assert_eq!(
        parsed["outbounds"][0]["tls"]["ech"]["query_server_name"],
        "cloudflare-ech.com"
    );
    assert_eq!(parsed["dns"]["servers"][0]["server"], "8.8.8.8");
    assert_eq!(parsed["dns"]["servers"][0]["type"], "https");
}

fn cfg_inputs(kv_config: Option<String>, reset: bool) -> ReadConfigInputs {
    ReadConfigInputs {
        kv_config,
        kv_cf: None,
        env_host: None,
        env_path: None,
        hostname: "test.worker.dev".into(),
        user_id: UUID.into(),
        ua: "Mozilla/5.0".into(),
        reset,
        now_iso: "2026-08-11T14:45:22.000Z".into(),
        load_time_ms: "0.10ms".into(),
    }
}

#[test]
fn read_config_all_protocols() {
    let built = build_read_config(&cfg_inputs(None, true));
    assert_eq!(built.config["protocolType"], "all");
    let link = built.config["LINK"].as_str().unwrap();
    for scheme in ["vless://", "trojan://", "vmess://", "ss://"] {
        assert!(link.contains(scheme), "missing {} in {}", scheme, link);
    }
    assert!(built.put_config_json.is_some());
}

#[test]
fn read_config_trojan_protocol() {
    let stored = json!({ "protocolType": "trojan" }).to_string();
    let built = build_read_config(&cfg_inputs(Some(stored), false));
    assert_eq!(built.config["protocolType"], "trojan");
    let link = built.config["LINK"].as_str().unwrap();
    assert!(link.starts_with("trojan://"), "{}", link);
    assert!(link.contains(UUID));
    // Stored config missing SS -> fallback {cipherMethod, TLS:false} quirk.
    assert_eq!(built.config["SS"]["TLS"], Value::Bool(false));
}
