//! Port of test/protocol.test.js (SS roundtrip lives in ss_crypto.rs;
//! XHTTP first-packet case lives in xhttp_proto.rs tests).

use edgetunnel::crypto::sha224_hex;
use edgetunnel::network::is_destination_safe;
use edgetunnel::protocol::*;

const UUID: &str = "d342d11e-d424-4583-b36e-524ab1f0afa4";

#[test]
fn uuid_bytes_and_match() {
    let bytes = get_uuid_bytes(UUID).unwrap();
    assert_eq!(bytes.len(), 16);
    assert_eq!(bytes[0], 0xd3);
    assert_eq!(bytes[1], 0x42);
    assert_eq!(bytes[15], 0xa4);

    let mut packet = vec![0u8; 20];
    packet[1..17].copy_from_slice(&bytes);
    assert!(uuid_bytes_match(&packet, 1, UUID));
    assert!(!uuid_bytes_match(&packet, 0, UUID));
}

#[test]
fn vless_ipv4() {
    let uuid_bytes = get_uuid_bytes(UUID).unwrap();
    let mut packet = vec![0u8; 30];
    packet[0] = 0;
    packet[1..17].copy_from_slice(&uuid_bytes);
    packet[17] = 0;
    packet[18] = 1;
    packet[19] = 0x00;
    packet[20] = 0x50;
    packet[21] = 1;
    packet[22] = 1;
    packet[23] = 1;
    packet[24] = 1;
    packet[25] = 1;
    packet[26..30].copy_from_slice(b"GET ");
    let r = parse_vless_request(&packet, UUID).unwrap();
    assert_eq!(r.version, 0);
    assert!(!r.is_udp);
    assert_eq!(r.port, 80);
    assert_eq!(r.hostname, "1.1.1.1");
    assert_eq!(r.raw_client_data, b"GET ");
}

#[test]
fn vless_domain() {
    let uuid_bytes = get_uuid_bytes(UUID).unwrap();
    let domain = b"example.com";
    let mut packet = vec![0u8; 23 + domain.len()];
    packet[1..17].copy_from_slice(&uuid_bytes);
    packet[17] = 0;
    packet[18] = 1;
    packet[19] = 0x01;
    packet[20] = 0xbb;
    packet[21] = 2;
    packet[22] = domain.len() as u8;
    packet[23..].copy_from_slice(domain);
    let r = parse_vless_request(&packet, UUID).unwrap();
    assert_eq!(r.port, 443);
    assert_eq!(r.hostname, "example.com");
}

fn build_trojan_packet(hash: &str, domain: &str) -> Vec<u8> {
    let header_len = 56 + 2 + 1 + 1 + 1 + domain.len() + 2 + 2;
    let mut packet = vec![0u8; header_len];
    packet[..56].copy_from_slice(hash.as_bytes());
    packet[56] = 0x0d;
    packet[57] = 0x0a;
    packet[58] = 1;
    packet[59] = 3;
    packet[60] = domain.len() as u8;
    packet[61..61 + domain.len()].copy_from_slice(domain.as_bytes());
    let port_idx = 61 + domain.len();
    packet[port_idx] = 0x01;
    packet[port_idx + 1] = 0xbb;
    packet[port_idx + 2] = 0x0d;
    packet[port_idx + 3] = 0x0a;
    packet
}

#[test]
fn trojan_single_hash() {
    let password = "my-trojan-password";
    let hash = sha224_hex(password);
    let packet = build_trojan_packet(&hash, "cloudflare.com");
    let r = parse_trojan_request(&packet, password).unwrap();
    assert!(!r.is_udp);
    assert_eq!(r.port, 443);
    assert_eq!(r.hostname, "cloudflare.com");
}

#[test]
fn trojan_double_hash() {
    let raw = "my-sub-token-123";
    let h1 = sha224_hex(raw);
    let h2 = sha224_hex(&h1);
    let r1 = parse_trojan_request(&build_trojan_packet(&h1, "example.com"), raw).unwrap();
    assert_eq!(r1.hostname, "example.com");
    let r2 = parse_trojan_request(&build_trojan_packet(&h2, "example.com"), raw).unwrap();
    assert_eq!(r2.hostname, "example.com");
    let wrong = build_trojan_packet(&sha224_hex("wrong-token"), "example.com");
    assert_eq!(
        parse_trojan_request(&wrong, raw).unwrap_err(),
        "invalid password"
    );
}

#[test]
fn destination_safe_blocks() {
    assert!(is_destination_safe("1.1.1.1", 443.0));
    assert!(is_destination_safe("google.com", 80.0));
    assert!(is_destination_safe("2606:4700:4700::1111", 443.0));
    for (addr, port) in [
        ("localhost", 80.0),
        ("server.local", 80.0),
        ("api.internal", 80.0),
        ("127.0.0.1", 80.0),
        ("10.0.1.5", 80.0),
        ("172.16.0.1", 80.0),
        ("192.168.1.1", 80.0),
        ("169.254.1.1", 80.0),
        ("100.64.0.1", 80.0),
        ("0.0.0.0", 80.0),
        ("224.0.0.1", 80.0),
        ("::1", 80.0),
        ("fe80::1", 80.0),
        ("fc00::1", 80.0),
        ("::", 80.0),
        ("example.com", 0.0),
        ("example.com", 70000.0),
    ] {
        assert!(!is_destination_safe(addr, port), "{}:{}", addr, port);
    }
    // JS quirks that must remain allowed.
    assert!(is_destination_safe("0177.0.0.1", 443.0));
    assert!(is_destination_safe("localhost.", 443.0));
    assert!(is_destination_safe("feb1::1", 443.0));
}
