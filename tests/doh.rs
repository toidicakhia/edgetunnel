//! Doh pure-function tests (DNS wire, CIDR, TXT records, optimal text).

use edgetunnel::doh::*;

#[test]
fn dns_query_and_response_parse() {
    let q = build_dns_query("example.com", 1);
    assert_eq!(q.len(), 12 + 13 + 4);
    assert_eq!(q[4..6], [0, 1]);
    assert_eq!(q[2..4], [1, 0]);

    // Hand-built response: QD=1 AN=1, A 1.2.3.4 TTL 60.
    let mut resp = vec![0u8; 12];
    resp[4..6].copy_from_slice(&1u16.to_be_bytes());
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&encode_dns_domain("example.com"));
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&[0xc0, 0x0c]); // name pointer
    resp.extend_from_slice(&1u16.to_be_bytes()); // type A
    resp.extend_from_slice(&1u16.to_be_bytes()); // class IN
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&[1, 2, 3, 4]);

    let answers = parse_dns_response(&resp).unwrap();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].name, "example.com");
    assert_eq!(answers[0].rtype, 1);
    assert_eq!(answers[0].ttl, 60);
    assert_eq!(answers[0].data, "1.2.3.4");
}

#[test]
fn cidr_random_within_range() {
    for _ in 0..20 {
        let ip = generate_random_ip_from_cidr("104.16.0.0/13");
        let parts: Vec<u32> = ip.split('.').map(|p| p.parse().unwrap()).collect();
        assert_eq!(parts[0], 104);
        assert!((16..=23).contains(&parts[1]), "ip={}", ip);
    }
    // Malformed CIDR -> 0.0.0.0 (JS NaN prefix semantics).
    assert_eq!(generate_random_ip_from_cidr("bad"), "0.0.0.0");
}

#[test]
fn resolve_address_port_str_cases() {
    assert_eq!(
        resolve_address_port_str("1.2.3.4:8443"),
        ("1.2.3.4".into(), 8443)
    );
    assert_eq!(
        resolve_address_port_str("[::1]:8443"),
        ("[::1]".into(), 8443)
    );
    assert_eq!(resolve_address_port_str("::1"), ("::1".into(), 443));
    assert_eq!(
        resolve_address_port_str("example.com"),
        ("example.com".into(), 443)
    );
    assert_eq!(
        resolve_address_port_str("1.2.3.4:0"),
        ("1.2.3.4".into(), 443)
    );
    assert_eq!(
        resolve_address_port_str("1.2.3.4:abc"),
        ("1.2.3.4".into(), 443)
    );
}

#[test]
fn txt_proxy_record_parse() {
    let out = parse_txt_proxy_record(&["\"1.2.3.4:8443\\0105.6.7.8\"".to_string()]);
    assert_eq!(
        out,
        vec![("1.2.3.4".to_string(), 8443), ("5.6.7.8".to_string(), 443)]
    );
}

#[test]
fn optimal_text_plain() {
    let r = process_optimal_text("1.1.1.1\n2.2.2.2:8443#Remark\n", None, "443", None, false);
    assert_eq!(r.results, vec!["1.1.1.1:443", "2.2.2.2:8443#Remark"]);
    let r2 = process_optimal_text("1.1.1.1", None, "443", Some("MyAPI"), true);
    assert_eq!(r2.results, vec!["1.1.1.1:443#[MyAPI]"]);
    assert_eq!(r2.proxy_ip_pool, vec!["1.1.1.1:443"]);
}

#[test]
fn optimal_text_csv_a() {
    let text = "IPaddress,port,datacenter\n1.1.1.1,443,US\n2.2.2.2,8443,JP";
    let r = process_optimal_text(text, None, "443", None, false);
    assert_eq!(r.results, vec!["1.1.1.1:443#US", "2.2.2.2:8443#JP"]);
}

#[test]
fn sub_generator_content_lines() {
    let content = "vless://00000000-0000-4000-8000-000000000000@example.com:443?security=tls#My%20Node\nss://other@2.2.2.2:443#X";
    let mut ips = Vec::new();
    let mut other = String::new();
    process_sub_generator_content(content, &mut ips, &mut other).unwrap();
    assert_eq!(ips, vec!["example.com:443#My Node"]);
    assert!(other.contains("ss://other@2.2.2.2:443"));
}
