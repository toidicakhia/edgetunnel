//! Port of test/login_vmess_ss.test.js (VMess handshake, AUTO+padding,
//! SS handshake, WS early-data).

use edgetunnel::crypto::base64_encode;
use edgetunnel::protocol::*;
use edgetunnel::rng;
use edgetunnel::vmess::*;
use edgetunnel::ws_proto::{decode_ws_early_data, is_valid_ws_early_data};

const UUID: &str = "d342d11e-d424-4583-b36e-524ab1f0afa4";

fn now_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn build_inner_header(
    option: u8,
    sec_code: u8,
    resp: u8,
    port: u16,
    ip: [u8; 4],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let body_iv = rng::random_bytes(16);
    let body_key = rng::random_bytes(16);
    let mut h = vec![0u8; 49];
    let mut off = 0usize;
    h[off] = 1;
    off += 1;
    h[off..off + 16].copy_from_slice(&body_iv);
    off += 16;
    h[off..off + 16].copy_from_slice(&body_key);
    off += 16;
    h[off] = resp;
    off += 1;
    h[off] = option;
    off += 1;
    h[off] = sec_code;
    off += 1;
    h[off] = 0;
    off += 1;
    h[off] = 1; // TCP
    off += 1;
    h[off] = (port >> 8) as u8;
    off += 1;
    h[off] = (port & 0xff) as u8;
    off += 1;
    h[off] = 1; // IPv4
    off += 1;
    h[off..off + 4].copy_from_slice(&ip);
    off += 4;
    let hash = fnv1a(&h[..off]);
    h[off..off + 4].copy_from_slice(&hash.to_be_bytes());
    (h.to_vec(), body_key, body_iv)
}

#[test]
fn vmess_full_handshake() {
    let cmd_key = get_cmd_key(UUID).unwrap();
    let now = now_sec();
    let auth_id = create_auth_id(&cmd_key, now);
    let (inner, body_key, body_iv) = build_inner_header(0x01, 3, 0x55, 8080, [192, 168, 1, 100]);
    let sealed = seal_vmess_aead_header(&cmd_key, &inner, Some(&auth_id), None, now);
    let parsed = parse_vmess_request(&sealed, UUID, now).unwrap();
    assert_eq!(parsed.address, "192.168.1.100");
    assert_eq!(parsed.port, 8080);
    assert!(!parsed.is_udp);
    assert_eq!(parsed.security, "aes-128-gcm");
    assert_eq!(parsed.response_header, 0x55);
    assert_eq!(parsed.body_key, body_key);
    assert_eq!(parsed.body_iv, body_iv);
    assert!(parse_vmess_request(&sealed, "00000000-0000-0000-0000-000000000000", now).is_err());
}

#[test]
fn vmess_auto_and_global_padding() {
    let cmd_key = get_cmd_key(UUID).unwrap();
    let now = now_sec();
    let auth_id = create_auth_id(&cmd_key, now);
    let (inner, _, _) = build_inner_header(0x01 | 0x04 | 0x08, 2, 0x66, 443, [1, 1, 1, 1]);
    let sealed = seal_vmess_aead_header(&cmd_key, &inner, Some(&auth_id), None, now);
    let parsed = parse_vmess_request(&sealed, UUID, now).unwrap();
    assert_eq!(parsed.address, "1.1.1.1");
    assert_eq!(parsed.port, 443);
    assert_eq!(parsed.security, "aes-128-gcm");
    assert_eq!(parsed.option & 0x08, 0x08);
}

#[test]
fn ss_full_handshake() {
    let cfg = SS_CIPHER_AES128;
    let password = UUID;
    let master = ss_derive_master_key(password, cfg.key_len);
    assert_eq!(master.len(), 16);
    let salt = rng::random_bytes(cfg.salt_len);
    let client_key = ss_derive_session_key(&cfg, &master, &salt);

    let mut target = vec![1u8, 1, 1, 1, 1, 0x01, 0xbb];
    target.extend_from_slice(b"GET / ");
    let mut nonce = [0u8; 12];
    let len_plain = [(target.len() >> 8) as u8, target.len() as u8];
    let enc_len = ss_aead_encrypt(&client_key, &mut nonce, &len_plain).unwrap();
    let enc_payload = ss_aead_encrypt(&client_key, &mut nonce, &target).unwrap();

    let server_key = ss_derive_session_key(&cfg, &master, &salt);
    let mut s_nonce = [0u8; 12];
    let dec_len = ss_aead_decrypt(&server_key, &mut s_nonce, &enc_len).unwrap();
    assert_eq!(
        ((dec_len[0] as usize) << 8) | dec_len[1] as usize,
        target.len()
    );
    let dec_payload = ss_aead_decrypt(&server_key, &mut s_nonce, &enc_payload).unwrap();
    assert_eq!(dec_payload, target);

    let (host, port, header_len) = parse_ss_address(&dec_payload).unwrap();
    assert_eq!(host, "1.1.1.1");
    assert_eq!(port, 443);
    assert_eq!(&dec_payload[header_len..], b"GET / ");

    // Wrong password must fail.
    let wrong_master = ss_derive_master_key("incorrect-password-123", cfg.key_len);
    let wrong_key = ss_derive_session_key(&cfg, &wrong_master, &salt);
    let mut w_nonce = [0u8; 12];
    let err = ss_aead_decrypt(&wrong_key, &mut w_nonce, &enc_len).unwrap_err();
    assert!(
        err.to_lowercase().contains("decryption failed"),
        "err={}",
        err
    );
}

#[test]
fn ws_early_data() {
    let cmd_key = get_cmd_key(UUID).unwrap();
    let auth_id = create_auth_id(&cmd_key, now_sec());
    assert!(is_valid_ws_early_data(&auth_id, UUID));

    let b64 = base64_encode(&auth_id)
        .replace('+', "-")
        .replace('/', "_")
        .replace('=', "");
    let decoded = decode_ws_early_data(&b64, UUID).unwrap().expect("decoded");
    assert_eq!(decoded, auth_id);

    let wrong = "00000000-0000-0000-0000-000000000000";
    assert!(decode_ws_early_data(&b64, wrong).unwrap().is_none());
}
