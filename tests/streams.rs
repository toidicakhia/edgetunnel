//! SS/VMess stream state machine tests.

use edgetunnel::protocol::*;
use edgetunnel::rng;
use edgetunnel::ss_stream::*;
use edgetunnel::vmess::{vmess_encrypt_chunk, ParsedVmess};
use edgetunnel::vmess_stream::{VmessWsDecryptor, VmessWsEncryptor};

fn ss_client_packet(password: &str, cfg: SsCipher, payload: &[u8]) -> Vec<u8> {
    let master = ss_derive_master_key(password, cfg.key_len);
    let salt = rng::random_bytes(cfg.salt_len);
    let key = ss_derive_session_key(&cfg, &master, &salt);
    let mut nonce = [0u8; 12];
    let len_plain = [(payload.len() >> 8) as u8, payload.len() as u8];
    let enc_len = ss_aead_encrypt(&key, &mut nonce, &len_plain).unwrap();
    let enc_payload = ss_aead_encrypt(&key, &mut nonce, payload).unwrap();
    let mut pkt = salt;
    pkt.extend_from_slice(&enc_len);
    pkt.extend_from_slice(&enc_payload);
    pkt
}

#[test]
fn ss_inbound_with_garbage_prefix_and_split() {
    let uuid = "d342d11e-d424-4583-b36e-524ab1f0afa4";
    let payload: Vec<u8> = {
        let mut p = vec![1u8, 1, 1, 1, 1, 0x01, 0xbb];
        p.extend_from_slice(b"GET / ");
        p
    };
    let mut packet = vec![0xAAu8, 0xBB, 0xCC]; // leading noise
    packet.extend_from_slice(&ss_client_packet(uuid, SS_CIPHER_AES128, &payload));

    let mut dec = SsInboundDecryptor::new(uuid, "aes-128-gcm");
    let mut out: Vec<u8> = Vec::new();
    // Feed in two split chunks.
    let half = packet.len() / 2;
    let r1 = dec.feed(&packet[..half]).unwrap();
    for c in r1.plaintext_chunks {
        out.extend_from_slice(&c);
    }
    let r2 = dec.feed(&packet[half..]).unwrap();
    for c in r2.plaintext_chunks {
        out.extend_from_slice(&c);
    }
    assert_eq!(out, payload);
}

#[test]
fn ss_inbound_rekey_second_stream() {
    let uuid = "d342d11e-d424-4583-b36e-524ab1f0afa4";
    let mut dec = SsInboundDecryptor::new(uuid, "");
    let p1 = ss_client_packet(uuid, SS_CIPHER_AES128, b"first");
    let r = dec.feed(&p1).unwrap();
    assert_eq!(r.plaintext_chunks, vec![b"first".to_vec()]);

    // Second independent SS stream (new salt) on the same decryptor.
    let p2 = ss_client_packet(uuid, SS_CIPHER_AES256, b"second-stream");
    let r2 = dec.feed(&p2).unwrap();
    assert!(r2.rekeyed, "expected rekey flag");
    assert_eq!(r2.plaintext_chunks, vec![b"second-stream".to_vec()]);
}

#[test]
fn ss_outbound_roundtrip_via_inbound() {
    let uuid = "d342d11e-d424-4583-b36e-524ab1f0afa4";
    let mut enc = SsOutboundEncryptor::new(uuid, SS_CIPHER_AES128);
    let packets = enc.encrypt(b"response-data").unwrap();
    let wire: Vec<u8> = packets.concat();
    let mut dec = SsInboundDecryptor::new(uuid, "aes-128-gcm");
    let r = dec.feed(&wire).unwrap();
    assert_eq!(r.plaintext_chunks, vec![b"response-data".to_vec()]);
}

fn fake_parsed(security: &str, option: u8) -> ParsedVmess {
    ParsedVmess {
        address: "1.1.1.1".into(),
        port: 443,
        is_udp: false,
        security: security.to_string(),
        option,
        body_key: vec![0x11; 16],
        body_iv: vec![0x22; 16],
        response_header: 0x55,
        raw_client_data: Vec::new(),
        consumed: 0,
        auth_id: Vec::new(),
        nonce: Vec::new(),
    }
}

#[test]
fn vmess_ws_decryptor_split_chunks() {
    let parsed = fake_parsed("aes-128-gcm", 0);
    let mut dec = VmessWsDecryptor::new(&parsed);
    let plain = b"hello vmess world";
    let enc =
        vmess_encrypt_chunk(plain, &parsed.body_key, &parsed.body_iv, 0, "aes-128-gcm").unwrap();
    let mut wire = Vec::new();
    wire.extend_from_slice(&(enc.len() as u16).to_be_bytes());
    wire.extend_from_slice(&enc);
    // split inside ciphertext
    let r1 = dec.feed(&wire[..5]).unwrap();
    assert!(r1.is_empty());
    let r2 = dec.feed(&wire[5..]).unwrap();
    assert_eq!(r2, plain);
}

#[test]
fn vmess_ws_encryptor_none_and_aead_headers() {
    let parsed = fake_parsed("aes-128-gcm", 0);
    let mut enc = VmessWsEncryptor::new(&parsed);
    let packets = enc.encrypt(b"response").unwrap();
    assert!(!packets.is_empty());
    // First packet starts with 38-byte AEAD response header.
    assert!(packets[0].len() > 38);
    let second = enc.encrypt(b"more").unwrap();
    assert_eq!(second[0].len(), 2 + 4 + 16); // len buf + ct("more")+tag, no header
}
