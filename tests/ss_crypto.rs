//! Port of test/ss-crypto.test.js

use edgetunnel::protocol::*;
use edgetunnel::rng;

fn roundtrip(cfg: SsCipher) {
    let master = ss_derive_master_key("test-uuid-1234-5678", cfg.key_len);
    assert_eq!(master.len(), cfg.key_len);

    let server_salt = rng::random_bytes(cfg.salt_len);
    let server_key = ss_derive_session_key(&cfg, &master, &server_salt);

    let plaintext = b"Hello";
    let len_plain = [(plaintext.len() >> 8) as u8, plaintext.len() as u8];
    let mut enc_nonce = [0u8; 12];
    let length_cipher = ss_aead_encrypt(&server_key, &mut enc_nonce, &len_plain).unwrap();
    assert_eq!(length_cipher.len(), 2 + SS_AEAD_TAG_LENGTH);
    let payload_cipher = ss_aead_encrypt(&server_key, &mut enc_nonce, plaintext).unwrap();
    assert_eq!(payload_cipher.len(), plaintext.len() + SS_AEAD_TAG_LENGTH);

    let client_key = ss_derive_session_key(&cfg, &master, &server_salt);
    let mut dec_nonce = [0u8; 12];
    let dec_len = ss_aead_decrypt(&client_key, &mut dec_nonce, &length_cipher).unwrap();
    assert_eq!(dec_len.len(), 2);
    assert_eq!(
        ((dec_len[0] as usize) << 8) | dec_len[1] as usize,
        plaintext.len()
    );
    let dec_payload = ss_aead_decrypt(&client_key, &mut dec_nonce, &payload_cipher).unwrap();
    assert_eq!(dec_payload, plaintext);
}

#[test]
fn ss_roundtrip_all_ciphers() {
    for cfg in SS_SUPPORTED_CIPHERS {
        roundtrip(cfg);
    }
}
