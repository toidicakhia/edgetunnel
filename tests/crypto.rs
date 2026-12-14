//! Port of test/crypto.test.js

use edgetunnel::crypto::*;

#[test]
fn pure_md5_vector() {
    assert_eq!(
        pure_md5_str("hello world"),
        "5eb63bbbe01eeed093cb22bb8f5acdc3"
    );
    assert_eq!(pure_md5_str(""), "d41d8cd98f00b204e9800998ecf8427e");
}

#[test]
fn md5_md5_shape_and_vectors() {
    let h = md5_md5("test-secret");
    assert_eq!(h.len(), 32);
    assert_eq!(h, "d16e91046049f2cba9114dc221011ed5");
    assert_eq!(md5_md5(""), "aff32af07c8396c1bef6afd510eb32a6");
}

#[test]
fn sha224_vector() {
    let h = sha224_hex("password123");
    assert_eq!(h.len(), 56);
    assert_eq!(
        h,
        "3d45597256050bb1e93bd9c10aee4c8716f8774f5a48c995bf0cf860"
    );
    assert_eq!(
        sha224_hex(""),
        "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
    );
}

#[test]
fn base64_secret_roundtrip() {
    let secret = "my-secret-key-12345";
    let plaintext = "{\"type\":\"socks5\",\"hostname\":\"1.2.3.4\",\"port\":1080}";
    let encoded = base64_secret_encode(plaintext, secret);
    assert_ne!(encoded, plaintext);
    assert_eq!(
        encoded,
        "FltZChUGUF9WXgQGEl4EEB8WXQIKWR0EDhdHTg9aS0sDAhwHFhlPCUIBEUFIVEQVWxg="
    );
    let decoded = base64_secret_decode(&encoded, secret).unwrap();
    assert_eq!(decoded, plaintext);
    // Empty secret = plain base64.
    assert_eq!(base64_secret_encode("abc", ""), "YWJj");
}

#[test]
fn btoa_atob_js_semantics() {
    assert_eq!(btoa_latin1("abc").unwrap(), "YWJj");
    assert_eq!(safe_btoa("héllo", "FB"), "aOlsbG8=");
    assert_eq!(safe_btoa("Ā", "FB"), "FB");
    assert_eq!(atob_forgiving("aGVsbG8=").unwrap(), b"hello");
    assert_eq!(atob_forgiving("aGVs bG8=").unwrap(), b"hello");
    assert!(atob_forgiving("####").is_err());
    assert!(atob_forgiving("a").is_err());
    assert_eq!(safe_atob("!!!", "FB"), "FB");
}
