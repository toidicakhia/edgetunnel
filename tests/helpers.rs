//! Port of test/helpers.test.js

use edgetunnel::helpers::*;
use serde_json::json;

#[test]
fn parse_to_array_splits() {
    assert_eq!(
        parse_to_array_str("1.1.1.1, 8.8.8.8, 9.9.9.9"),
        vec!["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    );
    assert_eq!(
        parse_to_array_str("node1\nnode2\nnode3"),
        vec!["node1", "node2", "node3"]
    );
    assert_eq!(
        parse_to_array_value(&json!(["a", "b", "c"])),
        vec!["a", "b", "c"]
    );
    assert_eq!(
        parse_to_array_value(&serde_json::Value::Null),
        Vec::<String>::new()
    );
    assert_eq!(parse_to_array_str(""), Vec::<String>::new());
    // Space is NOT a separator.
    assert_eq!(parse_to_array_str("a b c"), vec!["a b c"]);
    // JS String() conversion for array elements.
    assert_eq!(
        parse_to_array_value(&json!([null, 0, false, 1])),
        vec!["null", "0", "false", "1"]
    );
    assert_eq!(
        parse_to_array_str("[\"a\",\"b\"]"),
        vec!["[", "a", "b", "]"]
    );
}

#[test]
fn valid_lengths_and_concat() {
    assert_eq!(valid_data_len(Some(&[0u8; 10])), 10);
    assert_eq!(valid_data_len(None), 0);
    let merged = concat_bytes(&[&[1, 2, 3], &[4, 5], &[6]]);
    assert_eq!(merged, vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn random_path_and_wildcard() {
    let path = random_path("/subpath");
    assert!(path.starts_with('/'));
    assert!(path.contains("subpath"));
    let replaced = replace_wildcard_with_random_chars("prefix-*-suffix");
    assert!(replaced.starts_with("prefix-"));
    assert!(replaced.ends_with("-suffix"));
    assert!(!replaced.contains('*'));
}

#[test]
fn mask_sensitive_info_cases() {
    assert_eq!(mask_sensitive_info("abcdef", 3, 2), "abc*ef");
    assert_eq!(mask_sensitive_info("abcde", 3, 2), "abcde");
}

#[test]
fn uri_component_roundtrip() {
    assert_eq!(encode_uri_component("a b+c/d"), "a%20b%2Bc%2Fd");
    assert_eq!(decode_uri_component("a%20b%2Bc").unwrap(), "a b+c");
    assert_eq!(decode_uri_component("a+b").unwrap(), "a+b");
    assert!(decode_uri_component("%zz").is_err());
    assert!(decode_uri_component("%FF").is_err());
}
