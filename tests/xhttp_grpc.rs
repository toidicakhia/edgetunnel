//! XHTTP sniffing (protocol.test.js readXHTTPFirstPacket case) and
//! gRPC framing tests.

use edgetunnel::crypto::sha224_hex;
use edgetunnel::grpc_proto::*;
use edgetunnel::protocol::get_uuid_bytes;
use edgetunnel::vmess::{create_auth_id, get_cmd_key};
use edgetunnel::xhttp_proto::*;

const UUID: &str = "d342d11e-d424-4583-b36e-524ab1f0afa4";

fn now_sec() -> i64 {
    now_unix_seconds()
}

#[test]
fn xhttp_rejects_plain_http_immediately() {
    let payload = b"POST / HTTP/1.1\r\nHost: example.com\r\n\r\n{\"test\":123}";
    let mut reader = XhttpFirstPacketReader::new(UUID);
    let res = reader.feed(payload, now_sec());
    assert!(
        matches!(res, Some(None)),
        "must reject on first chunk, got decided={}",
        res.is_some()
    );
}

#[test]
fn xhttp_sniffs_vless() {
    let uuid_bytes = get_uuid_bytes(UUID).unwrap();
    let mut packet = vec![0u8; 26];
    packet[1..17].copy_from_slice(&uuid_bytes);
    packet[17] = 0;
    packet[18] = 1;
    packet[19] = 0x01;
    packet[20] = 0xbb;
    packet[21] = 1;
    packet[22] = 1;
    packet[23] = 1;
    packet[24] = 1;
    packet[25] = 1;
    let mut reader = XhttpFirstPacketReader::new(UUID);
    let res = reader.feed(&packet, now_sec()).expect("decided");
    let pkt = res.expect("parsed");
    assert_eq!(pkt.protocol, XhttpProtocol::Vless);
    assert_eq!(pkt.hostname, "1.1.1.1");
    assert_eq!(pkt.port, 443);
    assert_eq!(pkt.resp_header, Some(vec![0, 0]));
}

#[test]
fn xhttp_sniffs_trojan() {
    let hash = sha224_hex(UUID);
    let domain = b"example.com";
    let mut packet: Vec<u8> = Vec::new();
    packet.extend_from_slice(hash.as_bytes());
    packet.extend_from_slice(&[0x0d, 0x0a, 1, 3, domain.len() as u8]);
    packet.extend_from_slice(domain);
    packet.extend_from_slice(&[0x01, 0xbb, 0x0d, 0x0a]);
    packet.extend_from_slice(b"DATA");
    let mut reader = XhttpFirstPacketReader::new(UUID);
    let res = reader.feed(&packet, now_sec()).expect("decided");
    let pkt = res.expect("parsed");
    assert_eq!(pkt.protocol, XhttpProtocol::Trojan);
    assert_eq!(pkt.hostname, "example.com");
    assert_eq!(pkt.raw_data, b"DATA");
}

#[test]
fn xhttp_sniffs_vmess_split_chunks() {
    let cmd_key = get_cmd_key(UUID).unwrap();
    let auth_id = create_auth_id(&cmd_key, now_sec());
    // Only AuthID present: VMess needs 50 bytes -> need_more (no verdict),
    // while Trojan/VLESS are invalid but not all three.
    let mut reader = XhttpFirstPacketReader::new(UUID);
    let res = reader.feed(&auth_id, now_sec());
    assert!(res.is_none(), "expected undecided, got {:?}", res);
}

#[test]
fn grpc_frame_roundtrip() {
    let chunk = b"hello grpc";
    let frame = encode_grpc_downlink_frame(chunk);
    assert_eq!(frame[0], 0);
    assert_eq!(frame[5], 0x0a);
    let proto_len = ((frame[1] as usize) << 24)
        | ((frame[2] as usize) << 16)
        | ((frame[3] as usize) << 8)
        | frame[4] as usize;
    assert_eq!(proto_len, frame.len() - 5);

    let mut re = GrpcUplinkReassembler::new();
    let out = re.feed(&frame);
    assert_eq!(out, vec![chunk.to_vec()]);

    // Split feed across chunks.
    let mut re2 = GrpcUplinkReassembler::new();
    assert!(re2.feed(&frame[..3]).is_empty());
    let out2 = re2.feed(&frame[3..]);
    assert_eq!(out2, vec![chunk.to_vec()]);

    // Non-protobuf payload passes through whole.
    let raw_payload = b"\x00\x01raw";
    let mut frame2 = vec![0u8, 0, 0, 0, raw_payload.len() as u8];
    frame2.extend_from_slice(raw_payload);
    let mut re3 = GrpcUplinkReassembler::new();
    assert_eq!(re3.feed(&frame2), vec![raw_payload.to_vec()]);
}

#[test]
fn padding_validation_bounds() {
    assert!(validate_xhttp_padding_value(""));
    let short = validate_xhttp_padding_value(&"a".repeat(50));
    assert!(!short);
    let long = validate_xhttp_padding_value(&"a".repeat(300));
    assert!(long);
    let gen = generate_xhttp_padding_string(100);
    assert_eq!(gen.len(), 100);
    assert!(gen.bytes().all(|b| (b as char).is_ascii_alphanumeric()));
}

#[test]
fn padding_identifiers_match_js() {
    let (head, key) = edgetunnel::config::get_xhttp_padding_identifiers(UUID);
    assert_eq!(head, &UUID[1..7]);
    assert_eq!(key, format!("_{}", &UUID[25..31]));
}
