//! gRPC framing ported from `src/handlers/grpc.js` (pure parts):
//! downlink frame encoding and uplink frame reassembly + protobuf unwrap.

pub fn encode_varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        if v > 127 {
            out.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        } else {
            out.push(v as u8);
            break;
        }
    }
    out
}

/// One downlink gRPC message: `0x00 || BE32(protoLen) || 0x0a || varint || chunk`.
pub fn encode_grpc_downlink_frame(chunk: &[u8]) -> Vec<u8> {
    let len_bytes = encode_varint(chunk.len() as u64);
    let protobuf_len = 1 + len_bytes.len() + chunk.len();
    let mut frame = Vec::with_capacity(5 + protobuf_len);
    frame.push(0);
    frame.push(((protobuf_len >> 24) & 0xff) as u8);
    frame.push(((protobuf_len >> 16) & 0xff) as u8);
    frame.push(((protobuf_len >> 8) & 0xff) as u8);
    frame.push((protobuf_len & 0xff) as u8);
    frame.push(0x0a);
    frame.extend_from_slice(&len_bytes);
    frame.extend_from_slice(chunk);
    frame
}

/// Incremental uplink reassembler: yields protobuf-unwrapped payloads.
#[derive(Default)]
pub struct GrpcUplinkReassembler {
    buffer: Vec<u8>,
}

impl GrpcUplinkReassembler {
    pub fn new() -> Self {
        GrpcUplinkReassembler { buffer: Vec::new() }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        self.buffer.extend_from_slice(chunk);
        let mut out = Vec::new();
        loop {
            if self.buffer.len() < 5 {
                break;
            }
            let grpc_len = (((self.buffer[1] as usize) << 24)
                | ((self.buffer[2] as usize) << 16)
                | ((self.buffer[3] as usize) << 8)
                | self.buffer[4] as usize) as usize;
            let frame_size = 5 + grpc_len;
            if self.buffer.len() < frame_size {
                break;
            }
            let payload: Vec<u8> = self.buffer[5..frame_size].to_vec();
            self.buffer.drain(..frame_size);
            if payload.is_empty() {
                continue;
            }
            let unwrapped = unwrap_protobuf_payload(&payload);
            if unwrapped.is_empty() {
                continue;
            }
            out.push(unwrapped);
        }
        out
    }
}

/// If payload starts with 0x0a, scan a varint from offset 1; when valid,
/// return the bytes after the varint; otherwise the payload unchanged.
pub fn unwrap_protobuf_payload(payload: &[u8]) -> Vec<u8> {
    if payload.len() >= 2 && payload[0] == 0x0a {
        let mut shift: u32 = 0;
        let mut offset = 1usize;
        let mut valid = false;
        while offset < payload.len() {
            let current = payload[offset];
            offset += 1;
            if current & 0x80 == 0 {
                valid = true;
                break;
            }
            shift += 7;
            if shift > 35 {
                break;
            }
        }
        if valid {
            return payload[offset..].to_vec();
        }
    }
    payload.to_vec()
}
