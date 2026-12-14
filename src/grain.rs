//! Grain bundling ported from `src/core/grain.js` (pure parts):
//! `createGrainBundler` and the local-204 speedtest helpers.
//! The async sender/queue wrappers live in the wasm module.

use std::collections::VecDeque;

/// One queued chunk with caller metadata.
pub struct GrainBundler<T> {
    queue: VecDeque<(Vec<u8>, T)>,
    byte_count: usize,
    capacity: usize,
}

impl<T> GrainBundler<T> {
    pub fn new(capacity: usize) -> Self {
        GrainBundler {
            queue: VecDeque::new(),
            byte_count: 0,
            capacity,
        }
    }

    pub fn byte_count(&self) -> usize {
        self.byte_count
    }

    pub fn entry_count(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn clear_with<F: FnMut(T)>(&mut self, mut process: F) {
        while let Some((_, meta)) = self.queue.pop_front() {
            process(meta);
        }
        self.byte_count = 0;
    }

    pub fn clear(&mut self) {
        self.queue.clear();
        self.byte_count = 0;
    }

    pub fn collect(&mut self, chunk: Vec<u8>, meta: T) -> bool {
        if chunk.is_empty() {
            return false;
        }
        self.byte_count += chunk.len();
        self.queue.push_back((chunk, meta));
        true
    }
}

impl<T> GrainBundler<T> {
    /// Dequeue the first item, greedily merging following items while the
    /// total fits capacity. Returns (bytes, metas in order).
    pub fn bundle(&mut self) -> Option<(Vec<u8>, Vec<T>)> {
        let (first, first_meta) = self.queue.pop_front()?;
        self.byte_count -= first.len();
        let mut metas = vec![first_meta];
        if self.queue.is_empty() || first.len() >= self.capacity {
            return Some((first, metas));
        }
        let mut out = first;
        while let Some((chunk, meta)) = self.queue.front() {
            if out.len() + chunk.len() > self.capacity {
                break;
            }
            let (c, m) = self.queue.pop_front().unwrap();
            self.byte_count -= c.len();
            out.extend_from_slice(&c);
            metas.push(m);
        }
        Some((out, metas))
    }
}

// ---------------------------------------------------------------- speedtest

pub fn is_speed_test_site(hostname: &str) -> bool {
    let lower = hostname.to_lowercase();
    ["speed.cloudflare.com", "cp.cloudflare.com"]
        .iter()
        .any(|d| lower == *d || lower.ends_with(&format!(".{}", d)))
}

const LOCAL_204_CLOSE: &[u8] =
    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const LOCAL_204_KEEPALIVE: &[u8] =
    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";

/// `buildLocal204Response(respHeader?)` (Connection: close variant).
pub fn build_local_204_response(resp_header: Option<&[u8]>) -> Vec<u8> {
    prepend_header(resp_header, LOCAL_204_CLOSE)
}

/// `buildWSLocal204Response(respHeader?)` (keep-alive variant).
pub fn build_ws_local_204_response(resp_header: Option<&[u8]>) -> Vec<u8> {
    prepend_header(resp_header, LOCAL_204_KEEPALIVE)
}

fn prepend_header(resp_header: Option<&[u8]>, http: &[u8]) -> Vec<u8> {
    match resp_header {
        Some(h) if !h.is_empty() => {
            let mut out = Vec::with_capacity(h.len() + http.len());
            out.extend_from_slice(h);
            out.extend_from_slice(http);
            out
        }
        _ => http.to_vec(),
    }
}
