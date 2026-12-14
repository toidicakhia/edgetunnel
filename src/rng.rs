//! Randomness. On Workers use `crypto.getRandomValues`; natively `/dev/urandom`
//! with a time-seeded xorshift fallback.

#[cfg(target_arch = "wasm32")]
mod wasm_rng {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_namespace = ["crypto"], js_name = getRandomValues)]
        pub fn get_random_values(buf: &mut [u8]);
    }
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    fill_random(&mut buf);
    buf
}

pub fn fill_random(buf: &mut [u8]) {
    #[cfg(target_arch = "wasm32")]
    {
        wasm_rng::get_random_values(buf);
        return;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::Read as _;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(buf).is_ok() {
                return;
            }
        }
        // Fallback: xorshift64* seeded from time + a global counter.
        use std::sync::atomic::{AtomicU64, Ordering};
        static CTR: AtomicU64 = AtomicU64::new(0);
        let c = CTR.fetch_add(0x9E3779B97F4A7C15, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x1234_5678);
        let mut x = nanos ^ c ^ 0xA0761D6478BD642F;
        for b in buf.iter_mut() {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            *b = (x.wrapping_mul(0x2545F4914F6CDD1D) >> 56) as u8;
        }
    }
}

pub fn random_f64() -> f64 {
    let mut b = [0u8; 8];
    fill_random(&mut b);
    let v = u64::from_le_bytes(b);
    (v >> 11) as f64 / (1u64 << 53) as f64
}

pub fn random_u16() -> u16 {
    let mut b = [0u8; 2];
    fill_random(&mut b);
    u16::from_le_bytes(b)
}

pub fn random_usize_below(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (random_f64() * n as f64) as usize % n
}
