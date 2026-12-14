//! edgetunnel — Cloudflare Workers tunnel (Rust port).
//! Pure protocol/logic modules compile and test natively; Workers-only I/O
//! lives behind `cfg(target_arch = "wasm32")` in `wasm`.

pub mod config;
pub mod constants;
pub mod crypto;
pub mod doh;
pub mod grain;
pub mod grpc_proto;
pub mod helpers;
pub mod hpack_table;
pub mod network;
pub mod path_dirs;
pub mod protocol;
pub mod proxy_params;
pub mod rng;
pub mod ss_stream;
pub mod state;
pub mod subscription;
pub mod vmess;
pub mod vmess_stream;
pub mod ws_proto;
pub mod xhttp_proto;

#[cfg(target_arch = "wasm32")]
pub mod wasm;
