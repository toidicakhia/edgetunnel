//! Cloudflare Workers glue (wasm32 only): fetch entry, I/O handlers,
//! outbound dialing, DNS/subscription network calls.

pub mod dial;
pub mod grain_async;
pub mod handlers;
pub mod html;
pub mod net;
pub mod router;
