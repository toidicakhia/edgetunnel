//! Constants ported from `src/constants.js`.

pub const VERSION: &str = "2026-08-11 14:45:22";
pub const PAGES_STATIC_PAGE: &str = "https://edt-pages.github.io";

pub const WS_MAX_EARLY_DATA_BYTES: usize = 8 * 1024;
pub const WS_MAX_EARLY_HEADER_LENGTH: usize = 10927; // ceil(8192*4/3)+4

pub const UPLINK_BUNDLE_TARGET_BYTES: usize = 20 * 1024;
pub const UPLINK_QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const UPLINK_QUEUE_MAX_ENTRIES: usize = 4096;

pub const DOWNLINK_GRAIN_PACKET_BYTES: usize = 32 * 1024;
pub const DOWNLINK_GRAIN_TAIL_THRESHOLD: usize = 512;
pub const DOWNLINK_GRAIN_LOW_WATER_BYTES: usize = 6144; // max(4096, 512*12)
pub const DOWNLINK_GRAIN_MAX_WAIT_ROUNDS: usize = 4;

/// `featureCodeDict` in JS is obfuscated:
/// `[0] = ("Proxy" + "IP").toUpperCase()`, `[1]` = repo owner, `[2]` = reversed digits.
pub const FEATURE_CODE_DICT: [&str; 3] = ["PROXYIP", "cmliu", "090227"];

pub const PLACEHOLDER_UUID: &str = "00000000-0000-4000-8000-000000000000";
pub const DEFAULT_ENCRYPTION_SECRET: &str = "Do not modify this default secret key";
