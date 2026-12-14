//! Runtime settings derived from env vars (JS `state.js` globals become an
//! explicitly-passed struct).

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub debug_logging: bool,
    pub preload_race_dial: bool,
    pub tcp_concurrent_dial: usize,
    pub proxy_concurrent_dial: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            debug_logging: false,
            preload_race_dial: false,
            tcp_concurrent_dial: 2,
            proxy_concurrent_dial: 1,
        }
    }
}

impl Settings {
    pub fn log(&self, msg: &str) {
        if self.debug_logging {
            #[cfg(target_arch = "wasm32")]
            worker::console_log!("{}", msg);
            #[cfg(not(target_arch = "wasm32"))]
            println!("{}", msg);
        }
    }
}
