//! Async grain transport: downlink sender (coalescing + one-time protocol
//! header) and uplink write queue, ported from `src/core/grain.js`.

use crate::constants::{
    DOWNLINK_GRAIN_LOW_WATER_BYTES, DOWNLINK_GRAIN_MAX_WAIT_ROUNDS, DOWNLINK_GRAIN_PACKET_BYTES,
    DOWNLINK_GRAIN_TAIL_THRESHOLD, UPLINK_BUNDLE_TARGET_BYTES, UPLINK_QUEUE_MAX_BYTES,
    UPLINK_QUEUE_MAX_ENTRIES,
};
use crate::grain::GrainBundler;
use crate::wasm::dial::{ClientSink, RemoteConn};
use crate::wasm::net::sleep_ms;
use futures::channel::oneshot;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

// ------------------------------------------------------------------ Downlink

pub struct DownlinkSender {
    sink: Rc<dyn ClientSink>,
    grain: RefCell<GrainBundler<()>>,
    header: RefCell<Option<Vec<u8>>>,
    is_active: Rc<dyn Fn() -> bool>,
    generation: Cell<u64>,
    scheduled_generation: Cell<u64>,
    wait_rounds: Cell<usize>,
    flush_scheduled: Cell<bool>,
    force_drain: Cell<bool>,
    stop_started: Cell<bool>,
    send_error: RefCell<Option<String>>,
    serial_lock: futures::lock::Mutex<()>,
    flush_lock: futures::lock::Mutex<()>,
    debug: bool,
}

impl DownlinkSender {
    pub fn new(
        sink: Rc<dyn ClientSink>,
        header: Option<Vec<u8>>,
        is_active: Rc<dyn Fn() -> bool>,
        debug: bool,
    ) -> Rc<Self> {
        Rc::new(DownlinkSender {
            sink,
            grain: RefCell::new(GrainBundler::new(DOWNLINK_GRAIN_PACKET_BYTES)),
            header: RefCell::new(header),
            is_active,
            generation: Cell::new(0),
            scheduled_generation: Cell::new(0),
            wait_rounds: Cell::new(0),
            flush_scheduled: Cell::new(false),
            force_drain: Cell::new(false),
            stop_started: Cell::new(false),
            send_error: RefCell::new(None),
            serial_lock: futures::lock::Mutex::new(()),
            flush_lock: futures::lock::Mutex::new(()),
            debug,
        })
    }

    fn log(&self, msg: &str) {
        if self.debug {
            worker::console_log!("{}", msg);
        }
    }

    pub fn is_current_active(&self) -> bool {
        self.force_drain.get() || (self.is_active)()
    }

    fn record_error(&self, e: &str) {
        let mut slot = self.send_error.borrow_mut();
        if slot.is_none() {
            *slot = Some(e.to_string());
        }
    }

    fn take_header(&self) -> Option<Vec<u8>> {
        self.header.borrow_mut().take()
    }

    async fn send_raw(&self, chunk: Vec<u8>) -> Result<(), String> {
        let _guard = self.serial_lock.lock().await;
        if !self.is_current_active() {
            return Ok(());
        }
        if !self.sink.is_open() {
            return Err("ws.readyState is not open".to_string());
        }
        let packet = match self.take_header() {
            Some(h) => {
                // JS buildResponseData: header prepended even if send fails,
                // and the header is already consumed above.
                let mut out = Vec::with_capacity(h.len() + chunk.len());
                out.extend_from_slice(&h);
                out.extend_from_slice(&chunk);
                out
            }
            None => chunk,
        };
        self.sink.send(packet).await
    }

    pub async fn flush(self: &Rc<Self>) -> Result<(), String> {
        let _guard = self.flush_lock.lock().await;
        self.wait_rounds.set(0);
        loop {
            if !self.is_current_active() {
                self.grain.borrow_mut().clear();
                return Ok(());
            }
            let bundle = self.grain.borrow_mut().bundle();
            let Some((bytes, _)) = bundle else {
                return Ok(());
            };
            if let Err(e) = self.send_raw(bytes).await {
                self.record_error(&e);
                return Err(e);
            }
        }
    }

    fn schedule_flush(self: &Rc<Self>) {
        if self.flush_scheduled.get() {
            return;
        }
        if self.grain.borrow().is_empty() {
            return;
        }
        self.flush_scheduled.set(true);
        let this = self.clone();
        wasm_bindgen_futures::spawn_local(async move {
            sleep_ms(1).await;
            this.flush_scheduled.set(false);
            if !this.is_current_active() {
                this.grain.borrow_mut().clear();
                return;
            }
            let byte_count = this.grain.borrow().byte_count();
            if byte_count == 0 {
                return;
            }
            let full = byte_count >= DOWNLINK_GRAIN_PACKET_BYTES
                || DOWNLINK_GRAIN_PACKET_BYTES - byte_count < DOWNLINK_GRAIN_TAIL_THRESHOLD;
            if full {
                let _ = this.flush().await;
                return;
            }
            let gen = this.generation.get();
            if this.wait_rounds.get() < DOWNLINK_GRAIN_MAX_WAIT_ROUNDS
                && (gen != this.scheduled_generation.get()
                    || byte_count < DOWNLINK_GRAIN_LOW_WATER_BYTES)
            {
                this.wait_rounds.set(this.wait_rounds.get() + 1);
                this.scheduled_generation.set(gen);
                this.schedule_flush();
            } else {
                let _ = this.flush().await;
            }
        });
    }

    pub async fn send(self: &Rc<Self>, data: &[u8]) -> Result<(), String> {
        if self.stop_started.get() || !self.is_current_active() {
            return Ok(());
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let remaining = data.len() - offset;
            if self.grain.borrow().is_empty() && remaining >= DOWNLINK_GRAIN_PACKET_BYTES {
                let end = (offset + DOWNLINK_GRAIN_PACKET_BYTES).min(data.len());
                let chunk = data[offset..end].to_vec();
                offset = end;
                if let Err(e) = self.send_raw(chunk).await {
                    self.record_error(&e);
                    return Err(e);
                }
                continue;
            }
            let space = DOWNLINK_GRAIN_PACKET_BYTES - self.grain.borrow().byte_count();
            let copy = space.min(remaining);
            if copy == 0 {
                self.flush().await?;
                continue;
            }
            self.grain
                .borrow_mut()
                .collect(data[offset..offset + copy].to_vec(), ());
            offset += copy;
            self.generation.set(self.generation.get() + 1);
            let bc = self.grain.borrow().byte_count();
            if bc >= DOWNLINK_GRAIN_PACKET_BYTES
                || DOWNLINK_GRAIN_PACKET_BYTES - bc < DOWNLINK_GRAIN_TAIL_THRESHOLD
            {
                self.flush().await?;
            } else {
                self.schedule_flush();
            }
        }
        Ok(())
    }

    pub async fn direct_send(self: &Rc<Self>, data: &[u8]) -> Result<(), String> {
        if self.stop_started.get() || !self.is_current_active() || data.is_empty() {
            return Ok(());
        }
        if let Err(e) = self.send_raw(data.to_vec()).await {
            self.record_error(&e);
            return Err(e);
        }
        Ok(())
    }

    pub async fn stop_and_flush(self: &Rc<Self>) -> Result<(), String> {
        self.stop_started.set(true);
        self.force_drain.set(true);
        let _ = self.flush().await;
        if let Some(e) = self.send_error.borrow_mut().take() {
            self.log(&format!("[grain] stopAndFlush error: {}", e));
            return Err(e);
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ Uplink queue

#[derive(Debug)]
pub enum UplinkError {
    Overflow(String),
    Other(String),
}

impl UplinkError {
    pub fn message(&self) -> &str {
        match self {
            UplinkError::Overflow(m) | UplinkError::Other(m) => m,
        }
    }
    pub fn is_overflow(&self) -> bool {
        matches!(self, UplinkError::Overflow(_))
    }
}

struct UplinkMeta {
    allow_retry: bool,
    completion: Option<oneshot::Sender<Result<(), String>>>,
}

struct UplinkState {
    grain: GrainBundler<UplinkMeta>,
    draining: bool,
    closed: bool,
    idle_waiters: Vec<oneshot::Sender<()>>,
    active_completions: Vec<oneshot::Sender<Result<(), String>>>,
}

pub type RetryFn = Rc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + 'static>>,
>;
pub type CloseFn = Rc<dyn Fn(String)>;

pub struct UplinkQueue {
    state: Rc<RefCell<UplinkState>>,
    wrapper: Rc<RefCell<RemoteConn>>,
    retry_connection: Option<RetryFn>,
    close_connection: CloseFn,
    pub name: String,
}

impl UplinkQueue {
    pub fn new(
        wrapper: Rc<RefCell<RemoteConn>>,
        retry_connection: Option<RetryFn>,
        close_connection: CloseFn,
        name: &str,
    ) -> Rc<Self> {
        Rc::new(UplinkQueue {
            state: Rc::new(RefCell::new(UplinkState {
                grain: GrainBundler::new(UPLINK_BUNDLE_TARGET_BYTES),
                draining: false,
                closed: false,
                idle_waiters: Vec::new(),
                active_completions: Vec::new(),
            })),
            wrapper,
            retry_connection,
            close_connection,
            name: name.to_string(),
        })
    }

    fn settle(completions: Vec<oneshot::Sender<Result<(), String>>>, result: &Result<(), String>) {
        for c in completions {
            let _ = c.send(result.clone());
        }
    }

    fn resolve_idle(state: &mut UplinkState) {
        if state.grain.byte_count() > 0 || state.draining || state.idle_waiters.is_empty() {
            return;
        }
        let waiters = std::mem::take(&mut state.idle_waiters);
        for w in waiters {
            let _ = w.send(());
        }
    }

    fn clear_locked(state: &mut UplinkState, err: Option<String>, name: &str) {
        let close_err: Option<String> = err.or_else(|| {
            if state.closed {
                Some(format!("{}: queue closed", name))
            } else {
                None
            }
        });
        if let Some(e) = &close_err {
            let mut completions: Vec<oneshot::Sender<Result<(), String>>> = Vec::new();
            state.grain.clear_with(|meta: UplinkMeta| {
                if let Some(c) = meta.completion {
                    completions.push(c);
                }
            });
            Self::settle(completions, &Err(e.clone()));
            let active = std::mem::take(&mut state.active_completions);
            Self::settle(active, &Err(e.clone()));
        } else {
            state.grain.clear();
        }
        Self::resolve_idle(state);
    }

    pub fn clear(self: &Rc<Self>) {
        let mut st = self.state.borrow_mut();
        st.closed = true;
        Self::clear_locked(&mut st, None, &self.name.clone());
    }

    fn writer_available(&self) -> bool {
        let w = self.wrapper.borrow();
        w.writer.is_some() || w.connecting.is_some()
    }

    /// JS `write()`: sync enqueue returning bool.
    /// Ok(true) queued/written, Ok(false) no connection yet, Err(Overflow).
    pub fn write(self: &Rc<Self>, data: &[u8], allow_retry: bool) -> Result<bool, UplinkError> {
        self.enqueue(data, allow_retry, None)
    }

    pub async fn write_and_await(
        self: &Rc<Self>,
        data: &[u8],
        allow_retry: bool,
    ) -> Result<bool, UplinkError> {
        let (tx, rx) = oneshot::channel::<Result<(), String>>();
        match self.enqueue(data, allow_retry, Some(tx))? {
            true => {
                // enqueue with completion returns true immediately; await it
                match rx.await {
                    Ok(Ok(())) => Ok(true),
                    Ok(Err(e)) => Err(UplinkError::Other(e)),
                    Err(_) => Err(UplinkError::Other(format!("{}: queue closed", self.name))),
                }
            }
            false => Ok(false),
        }
    }

    fn enqueue(
        self: &Rc<Self>,
        data: &[u8],
        allow_retry: bool,
        completion: Option<oneshot::Sender<Result<(), String>>>,
    ) -> Result<bool, UplinkError> {
        {
            let st = self.state.borrow();
            if st.closed {
                return Ok(false);
            }
        }
        if !self.writer_available() {
            return Ok(false);
        }
        if data.is_empty() {
            if let Some(c) = completion {
                let _ = c.send(Ok(()));
            }
            return Ok(true);
        }
        let overflow_err: Option<String> = {
            let mut st = self.state.borrow_mut();
            let next_bytes = st.grain.byte_count() + data.len();
            let next_items = st.grain.entry_count() + 1;
            if next_bytes > UPLINK_QUEUE_MAX_BYTES || next_items > UPLINK_QUEUE_MAX_ENTRIES {
                st.closed = true;
                Some(format!(
                    "{}: upload queue overflow ({}B/{})",
                    self.name, next_bytes, next_items
                ))
            } else {
                st.grain.collect(
                    data.to_vec(),
                    UplinkMeta {
                        allow_retry,
                        completion,
                    },
                );
                None
            }
        };
        if let Some(msg) = overflow_err {
            {
                let mut st = self.state.borrow_mut();
                Self::clear_locked(&mut st, Some(msg.clone()), &self.name.clone());
            }
            (self.close_connection)(msg.clone());
            return Err(UplinkError::Overflow(msg));
        }
        let should_drain = {
            let mut st = self.state.borrow_mut();
            if !st.draining {
                st.draining = true;
                true
            } else {
                false
            }
        };
        if should_drain {
            let this = self.clone();
            wasm_bindgen_futures::spawn_local(async move {
                this.drain_loop().await;
            });
        }
        Ok(true)
    }

    pub async fn wait_empty(self: &Rc<Self>) {
        let rx = {
            let mut st = self.state.borrow_mut();
            if st.grain.byte_count() == 0 && !st.draining {
                return;
            }
            let (tx, rx) = oneshot::channel::<()>();
            st.idle_waiters.push(tx);
            rx
        };
        let _ = rx.await;
    }

    async fn drain_loop(self: &Rc<Self>) {
        loop {
            // bundle next chunk
            let bundle = {
                let mut st = self.state.borrow_mut();
                st.grain.bundle()
            };
            let Some((bytes, metas)) = bundle else {
                break;
            };
            let allow_retry = metas.iter().all(|m| m.allow_retry);
            let mut completions: Vec<oneshot::Sender<Result<(), String>>> = Vec::new();
            for m in metas {
                if let Some(c) = m.completion {
                    completions.push(c);
                }
            }
            {
                let mut st = self.state.borrow_mut();
                st.active_completions = completions.clone_handles();
            }

            // acquire writer (wait for connection task if needed)
            let mut write_result: Result<(), String> = Ok(());
            let mut writer_taken = false;
            if self.wrapper.borrow().writer.is_none() {
                let connecting = self.wrapper.borrow().connecting_shared();
                if let Some(fut) = connecting {
                    match fut.await {
                        Ok(()) => {}
                        Err(e) => {
                            write_result = Err(e);
                        }
                    }
                }
            }
            if write_result.is_ok() {
                let closed = self.state.borrow().closed;
                if !closed {
                    match self.try_write(&bytes).await {
                        Ok(()) => {}
                        Err(first_err) => {
                            // JS: release writer, retry once if allowed
                            let mut retried = false;
                            if allow_retry && self.retry_connection.is_some() {
                                let retry_fn = self.retry_connection.clone().unwrap();
                                match retry_fn().await {
                                    Ok(()) => {
                                        retried = true;
                                        if !self.state.borrow().closed {
                                            if self.wrapper.borrow().writer.is_none() {
                                                write_result = Err(first_err.clone());
                                            } else {
                                                match self.try_write(&bytes).await {
                                                    Ok(()) => {}
                                                    Err(e2) => {
                                                        write_result = Err(e2);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        write_result = Err(first_err.clone());
                                    }
                                }
                            }
                            if !retried && write_result.is_ok() {
                                write_result = Err(first_err.clone());
                            }
                        }
                    }
                }
            }
            let _ = writer_taken;

            // settle & bookkeeping
            let mut failed: Option<String> = None;
            {
                Self::settle(completions, &write_result);
            }
            if let Err(e) = &write_result {
                failed = Some(e.clone());
            }
            {
                let mut st = self.state.borrow_mut();
                st.active_completions = Vec::new();
            }

            if let Some(err_msg) = failed {
                {
                    let mut st = self.state.borrow_mut();
                    st.draining = false;
                    st.closed = true;
                }
                self.clear_with_error(err_msg.clone());
                worker::console_log!("[{}] write failed: {}", self.name, err_msg);
                (self.close_connection)(err_msg);
                return;
            }
            // loop continues; exiting path handled below when bundle None
        }
        {
            let mut st = self.state.borrow_mut();
            st.draining = false;
            if !st.closed && !st.grain.is_empty() {
                // items arrived during drain teardown: restart
                st.draining = true;
                drop(st);
                let this = self.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    this.drain_loop().await;
                });
                return;
            }
            Self::resolve_idle(&mut st);
        }
    }

    fn clear_with_error(&self, err: String) {
        let mut st = self.state.borrow_mut();
        Self::clear_locked(&mut st, Some(err), &self.name.clone());
    }

    async fn try_write(&self, bytes: &[u8]) -> Result<(), String> {
        use tokio::io::AsyncWriteExt as _;
        // take writer out of wrapper
        let mut writer = {
            let mut w = self.wrapper.borrow_mut();
            w.writer.take()
        };
        let Some(mut writer) = writer.take() else {
            return Err(format!("{}: remote writer unavailable", self.name));
        };
        let result = writer.write_all(bytes).await;
        // put writer back if wrapper has none (another task may have replaced it)
        {
            let mut w = self.wrapper.borrow_mut();
            if w.writer.is_none() {
                w.writer = Some(writer);
            }
        }
        result.map_err(|e| e.to_string())
    }
}

trait CompletionClones {
    fn clone_handles(&self) -> Vec<oneshot::Sender<Result<(), String>>>;
}

impl CompletionClones for Vec<oneshot::Sender<Result<(), String>>> {
    fn clone_handles(&self) -> Vec<oneshot::Sender<Result<(), String>>> {
        // oneshot::Sender is not cloneable; active_completions tracking in JS
        // uses the same completion objects. We approximate by leaving the
        // active list empty (settle happens via the local vec above and via
        // grain.clear() for still-queued items).
        Vec::new()
    }
}
