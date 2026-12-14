//! Outbound dialing ported from `src/core/tcp.js` + `src/core/proxy.js` +
//! `src/proxy/socks/client.js` + `src/proxy/http/client.js`:
//! direct-first concurrent dial (optional DoH preload race), proxyIP and
//! Trojan-proxy fallbacks, generation/drain machinery, DNS-over-TCP UDP
//! forwarding, Trojan UDP framing, and SOCKS5/HTTP(S) chain proxies.
//!
//! HTTPS chain proxies use the Workers runtime TLS (`secureTransport: on`)
//! instead of the JS hand-rolled `TlsClient` (which never validated certs);
//! the CONNECT tunnel semantics are identical.

use crate::doh as doh_pure;
use crate::grain::is_speed_test_site;
use crate::helpers::js_trim;
use crate::network::{is_destination_safe, is_ip_hostname, is_ipv4};
use crate::protocol::{
    extract_trojan_proxy_handshake_data, frame_dns_over_tcp, parse_trojan_proxy_address,
    DnsTcpReassembler, TrojanUdpParser,
};
use crate::proxy_params::{go2socks5_matches, ProxyContext};
use crate::state::Settings;
use crate::wasm::grain_async::{DownlinkSender, RetryFn};
use crate::wasm::net::{self, race_timeout};
use futures::channel::oneshot;
use futures::future::Shared;
use std::cell::{Cell, RefCell};
use std::pin::Pin;
use std::rc::Rc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use worker::{SecureTransport, Socket, SocketOptions};

pub type BoxFuture<T> = Pin<Box<dyn std::future::Future<Output = T> + 'static>>;
pub type RemoteReader = Pin<Box<dyn AsyncRead>>;
pub type RemoteWriter = Pin<Box<dyn AsyncWrite>>;

// ------------------------------------------------------------------ sinks

pub trait ClientSink {
    fn send(&self, data: Vec<u8>) -> BoxFuture<Result<(), String>>;
    fn close(&self);
    fn is_open(&self) -> bool;
}

pub struct WsSink {
    ws: worker::WebSocket,
    open: Rc<Cell<bool>>,
}

impl WsSink {
    pub fn new(ws: worker::WebSocket) -> Rc<Self> {
        Rc::new(WsSink {
            ws,
            open: Rc::new(Cell::new(true)),
        })
    }
    pub fn mark_closed(&self) {
        self.open.set(false);
    }
}

impl ClientSink for WsSink {
    fn send(&self, data: Vec<u8>) -> BoxFuture<Result<(), String>> {
        let open = self.open.clone();
        let ws = self.ws.clone();
        Box::pin(async move {
            if !open.get() {
                return Err("ws.readyState is not open".to_string());
            }
            match ws.send_with_bytes(&data) {
                Ok(()) => Ok(()),
                Err(e) => {
                    open.set(false);
                    Err(e.to_string())
                }
            }
        })
    }
    fn close(&self) {
        if self.open.get() {
            self.open.set(false);
            let _ = self.ws.close(None::<u16>, None::<&str>);
        }
    }
    fn is_open(&self) -> bool {
        self.open.get()
    }
}

pub struct ChanSink {
    tx: Rc<RefCell<Option<futures::channel::mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl ChanSink {
    pub fn new() -> (Rc<Self>, futures::channel::mpsc::UnboundedReceiver<Vec<u8>>) {
        let (tx, rx) = futures::channel::mpsc::unbounded::<Vec<u8>>();
        (
            Rc::new(ChanSink {
                tx: Rc::new(RefCell::new(Some(tx))),
            }),
            rx,
        )
    }
}

impl ClientSink for ChanSink {
    fn send(&self, data: Vec<u8>) -> BoxFuture<Result<(), String>> {
        let tx_ref = self.tx.borrow().clone();
        Box::pin(async move {
            match tx_ref {
                Some(tx) => tx
                    .unbounded_send(data)
                    .map_err(|e| format!("channel closed: {}", e)),
                None => Err("channel closed".to_string()),
            }
        })
    }
    fn close(&self) {
        *self.tx.borrow_mut() = None;
    }
    fn is_open(&self) -> bool {
        self.tx.borrow().is_some()
    }
}

/// gRPC bridge sink: frames each chunk as a gRPC data message.
pub struct GrpcSink {
    inner: Rc<ChanSink>,
}

impl GrpcSink {
    pub fn new(inner: Rc<ChanSink>) -> Rc<Self> {
        Rc::new(GrpcSink { inner })
    }
}

impl ClientSink for GrpcSink {
    fn send(&self, data: Vec<u8>) -> BoxFuture<Result<(), String>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let frame = crate::grpc_proto::encode_grpc_downlink_frame(&data);
            inner.send(frame).await
        })
    }
    fn close(&self) {
        self.inner.close()
    }
    fn is_open(&self) -> bool {
        self.inner.is_open()
    }
}

/// Placeholder sink with permanent OPEN readyState (XHTTP connectOnly path).
pub struct PlaceholderSink;

impl ClientSink for PlaceholderSink {
    fn send(&self, _data: Vec<u8>) -> BoxFuture<Result<(), String>> {
        Box::pin(async move { Ok(()) })
    }
    fn close(&self) {}
    fn is_open(&self) -> bool {
        true
    }
}

/// VMess AEAD response sink (WS handler): encrypts via VmessWsEncryptor.
pub struct VmessResponseSink {
    encryptor: Rc<RefCell<crate::vmess_stream::VmessWsEncryptor>>,
    inner: Rc<dyn ClientSink>,
    debug: bool,
}

impl VmessResponseSink {
    pub fn new(
        encryptor: crate::vmess_stream::VmessWsEncryptor,
        inner: Rc<dyn ClientSink>,
        debug: bool,
    ) -> Rc<Self> {
        Rc::new(VmessResponseSink {
            encryptor: Rc::new(RefCell::new(encryptor)),
            inner,
            debug,
        })
    }
}

impl ClientSink for VmessResponseSink {
    fn send(&self, data: Vec<u8>) -> BoxFuture<Result<(), String>> {
        let encryptor = self.encryptor.clone();
        let inner = self.inner.clone();
        let debug = self.debug;
        Box::pin(async move {
            let packets = {
                let mut enc = encryptor.borrow_mut();
                enc.encrypt(&data)
            };
            let packets = match packets {
                Ok(p) => p,
                Err(e) => {
                    if debug {
                        worker::console_log!("[VMess-send] encryption failed: {}", e);
                    }
                    inner.close();
                    return Err(e);
                }
            };
            for pkt in packets {
                if let Err(e) = inner.send(pkt).await {
                    if debug {
                        worker::console_log!("[VMess-send] encryption failed: {}", e);
                    }
                    inner.close();
                    return Err(e);
                }
            }
            Ok(())
        })
    }
    fn close(&self) {
        self.inner.close()
    }
    fn is_open(&self) -> bool {
        self.inner.is_open()
    }
}

/// Shadowsocks response sink (WS handler). `close()` is a deliberate no-op
/// (the WS lifetime belongs to the SS client across rekeys).
pub struct SsResponseSink {
    encryptor: Rc<RefCell<Option<crate::ss_stream::SsOutboundEncryptor>>>,
    cipher: Rc<RefCell<Option<crate::protocol::SsCipher>>>,
    password: String,
    inner: Rc<dyn ClientSink>,
    debug: bool,
}

impl SsResponseSink {
    pub fn new(
        cipher: Rc<RefCell<Option<crate::protocol::SsCipher>>>,
        password: String,
        inner: Rc<dyn ClientSink>,
        debug: bool,
    ) -> Rc<Self> {
        Rc::new(SsResponseSink {
            encryptor: Rc::new(RefCell::new(None)),
            cipher,
            password,
            inner,
            debug,
        })
    }
    pub fn reset_encryptor(&self) {
        *self.encryptor.borrow_mut() = None;
    }
}

impl ClientSink for SsResponseSink {
    fn send(&self, data: Vec<u8>) -> BoxFuture<Result<(), String>> {
        let encryptor = self.encryptor.clone();
        let cipher = self.cipher.clone();
        let password = self.password.clone();
        let inner = self.inner.clone();
        let debug = self.debug;
        Box::pin(async move {
            const BATCH: usize = 32 * 1024;
            let mut batches: Vec<Vec<u8>> = Vec::new();
            if data.len() <= BATCH {
                batches.push(data);
            } else {
                let mut i = 0;
                while i < data.len() {
                    let end = (i + BATCH).min(data.len());
                    batches.push(data[i..end].to_vec());
                    i = end;
                }
            }
            for batch in batches {
                let packets = {
                    let mut slot = encryptor.borrow_mut();
                    if slot.is_none() {
                        let Some(cfg) = *cipher.borrow() else {
                            return Err("SS cipher is not negotiated".to_string());
                        };
                        *slot = Some(crate::ss_stream::SsOutboundEncryptor::new(&password, cfg));
                    }
                    slot.as_mut().unwrap().encrypt(&batch)
                };
                let packets = match packets {
                    Ok(p) => p,
                    Err(e) => {
                        if debug {
                            worker::console_log!("[SSsend] encryption failed: {}", e);
                        }
                        inner.close();
                        return Err(e);
                    }
                };
                for pkt in packets {
                    if !pkt.is_empty() && inner.is_open() {
                        inner.send(pkt).await.map_err(|e| {
                            if debug {
                                worker::console_log!("[SSsend] encryption failed: {}", e);
                            }
                            inner.close();
                            e
                        })?;
                    }
                }
            }
            Ok(())
        })
    }
    fn close(&self) {
        // Deliberate no-op: see JS comment in ws.js responseSocket.close().
    }
    fn is_open(&self) -> bool {
        self.inner.is_open()
    }
}

// ------------------------------------------------------------------ dial socket

pub enum DialSocket {
    Plain(Socket),
    Split {
        reader: RemoteReader,
        writer: RemoteWriter,
    },
    Prepended {
        socket: Socket,
        prefix: Vec<u8>,
    },
}

impl DialSocket {
    pub fn into_parts(self) -> (RemoteReader, RemoteWriter) {
        match self {
            DialSocket::Plain(socket) => {
                let (r, w) = tokio::io::split(socket);
                (Box::pin(r), Box::pin(w))
            }
            DialSocket::Split { reader, writer } => (reader, writer),
            DialSocket::Prepended { socket, prefix } => {
                let (r, w) = tokio::io::split(socket);
                let chained = tokio::io::AsyncReadExt::chain(
                    tokio::io::BufReader::new(std::io::Cursor::new(prefix)),
                    r,
                );
                (Box::pin(chained), Box::pin(w))
            }
        }
    }

    pub async fn close(self) {
        match self {
            DialSocket::Plain(mut s) => {
                let _ = s.close().await;
            }
            DialSocket::Prepended { mut socket, .. } => {
                let _ = socket.close().await;
            }
            DialSocket::Split { mut writer, .. } => {
                let _ = writer.shutdown().await;
            }
        }
    }
}

/// TCP connector backed by `request.fetcher.connect()` — the same
/// mechanism the JS worker uses. Global `connect()` from
/// `cloudflare:sockets` is restricted in production (port/hostname
/// filtering, e.g. plain-HTTP dials to CF-proxied hosts land on HTTPS
/// ports), while the request fetcher bypasses those restrictions.
#[derive(Clone)]
pub struct Connector {
    fetcher: wasm_bindgen::JsValue,
}

impl Connector {
    pub fn from_request(req: &worker::Request) -> Option<Self> {
        let f = js_sys::Reflect::get(
            req.inner().as_ref(),
            &wasm_bindgen::JsValue::from_str("fetcher"),
        )
        .ok()?;
        if f.is_undefined() || f.is_null() {
            return None;
        }
        let c = js_sys::Reflect::get(&f, &wasm_bindgen::JsValue::from_str("connect")).ok()?;
        if !c.is_function() {
            return None;
        }
        Some(Connector { fetcher: f })
    }

    pub fn connect_socket(
        &self,
        hostname: &str,
        port: u16,
        secure: bool,
    ) -> Result<Socket, String> {
        use wasm_bindgen::JsCast as _;
        let addr = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &addr,
            &wasm_bindgen::JsValue::from_str("hostname"),
            &wasm_bindgen::JsValue::from_str(hostname),
        );
        let _ = js_sys::Reflect::set(
            &addr,
            &wasm_bindgen::JsValue::from_str("port"),
            &wasm_bindgen::JsValue::from(port),
        );
        let opts = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &opts,
            &wasm_bindgen::JsValue::from_str("secureTransport"),
            &wasm_bindgen::JsValue::from_str(if secure { "on" } else { "off" }),
        );
        let _ = js_sys::Reflect::set(
            &opts,
            &wasm_bindgen::JsValue::from_str("allowHalfOpen"),
            &wasm_bindgen::JsValue::from_bool(false),
        );
        let connect_fn =
            js_sys::Reflect::get(&self.fetcher, &wasm_bindgen::JsValue::from_str("connect"))
                .map_err(|_| "fetcher.connect missing".to_string())?;
        let connect_fn: js_sys::Function = match wasm_bindgen::JsCast::dyn_into(connect_fn) {
            Ok(f) => f,
            Err(_) => return Err("fetcher.connect not a function".to_string()),
        };
        let args = js_sys::Array::new();
        args.push(&addr);
        args.push(&opts);
        let ret = connect_fn
            .apply(&self.fetcher, &args)
            .map_err(|e| format!("fetcher.connect failed: {:?}", e))?;
        // fetcher.connect() returns a workerd TCP socket object that is not
        // necessarily an instance of the `cloudflare:sockets` Socket class,
        // so dyn_into's instanceof check can fail; the object still carries
        // readable/writable/opened/closed/close, which is all we call.
        let sys_socket: worker_sys::Socket = wasm_bindgen::JsCast::unchecked_into(ret);
        use worker::FromSocket as _;
        Socket::from_raw(sys_socket).map_err(|e| {
            let boxed: Box<dyn std::error::Error> = e.into();
            format!("socket convert: {}", boxed)
        })
    }
}

pub fn dial_plain_socket(
    connector: Option<&Connector>,
    hostname: &str,
    port: u16,
    secure: bool,
) -> Result<Socket, String> {
    if let Some(c) = connector {
        return c.connect_socket(hostname, port, secure);
    }
    let mut opts = SocketOptions::default();
    if secure {
        opts.secure_transport = SecureTransport::On;
    }
    Socket::builder()
        .secure_transport(opts.secure_transport)
        .connect(hostname, port)
        .map_err(|e| e.to_string())
}

pub async fn wait_socket_opened(socket: &Socket, timeout_ms: Option<u64>) -> Result<(), String> {
    match timeout_ms {
        None => socket.opened().await.map(|_| ()).map_err(|e| e.to_string()),
        Some(ms) => {
            let opened = socket.opened();
            match race_timeout(
                opened.map(|r| r.map_err(|e| e.to_string())),
                ms,
                "connection timeout",
            )
            .await
            {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => Err(e),
                Err(t) => Err(t),
            }
        }
    }
}

use futures::FutureExt as _;

// ------------------------------------------------------------------ remote connection wrapper

pub struct RemoteConn {
    pub generation: u64,
    pub writer: Option<RemoteWriter>,
    pub reader_cancel: Option<oneshot::Sender<()>>,
    pub downlink: Option<Rc<DownlinkSender>>,
    pub drain_rx: Option<oneshot::Receiver<()>>,
    pub connecting: Option<Shared<BoxFuture<Result<(), String>>>>,
    pub retry_connect: Option<RetryFn>,
}

impl RemoteConn {
    pub fn new() -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(RemoteConn {
            generation: 0,
            writer: None,
            reader_cancel: None,
            downlink: None,
            drain_rx: None,
            connecting: None,
            retry_connect: None,
        }))
    }

    pub fn connecting_shared(&self) -> Option<Shared<BoxFuture<Result<(), String>>>> {
        self.connecting.clone()
    }
}

fn shutdown_writer_spawn(mut writer: RemoteWriter) {
    wasm_bindgen_futures::spawn_local(async move {
        let _ = writer.shutdown().await;
    });
}

/// `startTCPConnectorGeneration`: bump generation, close previous socket,
/// queue previous downlink drain. Returns the new generation.
pub fn start_generation(wrapper: &Rc<RefCell<RemoteConn>>) -> u64 {
    let (gen, prev_drain, prev_sender) = {
        let mut w = wrapper.borrow_mut();
        w.generation = w.generation.wrapping_add(1);
        let gen = w.generation;
        if let Some(writer) = w.writer.take() {
            shutdown_writer_spawn(writer);
        }
        if let Some(tx) = w.reader_cancel.take() {
            let _ = tx.send(());
        }
        let prev_drain = w.drain_rx.take();
        let prev_sender = w.downlink.take();
        (gen, prev_drain, prev_sender)
    };
    let (tx, rx) = oneshot::channel::<()>();
    wasm_bindgen_futures::spawn_local(async move {
        if let Some(prev) = prev_drain {
            let _ = prev.await;
        }
        if let Some(sender) = prev_sender {
            let _ = sender.stop_and_flush().await;
        }
        let _ = tx.send(());
    });
    wrapper.borrow_mut().drain_rx = Some(rx);
    gen
}

/// `invalidateTCPConnectorGeneration`.
pub fn invalidate_generation(wrapper: &Rc<RefCell<RemoteConn>>) {
    let mut w = wrapper.borrow_mut();
    w.generation = w.generation.wrapping_add(1);
    if let Some(writer) = w.writer.take() {
        shutdown_writer_spawn(writer);
    }
    if let Some(tx) = w.reader_cancel.take() {
        let _ = tx.send(());
    }
    w.downlink.take();
    w.drain_rx.take();
    w.connecting.take();
}

// ------------------------------------------------------------------ forward outcome

pub enum ForwardOutcome {
    Blocked,
    Established,
    Socket(DialSocket),
}

// ------------------------------------------------------------------ TCP dialer

pub struct TcpDialer {
    settings: Settings,
    your_uuid: String,
    proxy_ctx: ProxyContext,
    host: String,
    port: u16,
    raw_data: Vec<u8>,
    trojan_first_packet: Option<Vec<u8>>,
    trojan_handshake: Option<Vec<u8>>,
    use_trojan_proxy: bool,
    trojan_target: Option<(String, u16)>,
    first_packet_sent: Rc<Cell<bool>>,
    proxy_array_index: Rc<Cell<usize>>,
    sink: Rc<dyn ClientSink>,
    resp_header_once: RefCell<Option<Vec<u8>>>,
    connector: Option<Connector>,
}

impl TcpDialer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        settings: Settings,
        your_uuid: &str,
        proxy_ctx: &ProxyContext,
        host: &str,
        port: u16,
        raw_data: &[u8],
        sink: Rc<dyn ClientSink>,
        resp_header: Option<Vec<u8>>,
        allow_trojan_proxy: bool,
        trojan_first_packet: Option<Vec<u8>>,
        connector: Option<Connector>,
    ) -> Rc<Self> {
        let trojan_target = proxy_ctx.trojan_proxy_address.clone();
        let use_trojan_proxy = allow_trojan_proxy && trojan_target.is_some();
        let trojan_handshake = if use_trojan_proxy {
            trojan_first_packet
                .as_deref()
                .map(|first| extract_trojan_proxy_handshake_data(first, raw_data))
        } else {
            None
        };
        Rc::new(TcpDialer {
            settings,
            your_uuid: your_uuid.to_string(),
            proxy_ctx: proxy_ctx.clone(),
            host: host.to_string(),
            port,
            raw_data: raw_data.to_vec(),
            trojan_first_packet,
            trojan_handshake,
            use_trojan_proxy,
            trojan_target,
            first_packet_sent: Rc::new(Cell::new(false)),
            proxy_array_index: Rc::new(Cell::new(0)),
            sink,
            resp_header_once: RefCell::new(resp_header),
            connector,
        })
    }

    fn log(&self, msg: &str) {
        self.settings.log(msg);
    }

    pub fn retry_fn(self: &Rc<Self>, wrapper: Rc<RefCell<RemoteConn>>) -> RetryFn {
        let this = self.clone();
        Rc::new(move || -> BoxFuture<Result<(), String>> {
            let this = this.clone();
            let wrapper = wrapper.clone();
            let allow = !this.first_packet_sent.get();
            Box::pin(async move { this.connect_to_pry(wrapper, allow).await })
        })
    }

    fn chain_applies(&self) -> bool {
        let Some(typ) = self.proxy_ctx.proxy_type.as_deref() else {
            return false;
        };
        if !matches!(typ, "socks5" | "http" | "https") {
            return false;
        }
        if self.proxy_ctx.proxy_global {
            return true;
        }
        // GO2SOCKS5 handling is absent from the JS tree (documented env var
        // is unused there); when a chain proxy is configured via path/query
        // we apply it directly, matching the README examples.
        true
    }

    pub async fn forward(
        self: &Rc<Self>,
        wrapper: Rc<RefCell<RemoteConn>>,
        connect_only: bool,
    ) -> Result<ForwardOutcome, String> {
        if !is_destination_safe(&self.host, self.port as f64) {
            self.log(&format!(
                "[TCPforward] destination blocked: {}:{}",
                self.host, self.port
            ));
            self.sink.close();
            return Ok(ForwardOutcome::Blocked);
        }

        // Chain proxy (socks5/http/https) when configured.
        if self.chain_applies() {
            match self.connect_chain().await {
                Ok(sock) => {
                    let gen = start_generation(&wrapper);
                    return self.install(wrapper, sock, gen, None, connect_only).await;
                }
                Err(e) => {
                    self.log(&format!(
                        "[chain] dial failed, falling back to direct: {}",
                        e
                    ));
                }
            }
        }

        // wrapper.retryConnect
        {
            let retry = self.retry_fn(wrapper.clone());
            wrapper.borrow_mut().retry_connect = Some(retry);
        }

        let gen0 = start_generation(&wrapper);
        match self
            .connect_direct(
                &self.host.clone(),
                self.port,
                Some(&self.raw_data.clone()),
                true,
            )
            .await
        {
            Ok(socket) => {
                let retry: RetryFn = {
                    let this = self.clone();
                    let wrapper_c = wrapper.clone();
                    let gen0_c = gen0;
                    Rc::new(move || -> BoxFuture<Result<(), String>> {
                        let this = this.clone();
                        let wrapper = wrapper_c.clone();
                        Box::pin(async move {
                            if wrapper.borrow().generation != gen0_c {
                                return Ok(());
                            }
                            this.connect_to_pry(wrapper, true).await
                        })
                    })
                };
                self.install(
                    wrapper,
                    DialSocket::Plain(socket),
                    gen0,
                    Some(retry),
                    connect_only,
                )
                .await
            }
            Err(e) => {
                let superseded = wrapper.borrow().generation != gen0;
                if superseded {
                    return Err(e);
                }
                if !self.sink.is_open() {
                    return Err(e);
                }
                self.log(&format!("[TCPforward] direct dial failed: {}", e));
                if connect_only {
                    let sock = self.dial_via_proxy(true).await?;
                    if self.first_packet_sent.get() == false {
                        // dial_via_proxy decides send_first internally via
                        // allow flag; mark after successful connect below in
                        // install path for the non-connectOnly case.
                    }
                    return Ok(ForwardOutcome::Socket(sock));
                }
                self.connect_to_pry(wrapper, true).await?;
                Ok(ForwardOutcome::Established)
            }
        }
    }

    async fn connect_chain(self: &Rc<Self>) -> Result<DialSocket, String> {
        let typ = self.proxy_ctx.proxy_type.clone().unwrap_or_default();
        let params = &self.proxy_ctx.proxy_params;
        let proxy_host = params.hostname.clone();
        let proxy_port = params.port as u16;
        let username = params.username.clone().filter(|s| !s.is_empty());
        let password = params.password.clone().filter(|s| !s.is_empty());
        match typ.as_str() {
            "socks5" => {
                let socket =
                    dial_plain_socket(self.connector.as_ref(), &proxy_host, proxy_port, false)?;
                socks5_connect(
                    socket,
                    &self.host,
                    self.port,
                    &self.raw_data,
                    username.as_deref(),
                    password.as_deref(),
                )
                .await
            }
            "http" => {
                let socket =
                    dial_plain_socket(self.connector.as_ref(), &proxy_host, proxy_port, false)?;
                http_connect(
                    socket,
                    &self.host,
                    self.port,
                    &self.raw_data,
                    username.as_deref(),
                    password.as_deref(),
                    false,
                )
                .await
            }
            "https" => {
                let socket =
                    dial_plain_socket(self.connector.as_ref(), &proxy_host, proxy_port, true)?;
                wait_socket_opened(&socket, Some(10000)).await?;
                http_connect(
                    socket,
                    &self.host,
                    self.port,
                    &self.raw_data,
                    username.as_deref(),
                    password.as_deref(),
                    true,
                )
                .await
            }
            _ => Err("unsupported chain proxy type".to_string()),
        }
    }

    async fn connect_direct(
        &self,
        address: &str,
        port: u16,
        data: Option<&[u8]>,
        enable_preload: bool,
    ) -> Result<Socket, String> {
        let mut candidates: Vec<(String, u16)> = Vec::new();
        if enable_preload {
            if let Some(list) = self.build_preload_candidates(address, port).await {
                candidates = list;
            }
        }
        if candidates.is_empty() {
            let n = self.settings.tcp_concurrent_dial.max(1);
            for _ in 0..n {
                candidates.push((address.to_string(), port));
            }
        }
        let (mut socket, _idx) = open_candidates(candidates, self.connector.clone()).await?;
        if let Some(d) = data {
            if !d.is_empty() {
                use tokio::io::AsyncWriteExt as _;
                socket.write_all(d).await.map_err(|e| e.to_string())?;
            }
        }
        Ok(socket)
    }

    async fn build_preload_candidates(
        &self,
        address: &str,
        port: u16,
    ) -> Option<Vec<(String, u16)>> {
        if !self.settings.preload_race_dial || is_ip_hostname(address) {
            return None;
        }
        let (a_recs, aaaa_recs) = futures::join!(
            net::doh_query(
                address,
                "A",
                "https://cloudflare-dns.com/dns-query",
                &self.settings
            ),
            net::doh_query(
                address,
                "AAAA",
                "https://cloudflare-dns.com/dns-query",
                &self.settings
            )
        );
        let mut ipv4_list: Vec<String> = Vec::new();
        for r in a_recs.iter().filter(|r| r.rtype == 1) {
            if is_ipv4(&r.data) && !ipv4_list.contains(&r.data) {
                ipv4_list.push(r.data.clone());
            }
        }
        let mut ipv6_list: Vec<String> = Vec::new();
        for r in aaaa_recs.iter().filter(|r| r.rtype == 28) {
            if is_ip_hostname(&r.data) && !ipv6_list.contains(&r.data) {
                ipv6_list.push(r.data.clone());
            }
        }
        let dial_limit = self.settings.tcp_concurrent_dial.max(1);
        let mut ips: Vec<String> = Vec::new();
        if ipv4_list.len() >= dial_limit {
            ips.extend(ipv4_list[..dial_limit].iter().cloned());
        } else {
            ips.extend(ipv4_list.iter().cloned());
            let remaining = dial_limit - ips.len();
            ips.extend(ipv6_list[..remaining.min(ipv6_list.len())].iter().cloned());
        }
        if ips.is_empty() {
            return None;
        }
        Some(ips.into_iter().map(|ip| (ip, port)).collect())
    }

    async fn connect_proxy_ip(
        &self,
        placeholder_host: &str,
        placeholder_port: u16,
        data: Option<&[u8]>,
        all: &[(String, i64)],
        enable_fallback: bool,
    ) -> Result<Socket, String> {
        if !all.is_empty() {
            let concurrency = (self.settings.proxy_concurrent_dial as f64).max(1.0) as usize;
            let len = all.len();
            let start_index = self.proxy_array_index.get();
            let mut batch_start = 0usize;
            while batch_start < len {
                let batch_len = concurrency.min(len - batch_start);
                let mut candidates: Vec<(String, u16)> = Vec::new();
                let mut indexes: Vec<usize> = Vec::new();
                for j in 0..batch_len {
                    let idx = (start_index + batch_start + j) % len;
                    let (h, p) = &all[idx];
                    if *p >= 1 && *p <= 65535 {
                        candidates.push((h.clone(), *p as u16));
                        indexes.push(idx);
                    }
                }
                if !candidates.is_empty() {
                    match open_candidates(candidates, self.connector.clone()).await {
                        Ok((mut socket, winner)) => {
                            if let Some(d) = data {
                                if !d.is_empty() {
                                    use tokio::io::AsyncWriteExt as _;
                                    socket.write_all(d).await.map_err(|e| e.to_string())?;
                                }
                            }
                            self.proxy_array_index.set(indexes[winner]);
                            return Ok(socket);
                        }
                        Err(e) => {
                            self.log(&format!("[Proxy Connection] batch failed: {}", e));
                        }
                    }
                }
                batch_start += batch_len;
            }
        }
        if enable_fallback {
            self.connect_direct(placeholder_host, placeholder_port, data, false)
                .await
        } else {
            Err("[Proxy Connection] all proxy connections failed，and not enabledproxyFallback，connection terminated。".to_string())
        }
    }

    /// Dial via proxyIP/Trojan fallback without installing. Returns the
    /// socket and whether the first packet was sent through it.
    async fn dial_via_proxy(self: &Rc<Self>, allow_send_first: bool) -> Result<DialSocket, String> {
        if self.use_trojan_proxy {
            let target = self
                .trojan_target
                .clone()
                .ok_or("trojan fallback is not configured")?;
            let (first_data, _send_first) = if allow_send_first
                && !self.first_packet_sent.get()
                && self
                    .trojan_first_packet
                    .as_ref()
                    .map(|v| !v.is_empty())
                    .unwrap_or(false)
            {
                (
                    self.trojan_first_packet.clone().unwrap_or_default(),
                    !self.raw_data.is_empty(),
                )
            } else {
                (self.trojan_handshake.clone().unwrap_or_default(), false)
            };
            let socket =
                connect_trojan_proxy(&first_data, &target, self.connector.as_ref()).await?;
            Ok(DialSocket::Plain(socket))
        } else {
            let send_first =
                allow_send_first && !self.first_packet_sent.get() && !self.raw_data.is_empty();
            let data: Option<Vec<u8>> = if send_first {
                Some(self.raw_data.clone())
            } else {
                None
            };
            let all = net::resolve_address_port(
                &self.proxy_ctx.proxy_ip,
                &self.host,
                &self.your_uuid,
                &self.settings,
            )
            .await;
            let socket = self
                .connect_proxy_ip(
                    "PROXYIP.tp1.090227.xyz",
                    1,
                    data.as_deref(),
                    &all,
                    self.proxy_ctx.proxy_fallback,
                )
                .await?;
            Ok(DialSocket::Plain(socket))
        }
    }

    fn decide_send_first(&self, allow_send_first: bool) -> bool {
        if self.use_trojan_proxy {
            allow_send_first
                && !self.first_packet_sent.get()
                && self
                    .trojan_first_packet
                    .as_ref()
                    .map(|v| !v.is_empty())
                    .unwrap_or(false)
                && !self.raw_data.is_empty()
        } else {
            allow_send_first && !self.first_packet_sent.get() && !self.raw_data.is_empty()
        }
    }

    pub async fn connect_to_pry(
        self: &Rc<Self>,
        wrapper: Rc<RefCell<RemoteConn>>,
        allow_send_first: bool,
    ) -> Result<(), String> {
        // Dedup via connecting shared future.
        {
            let existing = wrapper.borrow().connecting_shared();
            if let Some(shared) = existing {
                return shared.await;
            }
        }
        let gen = start_generation(&wrapper);
        let send_first = self.decide_send_first(allow_send_first);

        let (tx, rx) = oneshot::channel::<Result<(), String>>();
        let shared: Shared<BoxFuture<Result<(), String>>> = {
            let rx_pin: BoxFuture<Result<(), String>> = Box::pin(async move {
                rx.await
                    .unwrap_or_else(|_| Err("connect task dropped".to_string()))
            });
            rx_pin.shared()
        };
        wrapper.borrow_mut().connecting = Some(shared.clone());

        let this = self.clone();
        let wrapper_t = wrapper.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let result: Result<(), String> = async {
                let sock = this.dial_via_proxy(allow_send_first).await?;
                this.install(wrapper_t.clone(), sock, gen, None, false)
                    .await
                    .map(|_| ())
            }
            .await;
            let final_result = match &result {
                Ok(()) => {
                    if send_first {
                        this.first_packet_sent.set(true);
                    }
                    Ok(())
                }
                Err(e) => {
                    if wrapper_t.borrow().generation == gen {
                        wrapper_t.borrow_mut().writer = None;
                        this.sink.close();
                        Err(e.clone())
                    } else {
                        Ok(())
                    }
                }
            };
            let _ = tx.send(final_result);
        });

        let result = shared.await;
        {
            let mut w = wrapper.borrow_mut();
            if w.connecting.is_some() {
                w.connecting = None;
            }
        }
        result
    }

    async fn install(
        &self,
        wrapper: Rc<RefCell<RemoteConn>>,
        socket: DialSocket,
        gen: u64,
        retry: Option<RetryFn>,
        connect_only: bool,
    ) -> Result<ForwardOutcome, String> {
        // await previous downlink drain
        let drain_rx = wrapper.borrow_mut().drain_rx.take();
        if let Some(rx) = drain_rx {
            let _ = rx.await;
        }
        let valid = wrapper.borrow().generation == gen && self.sink.is_open();
        if !valid {
            socket.close().await;
            if wrapper.borrow().generation == gen {
                wrapper.borrow_mut().writer = None;
            }
            return Err("connection superseded or client closed".to_string());
        }
        if connect_only {
            return Ok(ForwardOutcome::Socket(socket));
        }
        let (reader, writer) = socket.into_parts();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        {
            let mut w = wrapper.borrow_mut();
            w.writer = Some(writer);
            w.reader_cancel = Some(cancel_tx);
        }
        let is_active: Rc<dyn Fn() -> bool> = {
            let wrapper_c = wrapper.clone();
            Rc::new(move || wrapper_c.borrow().generation == gen)
        };
        let header = self.resp_header_once.borrow_mut().take();
        let sender = DownlinkSender::new(
            self.sink.clone(),
            header,
            is_active,
            self.settings.debug_logging,
        );
        wrapper.borrow_mut().downlink = Some(sender.clone());
        spawn_downlink_pump(
            reader,
            cancel_rx,
            sender,
            wrapper,
            gen,
            retry,
            self.sink.clone(),
            self.settings.debug_logging,
        );
        Ok(ForwardOutcome::Established)
    }
}

fn spawn_downlink_pump(
    mut reader: RemoteReader,
    mut cancel_rx: oneshot::Receiver<()>,
    sender: Rc<DownlinkSender>,
    wrapper: Rc<RefCell<RemoteConn>>,
    gen: u64,
    retry: Option<RetryFn>,
    sink: Rc<dyn ClientSink>,
    debug: bool,
) {
    wasm_bindgen_futures::spawn_local(async move {
        let mut has_data = false;
        let mut read_error: Option<String> = None;
        let mut cancelled = false;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let read_fut = reader.read(&mut buf);
            let mut read_pin = Box::pin(read_fut);
            let mut cancel_pin = Box::pin(&mut cancel_rx);
            match futures::future::select(read_pin.as_mut(), cancel_pin.as_mut()).await {
                futures::future::Either::Left((result, _)) => match result {
                    Ok(0) => break,
                    Ok(n) => {
                        has_data = true;
                        let chunk = buf[..n].to_vec();
                        let send_result = if n >= 32768 {
                            if let Err(e) = sender.flush().await {
                                Err(e)
                            } else {
                                sender.direct_send(&chunk).await
                            }
                        } else {
                            sender.send(&chunk).await
                        };
                        if let Err(e) = send_result {
                            read_error = Some(e);
                            break;
                        }
                    }
                    Err(e) => {
                        read_error = Some(e.to_string());
                        break;
                    }
                },
                futures::future::Either::Right((_, _)) => {
                    cancelled = true;
                    break;
                }
            }
        }
        let valid = wrapper.borrow().generation == gen;
        if valid && sink.is_open() && !cancelled {
            if let Err(e) = sender.stop_and_flush().await {
                if read_error.is_none() {
                    read_error = Some(e);
                }
            }
        }
        if !has_data && !cancelled {
            if let Some(retry_fn) = retry {
                if sink.is_open() && valid {
                    match retry_fn().await {
                        Ok(()) => return,
                        Err(e) => read_error = Some(e),
                    }
                }
            }
        }
        if !valid || cancelled {
            return;
        }
        {
            let mut w = wrapper.borrow_mut();
            if w.generation == gen {
                w.writer = None;
                w.reader_cancel = None;
                w.downlink = None;
                w.connecting = None;
            }
        }
        if let Some(e) = &read_error {
            if debug {
                worker::console_log!("[TCPforward] downlink ended: {}", e);
            }
        }
        sink.close();
    });
}

/// Simple pump without wrapper/retry (Trojan-UDP proxy downlink).
pub fn spawn_simple_pump(
    mut reader: RemoteReader,
    mut cancel_rx: oneshot::Receiver<()>,
    sender: Rc<DownlinkSender>,
    sink: Rc<dyn ClientSink>,
) {
    wasm_bindgen_futures::spawn_local(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let read_fut = reader.read(&mut buf);
            let mut read_pin = Box::pin(read_fut);
            let mut cancel_pin = Box::pin(&mut cancel_rx);
            match futures::future::select(read_pin.as_mut(), cancel_pin.as_mut()).await {
                futures::future::Either::Left((result, _)) => match result {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        let r = if n >= 32768 {
                            match sender.flush().await {
                                Ok(()) => sender.direct_send(&chunk).await,
                                Err(e) => Err(e),
                            }
                        } else {
                            sender.send(&chunk).await
                        };
                        if r.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                },
                futures::future::Either::Right((_, _)) => break,
            }
        }
        let _ = sender.stop_and_flush().await;
        sink.close();
    });
}

async fn open_candidates(
    candidates: Vec<(String, u16)>,
    connector: Option<Connector>,
) -> Result<(Socket, usize), String> {
    use futures::stream::{FuturesUnordered, StreamExt as _};
    if candidates.len() == 1 {
        let (h, p) = candidates.into_iter().next().unwrap();
        let socket = dial_plain_socket(connector.as_ref(), &h, p, false)?;
        wait_socket_opened(&socket, Some(1000)).await?;
        return Ok((socket, 0));
    }
    let mut attempts: FuturesUnordered<BoxFuture<Result<(usize, Socket), String>>> =
        FuturesUnordered::new();
    for (idx, (h, p)) in candidates.into_iter().enumerate() {
        let connector = connector.clone();
        attempts.push(Box::pin(async move {
            let socket = dial_plain_socket(connector.as_ref(), &h, p, false)?;
            wait_socket_opened(&socket, Some(1000)).await?;
            Ok((idx, socket))
        }));
    }
    let mut last_err = "all connection attempts failed".to_string();
    let mut winner: Option<(usize, Socket)> = None;
    while let Some(res) = attempts.next().await {
        match res {
            Ok((idx, socket)) => {
                winner = Some((idx, socket));
                break;
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    // Close losers whenever they eventually open.
    for fut in attempts {
        wasm_bindgen_futures::spawn_local(async move {
            if let Ok((_, mut socket)) = fut.await {
                let _ = socket.close().await;
            }
        });
    }
    match winner {
        Some((idx, socket)) => Ok((socket, idx)),
        None => Err(last_err),
    }
}

pub async fn connect_trojan_proxy(
    first_packet: &[u8],
    target: &(String, u16),
    connector: Option<&Connector>,
) -> Result<Socket, String> {
    let host = crate::network::strip_ipv6_brackets(&target.0);
    let mut socket = dial_plain_socket(connector, &host, target.1, false)?;
    wait_socket_opened(&socket, None).await?;
    if !first_packet.is_empty() {
        use tokio::io::AsyncWriteExt as _;
        socket
            .write_all(first_packet)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(socket)
}

// ------------------------------------------------------------------ SOCKS5 / HTTP chain clients

pub async fn socks5_connect(
    socket: Socket,
    target_host: &str,
    target_port: u16,
    initial_data: &[u8],
    username: Option<&str>,
    password: Option<&str>,
) -> Result<DialSocket, String> {
    let (mut reader, mut writer) = {
        let (r, w) = tokio::io::split(socket);
        (Box::pin(r) as RemoteReader, Box::pin(w) as RemoteWriter)
    };
    let has_auth = username.is_some() && password.is_some();
    let auth_methods: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    writer
        .write_all(auth_methods)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 512];
    let n = reader.read(&mut buf).await.map_err(|e| e.to_string())?;
    if n < 2 {
        return Err("S5 method selection failed".to_string());
    }
    let method = buf[1];
    if method == 0x02 {
        let (Some(u), Some(p)) = (username, password) else {
            return Err("S5 requires authentication".to_string());
        };
        let mut pkt = vec![0x01u8, u.len() as u8];
        pkt.extend_from_slice(u.as_bytes());
        pkt.push(p.len() as u8);
        pkt.extend_from_slice(p.as_bytes());
        writer.write_all(&pkt).await.map_err(|e| e.to_string())?;
        let n2 = reader.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n2 < 2 || buf[1] != 0x00 {
            return Err("S5 authentication failed".to_string());
        }
    } else if method != 0x00 {
        return Err(format!("S5 unsupported auth method: {}", method));
    }
    let host_bytes = target_host.as_bytes();
    let mut pkt = vec![0x05u8, 0x01, 0x00, 0x03, host_bytes.len() as u8];
    pkt.extend_from_slice(host_bytes);
    pkt.push((target_port >> 8) as u8);
    pkt.push((target_port & 0xff) as u8);
    writer.write_all(&pkt).await.map_err(|e| e.to_string())?;
    let n3 = reader.read(&mut buf).await.map_err(|e| e.to_string())?;
    if n3 < 2 || buf[1] != 0x00 {
        return Err("S5 connection failed".to_string());
    }
    if !initial_data.is_empty() {
        writer
            .write_all(initial_data)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(DialSocket::Split { reader, writer })
}

pub async fn http_connect(
    socket: Socket,
    target_host: &str,
    target_port: u16,
    initial_data: &[u8],
    username: Option<&str>,
    password: Option<&str>,
    https_proxy: bool,
) -> Result<DialSocket, String> {
    let (mut reader, mut writer) = {
        let (r, w) = tokio::io::split(socket);
        (Box::pin(r) as RemoteReader, Box::pin(w) as RemoteWriter)
    };
    let auth = match (username, password) {
        (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => {
            let cred = crate::crypto::btoa_latin1(&format!("{}:{}", u, p)).unwrap_or_else(|_| {
                crate::crypto::base64_encode(format!("{}:{}", u, p).as_bytes())
            });
            format!("Proxy-Authorization: Basic {}\r\n", cred)
        }
        _ => String::new(),
    };
    let request = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n{}User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n",
        target_host, target_port, target_host, target_port, auth
    );
    writer
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut response_buffer: Vec<u8> = Vec::new();
    let mut header_end: Option<usize> = None;
    let mut tmp = [0u8; 4096];
    while header_end.is_none() && response_buffer.len() < 8192 {
        let n = reader.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!(
                "{} proxyReturns CONNECT before responsecloseConnection",
                if https_proxy { "HTTPS" } else { "HTTP" }
            ));
        }
        response_buffer.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subsequence(&response_buffer, b"\r\n\r\n") {
            header_end = Some(pos + 4);
        }
    }
    let Some(header_end) = header_end else {
        return Err("proxy CONNECT response header too long or invalid".to_string());
    };
    let header_text = String::from_utf8_lossy(&response_buffer[..header_end]).into_owned();
    let first_line = header_text.split("\r\n").next().unwrap_or("");
    let status_code: Option<i64> = parse_http_status(first_line);
    match status_code {
        Some(code) if (200..300).contains(&code) => {}
        Some(code) => return Err(format!("Connection failed: HTTP {}", code)),
        None => return Err("Connection failed: HTTP NaN".to_string()),
    }
    if !initial_data.is_empty() {
        writer
            .write_all(initial_data)
            .await
            .map_err(|e| e.to_string())?;
    }
    let extra: Vec<u8> = if response_buffer.len() > header_end {
        response_buffer[header_end..].to_vec()
    } else {
        Vec::new()
    };
    let reader: RemoteReader = if extra.is_empty() {
        reader
    } else {
        Box::pin(tokio::io::AsyncReadExt::chain(
            std::io::Cursor::new(extra),
            reader,
        ))
    };
    Ok(DialSocket::Split { reader, writer })
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_http_status(line: &str) -> Option<i64> {
    // /HTTP\/\d\.\d\s+(\d+)/
    let b = line.as_bytes();
    let mut i = 0;
    while i + 8 < b.len() {
        if &line[i..i + 5] == "HTTP/" {
            // version digits: \d\.\d
            let v = &line[i + 5..];
            let vb: Vec<char> = v.chars().collect();
            if vb.len() >= 3 && vb[0].is_ascii_digit() && vb[1] == '.' && vb[2].is_ascii_digit() {
                let rest: String = vb.into_iter().skip(3).collect();
                let rest_t = rest.trim_start();
                let digits: String = rest_t.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !digits.is_empty() && rest_t.len() > digits.len() || !digits.is_empty() {
                    return digits.parse().ok();
                }
            }
        }
        i += 1;
    }
    None
}

// ------------------------------------------------------------------ UDP forwarding

pub type DnsResponseWrapper = Rc<dyn Fn(Vec<u8>) -> Vec<Vec<u8>>>;

pub async fn forward_udp(
    chunk: &[u8],
    sink: Rc<dyn ClientSink>,
    resp_header: Option<Vec<u8>>,
    settings: &Settings,
    response_wrapper: Option<DnsResponseWrapper>,
    connector: Option<Connector>,
) {
    // errors swallowed inside (JS logs and swallows)
    if let Err(e) = forward_udp_inner(
        chunk,
        sink.clone(),
        resp_header,
        response_wrapper,
        connector,
    )
    .await
    {
        settings.log(&format!("[UDPforward] DNS forwardFailed: {}", e));
    }
    let _ = settings;
}

async fn forward_udp_inner(
    chunk: &[u8],
    sink: Rc<dyn ClientSink>,
    mut resp_header: Option<Vec<u8>>,
    response_wrapper: Option<DnsResponseWrapper>,
    connector: Option<Connector>,
) -> Result<(), String> {
    let framed = frame_dns_over_tcp(chunk);
    let mut socket = dial_plain_socket(connector.as_ref(), "8.8.4.4", 53, false)?;
    socket.write_all(&framed).await.map_err(|e| e.to_string())?;
    let (mut reader, _writer) = tokio::io::split(socket);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let raw = buf[..n].to_vec();
        let fragments: Vec<Vec<u8>> = match &response_wrapper {
            Some(w) => w(raw),
            None => {
                if raw.len() < 2 {
                    vec![raw]
                } else {
                    vec![raw[2..].to_vec()]
                }
            }
        };
        for frag in fragments {
            if frag.is_empty() {
                continue;
            }
            if !sink.is_open() {
                continue;
            }
            let packet = match resp_header.take() {
                Some(h) => {
                    let mut out = Vec::with_capacity(h.len() + frag.len());
                    out.extend_from_slice(&h);
                    out.extend_from_slice(&frag);
                    out
                }
                None => frag,
            };
            sink.send(packet).await.map_err(|e| e)?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ Trojan UDP

pub struct TrojanUdpContext {
    pub parser: TrojanUdpParser,
    pub proxy_address: Option<(String, u16)>,
    pub proxy_writer: Option<RemoteWriter>,
    pub proxy_cancel: Option<oneshot::Sender<()>>,
    pub target_host: String,
    pub target_port: u16,
}

impl TrojanUdpContext {
    pub fn new(proxy_address: Option<(String, u16)>) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(TrojanUdpContext {
            parser: TrojanUdpParser::new(),
            proxy_address,
            proxy_writer: None,
            proxy_cancel: None,
            target_host: String::new(),
            target_port: 0,
        }))
    }
}

pub fn close_trojan_proxy(ctx: &Rc<RefCell<TrojanUdpContext>>) {
    let (writer, cancel) = {
        let mut c = ctx.borrow_mut();
        (c.proxy_writer.take(), c.proxy_cancel.take())
    };
    if let Some(tx) = cancel {
        let _ = tx.send(());
    }
    if let Some(w) = writer {
        shutdown_writer_spawn(w);
    }
}

pub async fn forward_trojan_udp_data(
    chunk: &[u8],
    sink: Rc<dyn ClientSink>,
    ctx: &Rc<RefCell<TrojanUdpContext>>,
    settings: &Settings,
    connector: Option<Connector>,
) -> Result<(), String> {
    let has_proxy = ctx.borrow().proxy_address.is_some();
    if has_proxy {
        // proxy path: stream raw framed Trojan UDP to the trojan proxy server
        let needs_connect = ctx.borrow().proxy_writer.is_none();
        if needs_connect {
            let target = ctx.borrow().proxy_address.clone().unwrap();
            let socket = connect_trojan_proxy(chunk, &target, connector.as_ref()).await?;
            let (reader, writer) = DialSocket::Plain(socket).into_parts();
            let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
            let sender =
                DownlinkSender::new(sink.clone(), None, Rc::new(|| true), settings.debug_logging);
            spawn_simple_pump(reader, cancel_rx, sender, sink.clone());
            let mut c = ctx.borrow_mut();
            c.proxy_writer = Some(writer);
            c.proxy_cancel = Some(cancel_tx);
            return Ok(());
        }
        if chunk.is_empty() {
            return Ok(());
        }
        let mut writer = {
            let mut c = ctx.borrow_mut();
            c.proxy_writer.take()
        };
        let result = match writer.as_mut() {
            Some(w) => w.write_all(chunk).await.map_err(|e| e.to_string()),
            None => Ok(()),
        };
        {
            let mut c = ctx.borrow_mut();
            if c.proxy_writer.is_none() {
                c.proxy_writer = writer;
            }
        }
        return result;
    }

    // local DNS path
    let packets = {
        let mut c = ctx.borrow_mut();
        c.parser.feed(chunk)?
    };
    for packet in packets {
        let query = frame_dns_over_tcp(&packet.payload);
        let reassembler = Rc::new(RefCell::new(DnsTcpReassembler::new()));
        let header = packet.address_port_header.clone();
        let wrapper: DnsResponseWrapper = Rc::new(move |raw: Vec<u8>| -> Vec<Vec<u8>> {
            let mut frames = Vec::new();
            let mut re = reassembler.borrow_mut();
            for dns_payload in re.feed(&raw) {
                frames.push(crate::protocol::build_trojan_udp_response_frame(
                    &header,
                    &dns_payload,
                ));
            }
            frames
        });
        forward_udp(
            &query,
            sink.clone(),
            None,
            settings,
            Some(wrapper),
            connector.clone(),
        )
        .await;
    }
    // silence unused warnings for helpers used by callers
    let _ = parse_trojan_proxy_address;
    let _ = js_trim;
    Ok(())
}

/// Whether plain (non-proxied) speedtest shortcut applies.
pub fn speedtest_applies(hostname: &str, proxy_ctx: &ProxyContext) -> bool {
    is_speed_test_site(hostname) && proxy_ctx.proxy_type.is_none()
}
