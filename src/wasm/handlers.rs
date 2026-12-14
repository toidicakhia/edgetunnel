//! Transport handlers ported from `src/handlers/{ws,xhttp,grpc}.js`.

use crate::config::get_xhttp_padding_identifiers;
use crate::grain::{build_local_204_response, build_ws_local_204_response, is_speed_test_site};
use crate::grpc_proto::GrpcUplinkReassembler;
use crate::helpers::js_trim;
use crate::protocol::{
    get_trojan_password_hashes, match_trojan_password, parse_ss_address, parse_trojan_request,
    parse_vless_request, uuid_bytes_match, SsCipher,
};
use crate::proxy_params::ProxyContext;
use crate::ss_stream::{ss_encryption_failed_close_worthy, SsInboundDecryptor};
use crate::state::Settings;
use crate::vmess::{decode_auth_id, get_cmd_key, parse_vmess_request};
use crate::vmess_stream::{VmessWsDecryptor, VmessWsEncryptor};
use crate::wasm::dial::{
    close_trojan_proxy, forward_trojan_udp_data, forward_udp, invalidate_generation, ChanSink,
    ClientSink, Connector, DialSocket, GrpcSink, RemoteConn, SsResponseSink, TcpDialer,
    TrojanUdpContext, VmessResponseSink, WsSink,
};
use crate::wasm::grain_async::{RetryFn, UplinkError, UplinkQueue};
use crate::ws_proto::decode_ws_early_data;
use crate::xhttp_proto::{
    extract_xhttp_padding_value, generate_xhttp_padding_string, now_unix_seconds,
    validate_xhttp_padding_value, XhttpFirstPacket, XhttpFirstPacketReader, XhttpProtocol,
};
use futures::StreamExt as _;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use url::Url;
use worker::{Request, Response, WebSocketPair, WebsocketEvent};

fn make_uplink_queue(
    wrapper: Rc<RefCell<RemoteConn>>,
    close_connection: Rc<dyn Fn(String)>,
    name: &str,
) -> Rc<UplinkQueue> {
    let retry: RetryFn = {
        let wrapper_retry = wrapper.clone();
        Rc::new(move || -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + '_>> {
            let retry_opt = wrapper_retry.borrow().retry_connect.clone();
            Box::pin(async move {
                match retry_opt {
                    Some(f) => f().await,
                    None => Err("retry unavailable".to_string()),
                }
            })
        })
    };
    UplinkQueue::new(wrapper, Some(retry), close_connection, name)
}

// ====================================================================== WS

#[derive(Debug, Clone, PartialEq)]
enum WsDetermine {
    Vless,
    Trojan,
    Vmess,
    Ss,
}

struct VmessSession {
    decryptor: VmessWsDecryptor,
    sink: Rc<dyn ClientSink>,
    is_udp: bool,
}

struct SsSession {
    decryptor: SsInboundDecryptor,
    sink: Rc<SsResponseSink>,
    cipher_state: Rc<RefCell<Option<SsCipher>>>,
    first_established: bool,
    target_host: String,
    target_port: u16,
}

struct WsSpeedTestState {
    sink: Rc<dyn ClientSink>,
    resp_header: Option<Vec<u8>>,
    cache: Vec<u8>,
}

struct WsHandler {
    settings: Settings,
    your_uuid: String,
    url: Url,
    proxy_ctx: ProxyContext,
    sink: Rc<dyn ClientSink>,
    ws_handle: Rc<WsSink>,
    wrapper: Rc<RefCell<RemoteConn>>,
    uplink: Rc<UplinkQueue>,
    determine: Option<WsDetermine>,
    is_trojan: Option<bool>,
    is_dns_query: bool,
    enc_param: Option<String>,
    trojan_ctx: Rc<RefCell<TrojanUdpContext>>,
    connector: Option<Connector>,
    ua: String,
    host_display: String,
    vmess_session: Option<VmessSession>,
    vmess_first_buffer: Vec<u8>,
    ss_session: Option<SsSession>,
    speedtest: Option<WsSpeedTestState>,
    failed: Rc<Cell<bool>>,
}

impl WsHandler {
    fn log(&self, msg: &str) {
        self.settings.log(msg);
    }

    async fn write_to_remote(&self, chunk: &[u8], allow_retry: bool) -> Result<bool, String> {
        match self.uplink.write(chunk, allow_retry) {
            Ok(b) => Ok(b),
            Err(UplinkError::Overflow(m)) => Err(m),
            Err(UplinkError::Other(m)) => Err(m),
        }
    }

    async fn enable_speedtest(
        &mut self,
        sink: Rc<dyn ClientSink>,
        resp_header: Option<Vec<u8>>,
        first_data: &[u8],
    ) -> Result<(), String> {
        self.speedtest = Some(WsSpeedTestState {
            sink,
            resp_header,
            cache: Vec::new(),
        });
        if !first_data.is_empty() {
            self.handle_speedtest_data(first_data).await?;
        }
        Ok(())
    }

    async fn handle_speedtest_data(&mut self, data: &[u8]) -> Result<(), String> {
        const LIMIT: usize = 64 * 1024;
        if data.is_empty()
            && self
                .speedtest
                .as_ref()
                .map(|s| s.cache.is_empty())
                .unwrap_or(true)
        {
            return Ok(());
        }
        if self.speedtest.as_ref().map(|s| s.cache.len()).unwrap_or(0) + data.len() > LIMIT {
            return Err("WS local speed-test request is too large".to_string());
        }
        {
            let st = self.speedtest.as_mut().unwrap();
            st.cache.extend_from_slice(data);
        }
        loop {
            let (header_end, content_length) = {
                let st = self.speedtest.as_ref().unwrap();
                let Some(he) = find_header_end(&st.cache) else {
                    return Ok(());
                };
                let header_text = String::from_utf8_lossy(&st.cache[..he]).into_owned();
                (he, parse_content_length(&header_text))
            };
            let request_length = header_end.checked_add(content_length).unwrap_or(usize::MAX);
            if content_length > (usize::MAX / 4) || request_length > LIMIT {
                return Err("WS local speed-test request body is too large".to_string());
            }
            if self.speedtest.as_ref().unwrap().cache.len() < request_length {
                return Ok(());
            }
            let (sink, resp_header) = {
                let st = self.speedtest.as_mut().unwrap();
                st.cache.drain(..request_length);
                (st.sink.clone(), st.resp_header.take())
            };
            let reply = build_ws_local_204_response(resp_header.as_deref());
            sink.send(reply).await?;
        }
    }

    async fn handle_vmess_data(&mut self, chunk: &[u8]) -> Result<(), String> {
        if self.vmess_session.is_none() {
            self.vmess_first_buffer.extend_from_slice(chunk);
            if self.vmess_first_buffer.len() < 58 {
                return Ok(());
            }
            let parsed = match parse_vmess_request(
                &self.vmess_first_buffer.clone(),
                &self.your_uuid,
                now_unix_seconds(),
            ) {
                Ok(p) => p,
                Err(msg) => {
                    if (msg.contains("too short") || msg.contains("AEAD open failed"))
                        && self.vmess_first_buffer.len() < 2048
                    {
                        return Ok(());
                    }
                    return Err(msg);
                }
            };
            self.vmess_first_buffer.clear();
            let mut decryptor = VmessWsDecryptor::new(&parsed);
            let sink_enc = VmessResponseSink::new(
                VmessWsEncryptor::new(&parsed),
                self.sink.clone(),
                self.settings.debug_logging,
            );
            // Sane ordering (diverges from JS's raw-chunk speedtest feed):
            // decrypt the first body before the speedtest check and route
            // speedtest replies through the VMess response sink.
            let first_plain = decryptor.feed(&parsed.raw_client_data)?;
            self.vmess_session = Some(VmessSession {
                decryptor,
                sink: sink_enc.clone(),
                is_udp: parsed.is_udp,
            });
            if is_speed_test_site(&parsed.address) && self.proxy_ctx.proxy_type.is_none() {
                return self.enable_speedtest(sink_enc, None, &first_plain).await;
            }
            if parsed.is_udp {
                if parsed.port != 53 {
                    return Err("VMess UDP non-DNS not supported".to_string());
                }
                self.is_dns_query = true;
                {
                    let mut c = self.trojan_ctx.borrow_mut();
                    c.target_host = parsed.address.clone();
                    c.target_port = parsed.port;
                }
                if !first_plain.is_empty() {
                    forward_udp(
                        &first_plain,
                        sink_enc,
                        None,
                        &self.settings,
                        None,
                        self.connector.clone(),
                    )
                    .await;
                }
                return Ok(());
            }
            let dialer = TcpDialer::new(
                self.settings.clone(),
                &self.your_uuid,
                &self.proxy_ctx,
                &parsed.address,
                parsed.port,
                &first_plain,
                sink_enc,
                None,
                false,
                None,
                self.connector.clone(),
            );
            match dialer.forward(self.wrapper.clone(), false).await? {
                _ => Ok(()),
            }
        } else {
            let session = self.vmess_session.as_mut().unwrap();
            let decrypted = session.decryptor.feed(chunk)?;
            if self.speedtest.is_some() {
                let data = decrypted.clone();
                return self.handle_speedtest_data(&data).await;
            }
            if !decrypted.is_empty() {
                if session.is_udp {
                    let sink = session.sink.clone();
                    forward_udp(
                        &decrypted,
                        sink,
                        None,
                        &self.settings,
                        None,
                        self.connector.clone(),
                    )
                    .await;
                } else {
                    self.write_to_remote(&decrypted, true).await?;
                }
            }
            Ok(())
        }
    }

    async fn handle_ss_data(&mut self, chunk: &[u8]) -> Result<(), String> {
        if self.ss_session.is_none() {
            let cipher_state = Rc::new(RefCell::new(None));
            let sink = SsResponseSink::new(
                cipher_state.clone(),
                self.your_uuid.clone(),
                self.sink.clone(),
                self.settings.debug_logging,
            );
            let enc_method = self.enc_param.clone().unwrap_or_default().to_lowercase();
            self.ss_session = Some(SsSession {
                decryptor: SsInboundDecryptor::new(&self.your_uuid, &enc_method),
                sink,
                cipher_state,
                first_established: false,
                target_host: String::new(),
                target_port: 0,
            });
        }
        let feed = {
            let session = self.ss_session.as_mut().unwrap();
            session.decryptor.feed(chunk)
        };
        let feed = match feed {
            Ok(f) => f,
            Err(msg) => {
                if ss_encryption_failed_close_worthy(&msg) {
                    self.log(&format!(
                        "[SS Inbound] decryption failed，connection closed: {}",
                        msg
                    ));
                    self.sink.close();
                    return Ok(());
                }
                return Err(msg);
            }
        };
        if feed.rekeyed {
            let session = self.ss_session.as_mut().unwrap();
            session.sink.reset_encryptor();
            session.first_established = false;
            session.target_host = String::new();
            session.target_port = 0;
        }
        {
            let session = self.ss_session.as_mut().unwrap();
            if let Some(c) = session.decryptor.cipher() {
                *session.cipher_state.borrow_mut() = Some(c);
            }
        }
        for plain in feed.plaintext_chunks {
            if self.speedtest.is_some() {
                self.handle_speedtest_data(&plain).await?;
                continue;
            }
            let written = match self.uplink.write(&plain, false) {
                Ok(b) => b,
                Err(UplinkError::Overflow(m)) => return Err(m),
                Err(_) => false,
            };
            if written {
                continue;
            }
            let (first_established, target_host, target_port) = {
                let s = self.ss_session.as_ref().unwrap();
                (s.first_established, s.target_host.clone(), s.target_port)
            };
            let ss_sink: Rc<dyn ClientSink> = self.ss_session.as_ref().unwrap().sink.clone();
            if first_established && !target_host.is_empty() && target_port > 0 {
                let dialer = TcpDialer::new(
                    self.settings.clone(),
                    &self.your_uuid,
                    &self.proxy_ctx,
                    &target_host,
                    target_port,
                    &plain,
                    ss_sink,
                    None,
                    false,
                    None,
                    self.connector.clone(),
                );
                dialer.forward(self.wrapper.clone(), false).await?;
                continue;
            }
            let (host, port, header_len) = parse_ss_address(&plain)?;
            let raw = plain[header_len..].to_vec();
            if is_speed_test_site(&host) && self.proxy_ctx.proxy_type.is_none() {
                let sink_dyn: Rc<dyn ClientSink> = self.ss_session.as_ref().unwrap().sink.clone();
                return self.enable_speedtest(sink_dyn, None, &raw).await;
            }
            {
                let s = self.ss_session.as_mut().unwrap();
                s.first_established = true;
                s.target_host = host.clone();
                s.target_port = port;
            }
            let dialer = TcpDialer::new(
                self.settings.clone(),
                &self.your_uuid,
                &self.proxy_ctx,
                &host,
                port,
                &raw,
                ss_sink,
                None,
                false,
                None,
                self.connector.clone(),
            );
            dialer.forward(self.wrapper.clone(), false).await?;
        }
        Ok(())
    }

    async fn handle_chunk(&mut self, chunk: Vec<u8>) -> Result<(), String> {
        if self.is_dns_query {
            if self.is_trojan == Some(true) {
                return forward_trojan_udp_data(
                    &chunk,
                    self.sink.clone(),
                    &self.trojan_ctx,
                    &self.settings,
                    self.connector.clone(),
                )
                .await;
            }
            if self.determine == Some(WsDetermine::Vmess) {
                return self.handle_vmess_data(&chunk).await;
            }
            forward_udp(
                &chunk,
                self.sink.clone(),
                None,
                &self.settings,
                None,
                self.connector.clone(),
            )
            .await;
            return Ok(());
        }
        if self.determine == Some(WsDetermine::Ss) {
            return self.handle_ss_data(&chunk).await;
        }
        if self.determine == Some(WsDetermine::Vmess) {
            return self.handle_vmess_data(&chunk).await;
        }
        if self.speedtest.is_some() {
            return self.handle_speedtest_data(&chunk).await;
        }
        if self.write_to_remote(&chunk, true).await? {
            return Ok(());
        }

        if self.determine.is_none() {
            if self
                .enc_param
                .as_ref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            {
                self.determine = Some(WsDetermine::Ss);
            } else {
                let bytes = &chunk;
                if bytes.len() >= 18 && bytes[0] == 0 && uuid_bytes_match(bytes, 1, &self.your_uuid)
                {
                    self.determine = Some(WsDetermine::Vless);
                } else if bytes.len() >= 58
                    && bytes[56] == 0x0d
                    && bytes[57] == 0x0a
                    && match_trojan_password(bytes, &get_trojan_password_hashes(&self.your_uuid))
                {
                    self.determine = Some(WsDetermine::Trojan);
                } else if bytes.len() >= 16 {
                    if let Ok(cmd_key) = get_cmd_key(&self.your_uuid) {
                        if decode_auth_id(&bytes[..16], &cmd_key).is_some() {
                            self.determine = Some(WsDetermine::Vmess);
                        }
                    }
                }
                if self.determine.is_none() {
                    let is_delim = bytes.len() >= 58 && bytes[56] == 0x0d && bytes[57] == 0x0a;
                    let valid_cmd = bytes.len() < 60 || matches!(bytes[58], 0x01 | 0x03 | 0x7f);
                    self.determine = Some(if is_delim && valid_cmd {
                        WsDetermine::Trojan
                    } else {
                        WsDetermine::Vless
                    });
                }
            }
            self.is_trojan = Some(self.determine == Some(WsDetermine::Trojan));
            let det_name = match self.determine {
                Some(WsDetermine::Vless) => "VLESS",
                Some(WsDetermine::Trojan) => "trojan",
                Some(WsDetermine::Vmess) => "vmess",
                Some(WsDetermine::Ss) => "ss",
                None => "",
            };
            self.log(&format!(
                "[WSforward] protocolType: {} | from: {} | UA: {}",
                det_name, self.host_display, self.ua
            ));
        }

        if self.determine == Some(WsDetermine::Vmess) {
            return self.handle_vmess_data(&chunk).await;
        }
        if self.determine == Some(WsDetermine::Ss) {
            return self.handle_ss_data(&chunk).await;
        }
        if self.write_to_remote(&chunk, true).await? {
            return Ok(());
        }

        if self.determine == Some(WsDetermine::Trojan) {
            let parsed = parse_trojan_request(&chunk, &self.your_uuid)?;
            if is_speed_test_site(&parsed.hostname) && self.proxy_ctx.proxy_type.is_none() {
                let sink = self.sink.clone();
                return self
                    .enable_speedtest(sink, None, &parsed.raw_client_data)
                    .await;
            }
            if parsed.is_udp {
                self.is_dns_query = true;
                {
                    let mut c = self.trojan_ctx.borrow_mut();
                    c.target_host = parsed.hostname.clone();
                    c.target_port = parsed.port;
                }
                return forward_trojan_udp_data(
                    &chunk,
                    self.sink.clone(),
                    &self.trojan_ctx,
                    &self.settings,
                    self.connector.clone(),
                )
                .await;
            }
            let dialer = TcpDialer::new(
                self.settings.clone(),
                &self.your_uuid,
                &self.proxy_ctx,
                &parsed.hostname,
                parsed.port,
                &parsed.raw_client_data,
                self.sink.clone(),
                None,
                true,
                Some(chunk.clone()),
                self.connector.clone(),
            );
            dialer.forward(self.wrapper.clone(), false).await?;
            Ok(())
        } else {
            self.is_trojan = Some(false);
            let parsed = parse_vless_request(&chunk, &self.your_uuid)?;
            let resp_header = vec![parsed.version, 0];
            if is_speed_test_site(&parsed.hostname) && self.proxy_ctx.proxy_type.is_none() {
                let sink = self.sink.clone();
                return self
                    .enable_speedtest(sink, Some(resp_header), &parsed.raw_client_data)
                    .await;
            }
            if parsed.is_udp {
                if parsed.port == 53 {
                    self.is_dns_query = true;
                } else {
                    return Err("UDP is not supported".to_string());
                }
            }
            if self.is_dns_query {
                forward_udp(
                    &parsed.raw_client_data,
                    self.sink.clone(),
                    Some(resp_header),
                    &self.settings,
                    None,
                    self.connector.clone(),
                )
                .await;
                return Ok(());
            }
            let dialer = TcpDialer::new(
                self.settings.clone(),
                &self.your_uuid,
                &self.proxy_ctx,
                &parsed.hostname,
                parsed.port,
                &parsed.raw_client_data,
                self.sink.clone(),
                Some(resp_header),
                false,
                None,
                self.connector.clone(),
            );
            dialer.forward(self.wrapper.clone(), false).await?;
            Ok(())
        }
    }
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    if data.len() < 4 {
        return None;
    }
    data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

fn parse_content_length(header_text: &str) -> usize {
    let lower = header_text.to_lowercase();
    let mut search_from = 0usize;
    while let Some(pos) = lower[search_from..].find("content-length") {
        let abs = search_from + pos;
        let before_ok = abs == 0
            || lower[..abs].ends_with("\r\n")
            || lower.as_bytes().get(abs.wrapping_sub(1)) == Some(&b'\n');
        if before_ok {
            let after = &lower[abs + "content-length".len()..];
            let after = after.trim_start();
            if let Some(rest) = after.strip_prefix(':') {
                let rest = rest.trim_start();
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(v) = digits.parse::<usize>() {
                    return v;
                }
                return usize::MAX / 4;
            }
        }
        search_from = abs + 1;
    }
    0
}

pub async fn handle_ws_request(
    req: &mut Request,
    your_uuid: String,
    url: Url,
    proxy_ctx: ProxyContext,
    settings: Settings,
) -> Result<Response, String> {
    let connector = Connector::from_request(req);
    let early_header = req
        .headers()
        .get("sec-websocket-protocol")
        .ok()
        .flatten()
        .unwrap_or_default();
    let enc_param = url
        .query_pairs()
        .find(|(k, _)| k == "enc")
        .map(|(_, v)| v.into_owned());
    let ua_string = req
        .headers()
        .get("User-Agent")
        .ok()
        .flatten()
        .unwrap_or_else(|| "unknown".to_string());
    let host_display = match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{}:{}", h, p),
        (Some(h), None) => h.to_string(),
        _ => String::new(),
    };
    let ss_disable_early = enc_param.as_ref().map(|s| !s.is_empty()).unwrap_or(false);

    let pair = WebSocketPair::new().map_err(|e| e.to_string())?;
    let server = pair.server.clone();
    let _ = server.accept();
    let ws_handle = WsSink::new(pair.server.clone());
    let sink_dyn: Rc<dyn ClientSink> = ws_handle.clone();

    let mut first_chunk: Option<Vec<u8>> = None;
    let mut early_failed = false;
    if !ss_disable_early && !early_header.is_empty() {
        match decode_ws_early_data(&early_header, &your_uuid) {
            Ok(Some(bytes)) => first_chunk = Some(bytes),
            Ok(None) => {}
            Err(e) => {
                settings.log(&format!("[WSforward] processing failed: {}", e));
                ws_handle.close();
                early_failed = true;
            }
        }
    }

    if !early_failed {
        let wrapper = RemoteConn::new();
        let trojan_ctx = TrojanUdpContext::new(proxy_ctx.trojan_proxy_address.clone());
        let failed_flag = Rc::new(Cell::new(false));
        let queue_slot: Rc<RefCell<Option<Rc<UplinkQueue>>>> = Rc::new(RefCell::new(None));
        let close_connection: Rc<dyn Fn(String)> = {
            let sink_c = sink_dyn.clone();
            let wrapper_c = wrapper.clone();
            let trojan_c = trojan_ctx.clone();
            let failed_c = failed_flag.clone();
            let settings_c = settings.clone();
            let queue_slot_c = queue_slot.clone();
            Rc::new(move |msg: String| {
                if let Some(q) = queue_slot_c.borrow().clone() {
                    q.clear();
                }
                if failed_c.get() {
                    return;
                }
                failed_c.set(true);
                if msg.contains("Network connection lost")
                    || msg.contains("ReadableStream is closed")
                {
                    settings_c.log(&format!("[WSforward] connection ended: {}", msg));
                } else {
                    settings_c.log(&format!("[WSforward] processing failed: {}", msg));
                }
                invalidate_generation(&wrapper_c);
                close_trojan_proxy(&trojan_c);
                sink_c.close();
            })
        };
        let uplink = make_uplink_queue(wrapper.clone(), close_connection, "WSuplink");
        *queue_slot.borrow_mut() = Some(uplink.clone());

        let mut handler = WsHandler {
            settings: settings.clone(),
            your_uuid: your_uuid.clone(),
            url: url.clone(),
            proxy_ctx,
            sink: sink_dyn.clone(),
            ws_handle: ws_handle.clone(),
            wrapper: wrapper.clone(),
            uplink,
            determine: None,
            is_trojan: None,
            is_dns_query: false,
            enc_param,
            trojan_ctx: trojan_ctx.clone(),
            connector: connector.clone(),
            ua: ua_string,
            host_display,
            vmess_session: None,
            vmess_first_buffer: Vec::new(),
            ss_session: None,
            speedtest: None,
            failed: failed_flag,
        };

        wasm_bindgen_futures::spawn_local(async move {
            let mut events = match server.events() {
                Ok(e) => e,
                Err(_) => return,
            };
            let mut error_cleanup = |handler: &mut WsHandler, msg: String| {
                if handler.failed.get() {
                    return;
                }
                handler.failed.set(true);
                if msg.contains("Network connection lost")
                    || msg.contains("ReadableStream is closed")
                {
                    handler
                        .settings
                        .log(&format!("[WSforward] connection ended: {}", msg));
                } else {
                    handler
                        .settings
                        .log(&format!("[WSforward] processing failed: {}", msg));
                }
                handler.uplink.clear();
                invalidate_generation(&handler.wrapper);
                close_trojan_proxy(&handler.trojan_ctx);
                handler.ws_handle.mark_closed();
                handler.sink.close();
            };

            if let Some(first) = first_chunk.take() {
                if let Err(e) = handler.handle_chunk(first).await {
                    error_cleanup(&mut handler, e);
                    return;
                }
            }
            loop {
                match events.next().await {
                    Some(Ok(WebsocketEvent::Message(msg))) => {
                        let data = msg.bytes().unwrap_or_default();
                        if let Err(e) = handler.handle_chunk(data).await {
                            error_cleanup(&mut handler, e);
                            break;
                        }
                        if handler.failed.get() {
                            break;
                        }
                    }
                    Some(Ok(WebsocketEvent::Close(_))) => {
                        handler.ws_handle.mark_closed();
                        handler.uplink.wait_empty().await;
                        invalidate_generation(&handler.wrapper);
                        close_trojan_proxy(&handler.trojan_ctx);
                        break;
                    }
                    Some(Err(e)) => {
                        error_cleanup(&mut handler, e.to_string());
                        break;
                    }
                    None => break,
                }
            }
            handler.ws_handle.mark_closed();
        });
    }

    let mut response = Response::from_websocket(pair.client).map_err(|e| e.to_string())?;
    {
        let headers = response.headers_mut();
        let _ = headers.set("Sec-WebSocket-Extensions", "");
        if !early_header.is_empty() {
            let _ = headers.set("Sec-WebSocket-Protocol", &early_header);
        }
    }
    Ok(response)
}

// ====================================================================== XHTTP

fn text_response(body: &str, status: u16) -> Response {
    Response::error(body.to_string(), status).unwrap_or_else(|_| Response::empty().unwrap())
}

fn headers_response(
    body_bytes: Vec<u8>,
    status: u16,
    headers: Vec<(String, String)>,
) -> Result<Response, String> {
    let mut resp = Response::from_bytes(body_bytes).map_err(|e| e.to_string())?;
    resp = resp.with_status(status);
    let mut hdrs = worker::Headers::new();
    for (k, v) in &headers {
        let _ = hdrs.set(k, v);
    }
    resp = resp.with_headers(hdrs);
    Ok(resp)
}

pub async fn handle_xhttp_request(
    req: &mut Request,
    your_uuid: String,
    proxy_ctx: ProxyContext,
    settings: Settings,
    url: Url,
) -> Result<Response, String> {
    let connector = Connector::from_request(req);
    let mut stream = match req.stream() {
        Ok(s) => s,
        Err(_) => return Ok(text_response("Bad Request", 400)),
    };
    let (pad_head, pad_key) = get_xhttp_padding_identifiers(&your_uuid);
    let header_val = req.headers().get(&pad_head).ok().flatten();
    let padding_value = extract_xhttp_padding_value(
        header_val.as_deref(),
        &|key: &str| {
            url.query_pairs()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.into_owned())
        },
        &pad_key,
    );
    if !validate_xhttp_padding_value(&padding_value) {
        return Ok(text_response("Bad Request", 400));
    }

    let mut sniff = XhttpFirstPacketReader::new(&your_uuid);
    let mut first_packet: Option<XhttpFirstPacket> = None;
    loop {
        match stream.next().await {
            Some(Ok(chunk)) => match sniff.feed(&chunk, now_unix_seconds()) {
                Some(Some(pkt)) => {
                    first_packet = Some(pkt);
                    break;
                }
                Some(None) => break,
                None => continue,
            },
            _ => {
                first_packet = sniff.finish_eof(now_unix_seconds());
                break;
            }
        }
    }
    let Some(first_packet) = first_packet else {
        worker::console_log!("[XHTTP] invalid first packet");
        return Ok(text_response("Invalid request", 400));
    };

    if is_speed_test_site(&first_packet.hostname) && proxy_ctx.proxy_type.is_none() {
        let body = build_local_204_response(first_packet.resp_header.as_deref());
        return headers_response(
            body,
            200,
            vec![
                ("Content-Type".into(), "application/octet-stream".into()),
                ("X-Accel-Buffering".into(), "no".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
        );
    }
    if first_packet.is_udp
        && first_packet.protocol != XhttpProtocol::Trojan
        && first_packet.port != 53
    {
        return Ok(text_response("UDP is not supported", 400));
    }

    let mut resp_headers: Vec<(String, String)> = vec![
        ("Content-Type".into(), "application/octet-stream".into()),
        ("X-Accel-Buffering".into(), "no".into()),
        ("Cache-Control".into(), "no-store".into()),
    ];
    {
        let pad_len = 100 + ((crate::rng::random_f64() * 901.0).floor() as usize);
        let pad_value = generate_xhttp_padding_string(pad_len);
        resp_headers.push((
            pad_head.clone(),
            format!("https://x.invalid/?{}={}", pad_key, pad_value),
        ));
    }

    if first_packet.is_udp {
        return handle_xhttp_udp(
            first_packet,
            stream,
            proxy_ctx,
            settings,
            resp_headers,
            connector.clone(),
        )
        .await;
    }

    // VMess first-body treatment (xhttp.js:137-179)
    let mut first_data = first_packet.raw_data.clone();
    if first_packet.protocol == XhttpProtocol::Vmess {
        if let Some(info) = &first_packet.vmess_info {
            if info.security == "none" {
                first_data = first_packet.raw_data.clone();
            } else if !first_packet.raw_data.is_empty() {
                match decrypt_vmess_first_body(&first_packet.raw_data, info) {
                    Ok(dec) => {
                        first_data = dec;
                    }
                    Err(_) => {}
                }
            }
        }
    }

    let wrapper = RemoteConn::new();
    let placeholder: Rc<dyn ClientSink> = Rc::new(crate::wasm::dial::PlaceholderSink);
    let resp_header_for_dialer = if first_packet.protocol == XhttpProtocol::Vmess {
        Some(Vec::new())
    } else {
        first_packet.resp_header.clone()
    };
    let dialer = TcpDialer::new(
        settings.clone(),
        &your_uuid,
        &proxy_ctx,
        &first_packet.hostname,
        first_packet.port,
        &first_data,
        placeholder,
        resp_header_for_dialer,
        first_packet.protocol == XhttpProtocol::Trojan,
        Some(first_packet.raw_data.clone()),
        connector.clone(),
    );
    let socket = match dialer.forward(wrapper.clone(), true).await {
        Ok(crate::wasm::dial::ForwardOutcome::Socket(s)) => s,
        Ok(_) => {
            invalidate_generation(&wrapper);
            return Ok(text_response("bad gateway", 502));
        }
        Err(e) => {
            settings.log(&format!("[XHTTP-Pipe] connection failed: {}", e));
            invalidate_generation(&wrapper);
            return Ok(text_response("bad gateway", 502));
        }
    };
    let (mut reader, writer) = socket.into_parts();
    let writer: Rc<RefCell<Option<RemoteWriterAlias>>> = Rc::new(RefCell::new(Some(writer)));
    let (chan, rx) = ChanSink::new();
    let sink_dyn: Rc<dyn ClientSink> = chan.clone();
    let cancel_flag = Rc::new(Cell::new(false));
    let first_resp_header = first_packet.resp_header.clone();

    // Downlink pump: protocol response header first, then raw socket bytes.
    {
        let sink_c = sink_dyn.clone();
        let cancel_c = cancel_flag.clone();
        let writer_d = writer.clone();
        wasm_bindgen_futures::spawn_local(async move {
            if let Some(h) = first_resp_header {
                if !h.is_empty() {
                    if sink_c.send(h).await.is_err() {
                        cancel_c.set(true);
                        sink_c.close();
                        return;
                    }
                }
            }
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if cancel_c.get() {
                    break;
                }
                match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let chunk = buf[..n].to_vec();
                        if sink_c.send(chunk).await.is_err() {
                            break;
                        }
                    }
                }
            }
            cancel_c.set(true);
            if let Some(mut w) = writer_rc_take(&writer_d) {
                let _ = w.shutdown().await;
            }
            sink_c.close();
        });
    }
    // Uplink pump: request body stream -> remote writer (direct writes;
    // grain coalescing is a packetization detail only).
    {
        let writer_c = writer.clone();
        let cancel_c = cancel_flag.clone();
        let sink_c = sink_dyn.clone();
        wasm_bindgen_futures::spawn_local(async move {
            loop {
                if cancel_c.get() {
                    break;
                }
                match stream.next().await {
                    Some(Ok(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let mut slot = writer_c.borrow_mut();
                        let Some(w) = slot.as_mut() else {
                            break;
                        };
                        if w.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            // Upload EOF: stop writing but keep the writer open. Workers
            // closing the writable stream can abort in-flight response data,
            // so the writer is shut down only when the downlink ends (this
            // matches the WS handler's write-queue behaviour).
            let _ = sink_c;
            let _ = &writer_c;
        });
    }

    let stream_resp = rx.map(|v| Ok::<Vec<u8>, worker::Error>(v));
    let mut resp = Response::from_stream(stream_resp).map_err(|e| e.to_string())?;
    let mut hdrs = worker::Headers::new();
    for (k, v) in &resp_headers {
        let _ = hdrs.set(k, v);
    }
    resp = resp.with_headers(hdrs);
    Ok(resp)
}

type RemoteWriterAlias = std::pin::Pin<Box<dyn tokio::io::AsyncWrite>>;

fn writer_rc_take(slot: &Rc<RefCell<Option<RemoteWriterAlias>>>) -> Option<RemoteWriterAlias> {
    slot.borrow_mut().take()
}

fn decrypt_vmess_first_body(
    raw: &[u8],
    info: &crate::vmess::ParsedVmess,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut count = 0u32;
    while offset + 2 <= raw.len() {
        let len = ((raw[offset] as usize) << 8) | raw[offset + 1] as usize;
        offset += 2;
        if len == 0 {
            break;
        }
        if offset + len > raw.len() {
            break;
        }
        let sec = if info.security == "auto" {
            "aes-128-gcm"
        } else {
            info.security.as_str()
        };
        let dec = crate::vmess::vmess_decrypt_chunk(
            &raw[offset..offset + len],
            &info.body_key,
            &info.body_iv,
            count,
            sec,
        )?;
        offset += len;
        out.extend_from_slice(&dec);
        count += 1;
    }
    Ok(out)
}

async fn handle_xhttp_udp(
    first_packet: XhttpFirstPacket,
    mut stream: worker::ByteStream,
    proxy_ctx: ProxyContext,
    settings: Settings,
    resp_headers: Vec<(String, String)>,
    connector: Option<Connector>,
) -> Result<Response, String> {
    let (chan, rx) = ChanSink::new();
    let sink: Rc<dyn ClientSink> = chan.clone();
    let trojan_ctx = TrojanUdpContext::new(proxy_ctx.trojan_proxy_address.clone());
    {
        let mut c = trojan_ctx.borrow_mut();
        c.target_host = first_packet.hostname.clone();
        c.target_port = first_packet.port;
    }
    let resp_header_first = first_packet.resp_header.clone();
    let protocol = first_packet.protocol.clone();
    let raw_first = first_packet.raw_data.clone();
    let settings_c = settings.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let mut failed = false;
        let mut udp_resp_header = resp_header_first;
        let do_forward = async {
            if protocol == XhttpProtocol::Trojan {
                let has_proxy = trojan_ctx.borrow().proxy_address.is_some();
                if has_proxy {
                    forward_trojan_udp_data(
                        &raw_first,
                        sink.clone(),
                        &trojan_ctx,
                        &settings_c,
                        connector.clone(),
                    )
                    .await?;
                }
            }
            let trojan_with_proxy =
                protocol == XhttpProtocol::Trojan && trojan_ctx.borrow().proxy_address.is_some();
            if !trojan_with_proxy && !raw_first.is_empty() {
                if protocol == XhttpProtocol::Trojan {
                    forward_trojan_udp_data(
                        &raw_first,
                        sink.clone(),
                        &trojan_ctx,
                        &settings_c,
                        connector.clone(),
                    )
                    .await?;
                } else {
                    forward_udp(
                        &raw_first,
                        sink.clone(),
                        udp_resp_header.take(),
                        &settings_c,
                        None,
                        connector.clone(),
                    )
                    .await;
                }
                udp_resp_header = None;
            }
            while let Some(next) = stream.next().await {
                match next {
                    Ok(value) => {
                        if value.is_empty() {
                            continue;
                        }
                        if protocol == XhttpProtocol::Trojan {
                            forward_trojan_udp_data(
                                &value,
                                sink.clone(),
                                &trojan_ctx,
                                &settings_c,
                                connector.clone(),
                            )
                            .await?;
                        } else {
                            forward_udp(
                                &value,
                                sink.clone(),
                                udp_resp_header.take(),
                                &settings_c,
                                None,
                                connector.clone(),
                            )
                            .await;
                        }
                        udp_resp_header = None;
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
            Ok::<(), String>(())
        };
        if let Err(e) = do_forward.await {
            failed = true;
            settings_c.log(&format!("[XHTTP-forward] processing failed: {}", e));
            sink.close();
        }
        let _ = failed;
        let keep = !failed
            && protocol == XhttpProtocol::Trojan
            && trojan_ctx.borrow().proxy_address.is_some()
            && trojan_ctx.borrow().proxy_writer.is_some();
        if !keep {
            close_trojan_proxy(&trojan_ctx);
            sink.close();
        }
    });

    let stream_resp = rx.map(|v| Ok::<Vec<u8>, worker::Error>(v));
    let mut resp = Response::from_stream(stream_resp).map_err(|e| e.to_string())?;
    let mut hdrs = worker::Headers::new();
    for (k, v) in &resp_headers {
        let _ = hdrs.set(k, v);
    }
    resp = resp.with_headers(hdrs);
    Ok(resp)
}

// ====================================================================== gRPC

pub async fn handle_grpc_request(
    req: &mut Request,
    your_uuid: String,
    proxy_ctx: ProxyContext,
    settings: Settings,
) -> Result<Response, String> {
    let connector = Connector::from_request(req);
    let mut stream = match req.stream() {
        Ok(s) => s,
        Err(_) => return Ok(text_response("Bad Request", 400)),
    };
    let (chan, rx) = ChanSink::new();
    let grpc_sink = GrpcSink::new(chan);
    let sink_dyn: Rc<dyn ClientSink> = grpc_sink.clone();

    let wrapper = RemoteConn::new();
    let trojan_ctx = TrojanUdpContext::new(proxy_ctx.trojan_proxy_address.clone());
    let failed_flag = Rc::new(Cell::new(false));
    let queue_slot: Rc<RefCell<Option<Rc<UplinkQueue>>>> = Rc::new(RefCell::new(None));
    let close_connection: Rc<dyn Fn(String)> = {
        let sink_c = sink_dyn.clone();
        let wrapper_c = wrapper.clone();
        let trojan_c = trojan_ctx.clone();
        let queue_slot_c = queue_slot.clone();
        Rc::new(move |_msg: String| {
            if let Some(q) = queue_slot_c.borrow().clone() {
                q.clear();
            }
            invalidate_generation(&wrapper_c);
            close_trojan_proxy(&trojan_c);
            sink_c.close();
        })
    };
    let uplink = make_uplink_queue(wrapper.clone(), close_connection, "gRPCuplink");
    *queue_slot.borrow_mut() = Some(uplink.clone());

    wasm_bindgen_futures::spawn_local(async move {
        let mut reassembler = GrpcUplinkReassembler::new();
        let mut is_dns_query = false;
        let mut is_trojan: Option<bool> = None;
        let mut forward_failed = false;

        let run = async {
            loop {
                let chunk = match stream.next().await {
                    Some(Ok(c)) => c,
                    Some(Err(e)) => return Err(e.to_string()),
                    None => break,
                };
                if chunk.is_empty() {
                    continue;
                }
                let payloads = reassembler.feed(&chunk);
                for payload in payloads {
                    if is_dns_query {
                        if is_trojan == Some(true) {
                            forward_trojan_udp_data(
                                &payload,
                                sink_dyn.clone(),
                                &trojan_ctx,
                                &settings,
                                connector.clone(),
                            )
                            .await?;
                        } else {
                            forward_udp(
                                &payload,
                                sink_dyn.clone(),
                                None,
                                &settings,
                                None,
                                connector.clone(),
                            )
                            .await;
                        }
                        continue;
                    }
                    let has_socket = {
                        let w = wrapper.borrow();
                        w.writer.is_some() || w.connecting.is_some()
                    };
                    if has_socket {
                        match uplink.write_and_await(&payload, true).await {
                            Ok(true) => {}
                            Ok(false) => return Err("Remote socket is not ready".to_string()),
                            Err(UplinkError::Overflow(m)) => return Err(m),
                            Err(UplinkError::Other(m)) => return Err(m),
                        }
                        continue;
                    }
                    // first packet
                    let mut is_vmess = false;
                    let mut vmess_parsed: Option<crate::vmess::ParsedVmess> = None;
                    if is_trojan.is_none() {
                        match parse_vmess_request(&payload, &your_uuid, now_unix_seconds()) {
                            Ok(p) => {
                                is_vmess = true;
                                is_trojan = Some(false);
                                vmess_parsed = Some(p);
                            }
                            Err(_) => {
                                is_trojan = Some(
                                    payload.len() >= 58
                                        && payload[56] == 0x0d
                                        && payload[57] == 0x0a,
                                );
                            }
                        }
                    }
                    if is_vmess {
                        let parsed = vmess_parsed.unwrap();
                        settings.log(&format!(
                            "[gRPC] VMess firstPacket: {}:{} | UDP: {} | sec: {}",
                            parsed.address,
                            parsed.port,
                            if parsed.is_udp { "yes" } else { "no" },
                            parsed.security
                        ));
                        if is_speed_test_site(&parsed.address) && proxy_ctx.proxy_type.is_none() {
                            let body = build_local_204_response(Some(&[parsed.response_header]));
                            sink_dyn.send(body).await?;
                            return Ok::<(), String>(());
                        }
                        if parsed.is_udp {
                            if parsed.port != 53 {
                                return Err("VMess UDP non-DNS not supported".to_string());
                            }
                            is_dns_query = true;
                            {
                                let mut c = trojan_ctx.borrow_mut();
                                c.target_host = parsed.address.clone();
                                c.target_port = parsed.port;
                            }
                            if !parsed.raw_client_data.is_empty() {
                                forward_udp(
                                    &parsed.raw_client_data,
                                    sink_dyn.clone(),
                                    None,
                                    &settings,
                                    None,
                                    connector.clone(),
                                )
                                .await;
                            }
                        } else {
                            let resp_header_bytes = crate::vmess::vmess_create_response_header(
                                parsed.response_header,
                                &parsed.body_key,
                                &parsed.body_iv,
                            );
                            sink_dyn.send(resp_header_bytes).await?;
                            let dialer = TcpDialer::new(
                                settings.clone(),
                                &your_uuid,
                                &proxy_ctx,
                                &parsed.address,
                                parsed.port,
                                &parsed.raw_client_data,
                                sink_dyn.clone(),
                                None,
                                false,
                                None,
                                connector.clone(),
                            );
                            dialer.forward(wrapper.clone(), false).await?;
                        }
                        continue;
                    }
                    if is_trojan == Some(true) {
                        let parsed = parse_trojan_request(&payload, &your_uuid)?;
                        settings.log(&format!(
                            "[gRPC] trojanfirstPacket: {}:{} | UDP: {}",
                            parsed.hostname,
                            parsed.port,
                            if parsed.is_udp { "yes" } else { "no" }
                        ));
                        if is_speed_test_site(&parsed.hostname) && proxy_ctx.proxy_type.is_none() {
                            sink_dyn.send(build_local_204_response(None)).await?;
                            return Ok::<(), String>(());
                        }
                        if parsed.is_udp {
                            is_dns_query = true;
                            {
                                let mut c = trojan_ctx.borrow_mut();
                                c.target_host = parsed.hostname.clone();
                                c.target_port = parsed.port;
                            }
                            if trojan_ctx.borrow().proxy_address.is_some() {
                                forward_trojan_udp_data(
                                    &payload,
                                    sink_dyn.clone(),
                                    &trojan_ctx,
                                    &settings,
                                    connector.clone(),
                                )
                                .await?;
                            } else if !parsed.raw_client_data.is_empty() {
                                forward_trojan_udp_data(
                                    &parsed.raw_client_data,
                                    sink_dyn.clone(),
                                    &trojan_ctx,
                                    &settings,
                                    connector.clone(),
                                )
                                .await?;
                            }
                        } else {
                            let dialer = TcpDialer::new(
                                settings.clone(),
                                &your_uuid,
                                &proxy_ctx,
                                &parsed.hostname,
                                parsed.port,
                                &parsed.raw_client_data,
                                sink_dyn.clone(),
                                None,
                                true,
                                Some(payload.clone()),
                                connector.clone(),
                            );
                            dialer.forward(wrapper.clone(), false).await?;
                        }
                        continue;
                    }
                    // VLESS
                    is_trojan = Some(false);
                    let parsed = parse_vless_request(&payload, &your_uuid)?;
                    settings.log(&format!(
                        "[gRPC] VLESSfirstPacket: {}:{} | UDP: {}",
                        parsed.hostname,
                        parsed.port,
                        if parsed.is_udp { "yes" } else { "no" }
                    ));
                    let resp_header = vec![parsed.version, 0];
                    if is_speed_test_site(&parsed.hostname) && proxy_ctx.proxy_type.is_none() {
                        sink_dyn
                            .send(build_local_204_response(Some(&resp_header)))
                            .await?;
                        return Ok::<(), String>(());
                    }
                    if parsed.is_udp {
                        if parsed.port != 53 {
                            return Err("UDP is not supported".to_string());
                        }
                        is_dns_query = true;
                    }
                    sink_dyn.send(resp_header).await?;
                    if is_dns_query {
                        forward_udp(
                            &parsed.raw_client_data,
                            sink_dyn.clone(),
                            None,
                            &settings,
                            None,
                            connector.clone(),
                        )
                        .await;
                    } else {
                        let dialer = TcpDialer::new(
                            settings.clone(),
                            &your_uuid,
                            &proxy_ctx,
                            &parsed.hostname,
                            parsed.port,
                            &parsed.raw_client_data,
                            sink_dyn.clone(),
                            None,
                            false,
                            None,
                            connector.clone(),
                        );
                        dialer.forward(wrapper.clone(), false).await?;
                    }
                }
            }
            uplink.wait_empty().await;
            Ok::<(), String>(())
        };

        if let Err(e) = run.await {
            forward_failed = true;
            failed_flag.set(true);
            settings.log(&format!("[gRPCforward] processing failed: {}", e));
        }
        let keep = !forward_failed
            && is_dns_query
            && is_trojan == Some(true)
            && trojan_ctx.borrow().proxy_address.is_some()
            && trojan_ctx.borrow().proxy_writer.is_some();
        if keep {
            uplink.clear();
            invalidate_generation(&wrapper);
        } else {
            uplink.clear();
            invalidate_generation(&wrapper);
            close_trojan_proxy(&trojan_ctx);
            sink_dyn.close();
        }
    });

    let stream_resp = rx.map(|v| Ok::<Vec<u8>, worker::Error>(v));
    let mut resp = Response::from_stream(stream_resp).map_err(|e| e.to_string())?;
    let mut hdrs = worker::Headers::new();
    let _ = hdrs.set("Content-Type", "application/grpc");
    let _ = hdrs.set("grpc-status", "0");
    let _ = hdrs.set("X-Accel-Buffering", "no");
    let _ = hdrs.set("Cache-Control", "no-store");
    resp = resp.with_headers(hdrs);
    Ok(resp)
}

// keep js_trim referenced for handler parity helpers
#[allow(dead_code)]
fn _unused_trim(s: &str) -> &str {
    js_trim(s)
}
