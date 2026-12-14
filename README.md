# 🚀 edgetunnel 2.1 — Rust

> **Rewritten in Rust (2026-12-14)**: the entire worker is now a single Rust crate built for Cloudflare Workers (`worker` crate + `worker-build`, WASM). Deployment is via Wrangler (see below); the old paste-into-editor JS flow no longer applies. Protocol behaviour, routes, env vars, KV format and subscription output are preserved from the JS implementation, including its observable quirks.

![Admin Panel](./img.png)

[![Stars](https://img.shields.io/github/stars/cmliu/edgetunnel?style=flat-square&logo=github)](https://github.com/cmliu/edgetunnel/stargazers)
[![Forks](https://img.shields.io/github/forks/cmliu/edgetunnel?style=flat-square&logo=github)](https://github.com/cmliu/edgetunnel/network/members)
[![License](https://img.shields.io/github/license/cmliu/edgetunnel?style=flat-square)](https://github.com/cmliu/edgetunnel/blob/main/LICENSE)
[![YouTube](https://img.shields.io/badge/YouTube-Channel-red?style=flat-square&logo=youtube)](https://www.youtube.com/watch?v=LeT4jQUh8ok)
[![zread](https://img.shields.io/badge/Ask_Zread-_.svg?style=flat-square&color=00b0aa&labelColor=000000&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB3aWR0aD0iMTYiIGhlaWdodD0iMTYiIHZpZXdCb3g9IjAgMCAxNiAxNiIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPHBhdGggZD0iTTQuOTYxNTYgMS42MDAxSDIuMjQxNTZDMS44ODgxIDEuNjAwMSAxLjYwMTU2IDEuODg2NjQgMS42MDE1NiAyLjI0MDFWNC45NjAxQzEuNjAxNTYgNS4zMTM1NiAxLjg4ODEgNS42MDAxIDIuMjQxNTYgNS42MDAxSDQuOTYxNTZDNS4zMTUwMiA1LjYwMDEgNS42MDE1NiA1LjMxMzU2IDUuNjAxNTYgNC45NjAxVjIuMjQwMUM1LjYwMTU2IDEuODg2NjQgNS4zMTUwMiAxLjYwMDEgNC45NjE1NiAxLjYwMDFaIiBmaWxsPSIjZmZmIi8%2BCjxwYXRoIGQ9Ik00Ljk2MTU2IDEwLjM5OTlIMi4yNDE1NkMxLjg4ODEgMTAuMzk5OSAxLjYwMTU2IDEwLjY4NjQgMS42MDE1NiAxMS4wMzk5VjEzLjc1OTlDMS42MDE1NiAxNC4xMTM0IDEuODg4MSAxNC4zOTk5IDIuMjQxNTYgMTQuMzk5OUg0Ljk2MTU2QzUuMzE1MDIgMTQuMzk5OSA1LjYwMTU2IDE0LjExMzQgNS42MDE1NiAxMy43NTk5VjExLjAzOTlDNS42MDE1NiAxMC42ODY0IDUuMzE1MDIgMTAuMzk5OSA0Ljk2MTU2IDEwLjM5OTlaIiBmaWxsPSIjZmZmIi8%2BCjxwYXRoIGQ9Ik0xMy43NTg0IDEuNjAwMUgxMS4wMzg0QzEwLjY4NSAxLjYwMDEgMTAuMzk4NCAxLjg4NjY0IDEwLjM5ODQgMi4yNDAxVjQuOTYwMUMxMC4zOTg0IDUuMzEzNTYgMTAuNjg1IDUuNjAwMSAxMS4wMzg0IDUuNjAwMUgxMy43NTg0QzE0LjExMTkgNS42MDAxIDE0LjM5ODQgNS4zMTM1NiAxNC4zOTg0IDQuOTYwMVYyLjI0MDFDMTQuMzk4NCAxLjg4NjY0IDE0LjExMTkgMS42MDAxIDEzLjc1ODQgMS42MDAxWiIgZmlsbD0iI2ZmZiIvPgo8cGF0aCBkPSJNNCAxMkwxMiA0TDQgMTJaIiBmaWxsPSIjZmZmIi8%2BCjxwYXRoIGQ9Ik00IDEyTDEyIDQiIHN0cm9rZT0iI2ZmZiIgc3Ryb2tlLXdpZHRoPSIxLjUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPgo8L3N2Zz4K&logoColor=ffffff)](https://zread.ai/cmliu/edgetunnel)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/cmliu/edgetunnel)

---

## 📖 Project Overview

**edgetunnel** is an edge computing tunnel decryption solution built on the CF Workers/Pages platform. It efficiently handles network traffic with a powerful admin panel and flexible node configuration.

- 🖥️ **Demo Site**: [https://EDT-Pages.github.io/admin](https://EDT-Pages.github.io/admin)

### ✨ Core Features

- 🛡️ **Protocol Support**: Supports VLESS, Trojan, Shadowsocks and other mainstream protocols with deep encryption integration.
- 📊 **Admin Panel**: Built-in visual backend with real-time configuration, log viewing, and traffic statistics.
- 🛠️ **Flexible Deployment**: Fully supports CF Workers and CF Pages (GitHub / Upload).
- 🔄 **Subscription System**: Built-in auto subscription generation and obfuscation conversion, compatible with major clients (Clash, Sing-box, Surge, etc.).
- ⚡ **Performance**: Supports custom ProxyIP, SOCKS5/HTTP chain proxy, and optimal API for network optimization.
- 🌐 **Multi-Platform**: Fully compatible with Windows, Android, iOS, MacOS, and various router firmware.

---

## 💡 Quick Deployment

> The Rust worker deploys through Wrangler (`worker-build` compiles the crate to WASM). The old "paste JS into the editor" and Pages `_worker.js` upload flows no longer apply — deploy as a Worker:

```bash
# 1. Clone, install toolchain + wrangler
git clone https://github.com/cmliu/edgetunnel.git && cd edgetunnel
rustup target add wasm32-unknown-unknown
cargo install worker-build
npm install

# 2. Set secrets/vars (ADMIN is required)
npx wrangler secret put ADMIN        # or add [vars] in wrangler.toml

# 3. Create a KV namespace and put its id in wrangler.toml [[kv_namespaces]] (binding KV)
npx wrangler kv namespace create KV

# 4. Deploy
npm run deploy
```

Then bind a custom domain (Workers **Settings → Domains & Routes**) and visit `https://<your-domain>/admin`.

For local development see [Development](#-development-rust) below.

---

## 🔧 Environment Variables

| Variable | Required | Example | Description |
| :--- | :---: | :--- | :--- |
| **ADMIN** | ✅ | `123456` | Admin panel login password |
| **KEY** | ❌ | `CMLiussss` | Quick subscription path key, visit `/CMLiussss` to get nodes quickly |
| **UUID** | ❌ | `90cd4a77-141a-43c9-991b-08263cfe9c10` | Force fixed UUID, only supports **UUIDv4** format |
| **PROXYIP** | ❌ | `proxyip.cmliussss.net:443` | Global custom proxy IP |
| **URL** | ❌ | `https://cloudflare-error-page-3th.pages.dev` | Default homepage disguise address (can be a URL or `1101`) |
| **GO2SOCKS5** | ❌ | `blog.cmliussss.com`,`*.ip111.cn`,`*google.com` | Force SOCKS5 list (`*` for global, domains comma-separated) |
| **DEBUG** | ❌ | `1` or `true` | **Developer mode**, default **off** (console.log), set to `1` or `true` to **enable** |
| **OFF_LOG** | ❌ | `1` or `true` | Default **on** for KV logging, set to `1` or `true` to **disable** |
| **BEST_SUB** | ❌ | `1` or `true` | Default **off** as **optimal subscription generator**, set to `1` or `true` to **enable** |
| **PRELOAD_RACE_DIAL** | ❌ | `1` or `true` | Default **off** for **preload race dial**, set to `1` or `true` to **enable** |
| **TCP_CONCURRENT_DIAL** | ❌ | `2` | **TCP concurrent dial count**, default `2`; no longer auto-reduces for China Mobile networks |
| **PROXY_CONCURRENT_DIAL** | ❌ | `1` | **Proxy concurrent dial count**, default `1`; higher = faster connection but more frequent IP switching |

---

## 🔧 Advanced Tips

To modify the **TOKEN in subscription URL** and **UUID for node verification**, modify the variables:
1. Change `ADMIN` or `KEY` variable values to randomly modify the **TOKEN in subscription URL** and **UUID for node verification**.
2. Set the `UUID` variable to force fix the **TOKEN in subscription URL** and **UUID for node verification** (must be **UUIDv4** format).

This tool supports dynamic switching of proxy methods via **PATH**:

- Specify `PROXYIP` example:
   ```url
   /proxyip=proxyip.cmliussss.net
   /?proxyip=proxyip.cmliussss.net
   ```

- Specify `SOCKS5` example:
   ```url
   /socks5=user:password@127.0.0.1:1080
   /?socks5=user:password@127.0.0.1:1080
   /socks://dXNlcjpwYXNzd29yZA==@127.0.0.1:1080 (activates global SOCKS5 by default)
   /socks5://user:password@127.0.0.1:1080 (activates global SOCKS5 by default)
   ```

- Specify `HTTP Proxy` example:
   ```url
   /http=user:password@127.0.0.1:1080
   /http://user:password@127.0.0.1:8080 (activates global SOCKS5 by default)
   ```

- Specify `Trojan fallback` example (for self-built scenarios, Trojan inbound only; fallback service must use same password, non-WebSocket, non-TLS; UDP is forwarded to fallback with excellent performance):
   ```url
   /trojan=1.1.1.1:1234
   ```

---

## 🛠 Development (Rust)

Requires a Rust toolchain with the `wasm32-unknown-unknown` target and [`worker-build`](https://crates.io/crates/worker-build):

```bash
rustup target add wasm32-unknown-unknown
cargo install worker-build
npm install            # provides wrangler

cargo test             # translated JS test-suite (crypto/protocol/vmess/subscription/transport framing, ...)
cargo fmt --check      # formatting (optional)

npm run dev            # worker-build --release && wrangler dev --local --local-protocol=https
npm run deploy:dry     # dry-run bundle validation
npm run deploy         # wrangler deploy (uses the [build] command in wrangler.toml)
```

**Layout**: pure logic (protocol parsing, crypto, VMess/Shadowsocks AEAD, subscription generation, config building, DoH parsing) lives in top-level modules under `src/` and is unit-tested natively; Workers-only I/O (fetch entry, WebSocket/XHTTP/gRPC handlers, TCP dialing, DNS/subscription network calls) lives in `src/wasm/` behind `cfg(target_arch = "wasm32")`.

**Known divergences from the JS tree**

- The unreachable JS duplicates (`src/proxy/*`, `src/transport/*`, `src/app/*`, `src/features/*`, `src/common/*` — an Xray-layout tree never imported by the worker entry) were not ported.
- Chain proxies: SOCKS5 and HTTP/HTTPS CONNECT are supported (path/query forms from `proxy/config.js`). HTTPS chain proxies use the Workers runtime TLS (`secureTransport: on`) instead of the JS hand-rolled TLS client (which never verified certificates); TURN/SSTP chain types are parsed but have no dialer (they were unreachable in the JS tree as well).
- VMess-over-WS speedtest replies are generated from the decrypted first body chunk (the JS fed still-encrypted bytes into the speedtest handler, so it never responded).
- XHTTP/gRPC VMess body handling mirrors the JS (first-packet-only decryption attempts; later chunks are forwarded raw), including its quirks.
- The seeded shuffle in proxy-IP resolution and cross-URL ordering in optimal-API fetching use deterministic equivalents (the JS results depend on engine sort internals / completion timing).

---

## 💻 Client Compatibility

| Platform | Recommended Clients |
| :--- | :--- |
| **Windows** | [v2rayN](https://github.com/2dust/v2rayN/releases), [Hiddify](https://github.com/hiddify/hiddify-app/releases), [FlClash](https://github.com/chen08209/FlClash/releases), [mihomo-party](https://github.com/mihomo-party-org/clash-party/releases), [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases), [Clashmi](https://github.com/KaringX/clashmi/releases), [FlyClash](https://github.com/GtxFury/FlyClash/releases), [Karing](https://github.com/KaringX/karing/releases), [Bettbox](https://github.com/appshubcc/Bettbox/releases) |
| **Android** | [v2rayNG](https://github.com/2dust/v2rayNG/releases), [ClashMetaForAndroid](https://github.com/MetaCubeX/ClashMetaForAndroid/releases/), [FlClash](https://github.com/chen08209/FlClash/releases), [Clashmi](https://github.com/KaringX/clashmi/releases), [Hiddify](https://github.com/hiddify/hiddify-app/releases), [NekoBox](https://github.com/MatsuriDayo/NekoBoxForAndroid/releases), [FlyClash](https://github.com/GtxFury/FlyClash/releases), [Karing](https://github.com/KaringX/karing/releases), [Bettbox](https://github.com/appshubcc/Bettbox/releases) |
| **iOS** | Surge, Shadowrocket, Stash, [Hiddify](https://github.com/hiddify/hiddify-app/releases), Loon, Egern, [Clashmi](https://clashmi.app/download), [Karing](https://karing.app/), Quantumult X |
| **macOS** | [FlClash](https://github.com/chen08209/FlClash/releases), [mihomo-party](https://github.com/mihomo-party-org/clash-party/releases), [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev/releases), Surge, [Clashmi](https://clashmi.app/download), [Karing](https://karing.app/), [FlyClash](https://github.com/GtxFury/FlyClash/releases) |
| **HarmonyOS** | [ClashBox](https://github.com/xiaobaigroup/ClashBox/releases) |

---

## ⭐ Project Popularity

![Stargazers over time](https://github.com/cmliu/cmliu/blob/main/star/edgetunnel.svg)

---

## 🙏 Special Thanks
### 💖 Sponsor Support - Cloud servers maintaining [subscription conversion service](https://sub.cmliussss.net/)
- [Yuusei Network](https://yuusei.io/)
- [VMRack](https://www.vmrack.net?ref_code=5Zk7eNhbgL7)

### 🛠 Open Source References
- [zizifn/edgetunnel](https://github.com/zizifn/edgetunnel)
- [3Kmfi6HP/EDtunnel](https://github.com/6Kmfi6HP/EDtunnel)
- [SHIJS1999/cloudflare-worker-vless-ip](https://github.com/SHIJS1999/cloudflare-worker-vless-ip)
- [Stanley-baby](https://github.com/Stanley-baby)
- [ACL4SSR](https://github.com/ACL4SSR/ACL4SSR/tree/master/Clash/config)
- [Stock God](https://t.me/CF_NAT/38889)
- [Workers/Pages Metrics](https://t.me/zhetengsha/3382)
- [Freeloader](https://t.me/bestcfipas)
- [Mingyu](https://github.com/ymyuuu/workers-vless)
- [ToiCF/CF-Workers-HTTPS](https://github.com/ToiCF/CF-Workers-HTTPS)
- [ToiCF/CF-Workers-TURN](https://github.com/ToiCF/CF-Workers-TURN)
- [ToiCF/CF-Workers-SoftEther](https://github.com/ToiCF/CF-Workers-SoftEther)
- [eooce](https://github.com/eooce/Cloudflare-proxy)
- [Sukka](https://ip.skk.moe/)
- [zhangtaile](https://github.com/cmliu/edgetunnel/pull/999)
- [1345695](https://github.com/1345695/edcloudwasm)
- [ToiCF/GrainTCP](https://github.com/ToiCF/GrainTCP)
- [xream](https://github.com/cmliu/edgetunnel/pull/1359)

---

## ⚠️ Disclaimer

1. This project ("edgetunnel") is intended solely for **educational, scientific research, and personal security testing** purposes.
2. Users must strictly comply with local laws and regulations when downloading or using this project's code.
3. The author **cmliu** is not responsible for any actions or consequences resulting from misuse of this project's code.
4. This project is not responsible for any direct or indirect damages caused by the use of the code.
5. It is recommended to delete all deployments of this project within 24 hours after testing.

---

**If you find this project helpful, please give us a Star 🌟 — it's the greatest encouragement!**
