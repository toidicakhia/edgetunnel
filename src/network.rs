//! Network helpers ported from `src/utils/network.js`.
//! `is_destination_safe` intentionally reproduces the JS check list exactly,
//! including its gaps (do not "fix" with `IpAddr::is_global`).

use crate::helpers::js_trim;
use url::Url;

/// `stripIPv6Brackets(hostname)`.
pub fn strip_ipv6_brackets(hostname: &str) -> String {
    let host = js_trim(hostname);
    if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        host[1..host.len() - 1].to_string()
    } else {
        host.to_string()
    }
}

/// Loose IPv4 test used by `isIPv4` (`^\d{1,3}(\.\d{1,3}){3}$`, each <= 255).
pub fn is_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().map(|v| v <= 255).unwrap_or(false)
    })
}

/// Strict IPv4 grammar (JS regex `(25[0-5]|2[0-4]\d|[01]?\d?\d)` per octet):
/// 1-3 digits, value <= 255 (any such string matches one alternative).
fn is_strict_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().map(|v| v <= 255).unwrap_or(false)
    })
}

/// `isIPHostname`: strict IPv4 regex, else WHATWG-URL IPv6 probe.
pub fn is_ip_hostname(hostname: &str) -> bool {
    let host = strip_ipv6_brackets(hostname);
    if is_strict_ipv4(&host) {
        return true;
    }
    if !host.contains(':') {
        return false;
    }
    Url::parse(&format!("http://[{host}]/")).is_ok()
}

/// JS `Number(port)` integer check + range, then the exact block list.
pub fn is_destination_safe(address: &str, port: f64) -> bool {
    if !port.is_finite() || port.fract() != 0.0 || port < 1.0 || port > 65535.0 {
        return false;
    }
    let addr = strip_ipv6_brackets(js_trim(address)).to_lowercase();
    if addr.is_empty() {
        return false;
    }
    if addr == "localhost" || addr.ends_with(".local") || addr.ends_with(".internal") {
        return false;
    }
    // IPv4 loose-regex path: ^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$
    let parts: Vec<&str> = addr.split('.').collect();
    let ipv4_loose = parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()));
    if ipv4_loose {
        let o: Vec<u32> = parts.iter().map(|p| p.parse().unwrap_or(0)).collect();
        if o.iter().any(|&v| v > 255) {
            return false;
        }
        let (o1, o2) = (o[0], o[1]);
        if o1 == 127 || o1 == 10 || o1 == 0 || o1 >= 224 {
            return false;
        }
        if o1 == 192 && o2 == 168 {
            return false;
        }
        if o1 == 172 && (16..=31).contains(&o2) {
            return false;
        }
        if o1 == 169 && o2 == 254 {
            return false;
        }
        if o1 == 100 && (64..=127).contains(&o2) {
            return false;
        }
        return true;
    }
    if addr.contains(':') {
        // Loopback regex /^0*(:0*)*:1$/
        let loopback = addr == "::1" || addr == "0:0:0:0:0:0:0:1" || matches_loopback_regex(&addr);
        if loopback {
            return false;
        }
        if addr.starts_with("fe80:") {
            return false;
        }
        if addr.starts_with("fc") || addr.starts_with("fd") {
            return false;
        }
        // Unspecified /^0*(:0*)*$/ (with ':' present)
        let unspecified =
            addr == "::" || addr == "0:0:0:0:0:0:0:0" || addr.chars().all(|c| c == '0' || c == ':');
        if unspecified {
            return false;
        }
    }
    true
}

fn matches_loopback_regex(addr: &str) -> bool {
    // ^0*(:0*)*:1$
    if let Some(prefix) = addr.strip_suffix(":1") {
        prefix.chars().all(|c| c == '0' || c == ':')
    } else {
        false
    }
}

const ASN_CT: &[&str] = &["4134", "4809", "4811", "4812", "4815"];
const ASN_CP: &[&str] = &["4837", "4814", "9929", "17623", "17816"];
const ASN_CMCC: &[&str] = &["9808", "24400", "56040", "56041", "56044"];

/// `identifyISP` — cf fields are passed as plain strings (already lowercased
/// by the caller semantics: country/org are lowercased here).
pub fn identify_isp(
    country: Option<&str>,
    asn: Option<&str>,
    organization: Option<&str>,
) -> &'static str {
    let country_l = country.unwrap_or("").to_lowercase();
    if country_l != "cn" {
        return "cf";
    }
    let org = organization.unwrap_or("").to_lowercase();
    let ct_kw = ["chinanet", "chinatelecom", "cn2", "shtel"];
    let cmcc_kw = [
        "cmi",
        "cmnet",
        "chinamobile",
        "cmcc",
        "mobilecommunications",
    ];
    let cu_kw = [
        "china169",
        "chinaunicom",
        "cucc",
        "cncgroup",
        "cuii",
        "netcom",
    ];
    if ct_kw.iter().any(|k| org.contains(k)) {
        return "ct";
    }
    if cmcc_kw.iter().any(|k| org.contains(k)) {
        return "cmcc";
    }
    if cu_kw.iter().any(|k| org.contains(k)) {
        return "cu";
    }
    let asn_s = asn.unwrap_or("");
    if ASN_CT.contains(&asn_s) {
        return "ct";
    }
    if ASN_CP.contains(&asn_s) {
        return "cu";
    }
    if ASN_CMCC.contains(&asn_s) {
        return "cmcc";
    }
    "cf"
}
