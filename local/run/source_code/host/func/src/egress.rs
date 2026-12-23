//! 受控出站 HTTP 客户端：
//! - 强制 HTTPS + 443 端口 + 域名白名单校验（内置主流链 RPC/API + 数据库自定义白名单）
//! - IPv4/IPv6 私网/回环/链路本地/CGNAT/ULA/IPv4-mapped IPv6 全量拦截
//! - DNS Pinning：先解析并校验全部 IP，再通过 `resolve_to_addrs` 钉死连接地址
//! - 严格禁止自动跟随 3xx 重定向（防 302 SSRF 绕过）

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Client;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use url::Url;

pub const BUILTIN_EGRESS_DOMAINS: &[&str] = &[
    "blockstream.info",
    "mempool.space",
    "ethereum-rpc.publicnode.com",
    "arb1.arbitrum.io",
    "bsc-rpc.publicnode.com",
    "polygon-bor-rpc.publicnode.com",
    "optimism-rpc.publicnode.com",
    "base-rpc.publicnode.com",
    "api.trongrid.io",
    "api.mainnet-beta.solana.com",
];

#[derive(Debug, Clone)]
pub struct EgressResponse {
    pub status: u16,
    pub body: String,
}

impl EgressResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

const MAX_EGRESS_BODY_BYTES: usize = 1_048_576;

pub fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] >= 240)
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped_v4);
            }
            let s = v6.segments();
            // Deprecated IPv4-compatible IPv6 ::a.b.c.d
            let ipv4_compat = s[0..6] == [0, 0, 0, 0, 0, 0] && !(s[6] == 0 && s[7] <= 1);
            // NAT64 well-known 64:ff9b::/96 & local-use 64:ff9b:1::/48
            let nat64 = (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0])
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001);
            // 6to4 2002::/16, Teredo 2001::/32, Documentation 2001:db8::/32, Site-local fec0::/10
            let special_v6 = s[0] == 0x2002
                || (s[0] == 0x2001 && (s[1] == 0x0000 || s[1] == 0x0db8))
                || ((s[0] & 0xffc0) == 0xfec0);
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((s[0] & 0xfe00) == 0xfc00)
                || ((s[0] & 0xffc0) == 0xfe80)
                || ipv4_compat
                || nat64
                || special_v6
        }
    }
}

pub fn is_valid_custom_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty()
        || d.len() > 253
        || d.contains('*')
        || d == "localhost"
        || d.ends_with(".localhost")
        || d.ends_with(".local")
        || d.ends_with(".internal")
        || d.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub fn domain_allowed(host: &str, extra_domains: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let matches_rule = |rule: &str| {
        let r = rule.trim().trim_end_matches('.').to_ascii_lowercase();
        if r.is_empty() {
            return false;
        }
        if let Some(suffix) = r.strip_prefix("*.") {
            h == suffix || h.ends_with(&format!(".{suffix}"))
        } else {
            h == r
        }
    };
    BUILTIN_EGRESS_DOMAINS.iter().any(|d| matches_rule(d))
        || extra_domains.iter().any(|d| matches_rule(d))
}

pub fn validate_url_and_domain(
    raw: &str,
    extra_domains: &[String],
) -> Result<(Url, String, u16), String> {
    let url = Url::parse(raw.trim()).map_err(|e| format!("URL 无效: {e}"))?;
    let scheme = url.scheme();
    if scheme != "https" {
        return Err(format!("出站策略仅允许 HTTPS 协议，拒绝: {scheme}"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| "URL 缺少主机名".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return Err(format!("出站策略禁止直接访问 IP 字面量: {host}"));
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(format!("出站策略禁止访问本地域名: {host}"));
    }
    if !domain_allowed(&host, extra_domains) {
        return Err(format!("目标域名不在出站白名单内: {host}"));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    if port != 443 {
        return Err(format!("出站策略仅允许 443 端口，拒绝端口: {port}"));
    }
    Ok((url, host, port))
}

/// RFC 2544 (198.18.0.0/15) 广泛用于局域网透明代理（Clash/Mihomo/Surge TUN）Fake-IP 池；
/// 仅在目标域名已通过 HTTPS:443 + 显式域名白名单校验且启用 TLS 证书校验的 `resolve_and_pin` 阶段放行。
pub fn is_transparent_proxy_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

pub async fn resolve_and_pin(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS 解析失败({host}): {e}"))?;
    let mut pinned = Vec::new();
    for addr in addrs {
        if is_forbidden_ip(addr.ip()) && !is_transparent_proxy_fake_ip(addr.ip()) {
            return Err(format!(
                "目标域名 {host} 解析到被拦截的私网/保留 IP: {}",
                addr.ip()
            ));
        }
        pinned.push(addr);
    }
    if pinned.is_empty() {
        return Err(format!("DNS 未返回有效公网地址: {host}"));
    }
    pinned.sort_by_key(|a| a.is_ipv6());
    Ok(pinned)
}

fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    let mut depth = 0usize;
    while let Some(src) = cur {
        if depth >= 4 {
            break;
        }
        let s = src.to_string();
        if !s.is_empty() && parts.last().map(String::as_str) != Some(s.as_str()) {
            parts.push(s);
        }
        cur = src.source();
        depth += 1;
    }
    parts.join(": ")
}

#[derive(Clone, Default)]
pub struct EgressClient;

impl EgressClient {
    pub fn new() -> Self {
        Self
    }

    fn build_headers(headers: &[(&str, &str)]) -> HeaderMap {
        let mut hmap = HeaderMap::new();
        for (k, v) in headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                hmap.insert(hn, hv);
            }
        }
        hmap
    }

    async fn read_bounded_body(mut resp: reqwest::Response) -> Result<String, String> {
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("读取出站响应体失败: {e}"))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_EGRESS_BODY_BYTES {
                return Err("出站响应体超过 1 MiB 安全上限".to_string());
            }
            buf.extend_from_slice(&chunk);
        }
        String::from_utf8(buf).map_err(|_| "出站响应体不是有效 UTF-8".to_string())
    }

    pub async fn post_json(
        &self,
        raw_url: &str,
        extra_domains: &[String],
        headers: &[(&str, &str)],
        body: String,
    ) -> Result<EgressResponse, String> {
        self.request_json(
            reqwest::Method::POST,
            raw_url,
            extra_domains,
            headers,
            Some(body),
        )
        .await
    }

    pub async fn request_json(
        &self,
        method: reqwest::Method,
        raw_url: &str,
        extra_domains: &[String],
        headers: &[(&str, &str)],
        body: Option<String>,
    ) -> Result<EgressResponse, String> {
        let (url, host, port) = validate_url_and_domain(raw_url, extra_domains)?;
        let pinned_addrs = resolve_and_pin(&host, port).await?;

        let client = Client::builder()
            .no_proxy()
            .user_agent("easywallet/0.2")
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host, &pinned_addrs)
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| format!("构建出站客户端失败: {e}"))?;

        let mut hmap = Self::build_headers(headers);
        hmap.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );

        let mut req_builder = client.request(method, url).headers(hmap);
        if let Some(payload) = body {
            req_builder = req_builder.body(payload);
        }

        let resp = req_builder
            .send()
            .await
            .map_err(|e| format!("出站请求失败: {}", format_error_chain(&e)))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(format!("出站策略拦截不受控 3xx 重定向 (HTTP {status})"));
        }
        let resp_body = Self::read_bounded_body(resp).await?;
        Ok(EgressResponse {
            status,
            body: resp_body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn blocks_private_and_special_ips() {
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1))));
        assert!(is_forbidden_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_forbidden_ip(IpAddr::V6("fc00::1".parse().unwrap())));
        assert!(is_forbidden_ip(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(is_forbidden_ip(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())));
        assert!(is_forbidden_ip(IpAddr::V6("::ffff:169.254.169.254".parse().unwrap())));
        assert!(is_forbidden_ip(IpAddr::V6("64:ff9b::127.0.0.1".parse().unwrap())));
        assert!(is_forbidden_ip(IpAddr::V6("2002:7f00:0001::1".parse().unwrap())));
        assert!(is_forbidden_ip(IpAddr::V6("2001:db8::1".parse().unwrap())));
        assert!(!is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[test]
    fn validates_custom_domains_strictly() {
        assert!(is_valid_custom_domain("rpc.custom-wallet.org"));
        assert!(!is_valid_custom_domain("localhost"));
        assert!(!is_valid_custom_domain("foo.localhost"));
        assert!(!is_valid_custom_domain("*.example.org"));
        assert!(!is_valid_custom_domain("intranet"));
        assert!(!is_valid_custom_domain("127.0.0.1"));
        assert!(!is_valid_custom_domain("-bad.example.org"));
    }

    #[test]
    fn enforces_domain_whitelist_and_https() {
        assert!(validate_url_and_domain("https://blockstream.info/api/blocks/tip/height", &[]).is_ok());
        assert!(validate_url_and_domain("https://ethereum-rpc.publicnode.com", &[]).is_ok());
        assert!(validate_url_and_domain("http://ethereum-rpc.publicnode.com", &[]).is_err());
        assert!(validate_url_and_domain("https://evil.example.com/steal", &[]).is_err());
        assert!(validate_url_and_domain("https://127.0.0.1/rpc", &[]).is_err());
        assert!(validate_url_and_domain("https://blockstream.info:8443/api", &[]).is_err());
        let extra = vec!["rpc.custom-wallet.org".to_string()];
        assert!(validate_url_and_domain("https://rpc.custom-wallet.org", &extra).is_ok());
    }
}
