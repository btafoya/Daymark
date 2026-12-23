//! Outbound-fetch guard for user- or admin-supplied URLs (ICS subscriptions,
//! webhook delivery). Allowlist of globally routable unicast addresses; the
//! vetted addresses are pinned into the client so a second DNS lookup cannot
//! swap in an internal target (DNS rebinding), and redirects are never followed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn v4_allowed(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0 // 0.0.0.0/8 this-host
        || a == 10
        || (a == 100 && (64..=127).contains(&b)) // CGNAT
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // TEST-NET-1
        || (a == 192 && b == 88 && c == 99) // 6to4 relay (deprecated)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || (a == 198 && b == 51 && c == 100) // TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // TEST-NET-3
        || a >= 224) // multicast, reserved, broadcast
}

fn v6_allowed(ip: Ipv6Addr) -> bool {
    // ::ffff:a.b.c.d and ::a.b.c.d reach the embedded IPv4 host; also
    // catches :: and ::1 (0.0.0.0, 0.0.0.1 → 0/8).
    if let Some(v4) = ip.to_ipv4() {
        return v4_allowed(v4);
    }
    let s = ip.segments();
    !(s[0] & 0xfe00 == 0xfc00 // fc00::/7 unique local
        || s[0] & 0xffc0 == 0xfe80 // fe80::/10 link-local
        || s[0] & 0xffc0 == 0xfec0 // fec0::/10 site-local (deprecated)
        || s[0] & 0xff00 == 0xff00 // multicast
        || (s[0] == 0x0064 && s[1] == 0xff9b) // 64:ff9b::/96 and 64:ff9b:1::/48 NAT64
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard
        || s[0] == 0x2002 // 6to4
        || (s[0] == 0x2001 && s[1] & 0xfe00 == 0) // 2001::/23 incl. Teredo
        || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
}

/// True when an address may be fetched: globally routable unicast only.
pub fn ip_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_allowed(v4),
        IpAddr::V6(v6) => v6_allowed(v6),
    }
}

/// Fail-fast check for IP-literal hosts at input time. Domain names are
/// vetted at fetch time by [`guarded_client`].
pub fn check_literal(url: &reqwest::Url) -> Result<(), String> {
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => return Ok(()),
    };
    if ip_allowed(ip) {
        Ok(())
    } else {
        Err(format!("host address {ip} is not allowed"))
    }
}

/// Builds a one-URL client: no redirects, and the host pinned to the addresses
/// vetted here. `allow_private` skips the address check (operator opt-in for
/// admin-configured targets); pinning and no-redirect still apply.
pub async fn guarded_client(
    url: &reqwest::Url,
    timeout: std::time::Duration,
    allow_private: bool,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    let port = url.port_or_known_default().unwrap_or(80);
    let addrs: Vec<SocketAddr> = match url.host() {
        None => return Err("URL has no host".into()),
        Some(url::Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(url::Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(url::Host::Domain(domain)) => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
                .await
                .map_err(|e| format!("resolving {domain}: {e}"))?
                .collect();
            if addrs.is_empty() {
                return Err(format!("remote host {domain} did not resolve"));
            }
            builder = builder.resolve_to_addrs(domain, &addrs);
            addrs
        }
    };
    if !allow_private
        && let Some(blocked) = addrs.iter().map(|a| a.ip()).find(|ip| !ip_allowed(*ip))
    {
        return Err(format!(
            "remote host resolves to a blocked address ({blocked})"
        ));
    }
    builder.build().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> bool {
        ip_allowed(s.parse().unwrap())
    }

    #[test]
    fn allows_public_addresses() {
        assert!(p("93.184.216.34"));
        assert!(p("8.8.8.8"));
        assert!(p("100.63.255.255")); // just below CGNAT
        assert!(p("100.128.0.1")); // just above CGNAT
        assert!(p("172.32.0.1"));
        assert!(p("198.17.0.1"));
        assert!(p("198.20.0.1"));
        assert!(p("2606:2800:220:1:248:1893:25c8:1946"));
        assert!(p("2a00:1450:4001:81b::200e"));
        assert!(p("::ffff:93.184.216.34")); // mapped public stays public
    }

    #[test]
    fn blocks_classic_private_targets() {
        for s in [
            "127.0.0.1",
            "127.1.2.3",
            "10.1.2.3",
            "172.16.0.9",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "fc00::1",
        ] {
            assert!(!p(s), "{s} must be blocked");
        }
    }

    #[test]
    fn blocks_this_host_range() {
        assert!(!p("0.0.0.1"));
        assert!(!p("0.1.2.3"));
        assert!(!p("0.255.255.255"));
    }

    #[test]
    fn blocks_ipv4_mapped_and_compatible_ipv6() {
        assert!(!p("::ffff:7f00:1"));
        assert!(!p("::ffff:127.0.0.1"));
        assert!(!p("::ffff:a9fe:a9fe"));
        assert!(!p("::ffff:169.254.169.254"));
        assert!(!p("::ffff:10.0.0.1"));
        assert!(!p("::127.0.0.1")); // IPv4-compatible
        assert!(!p("::ffff:0:0")); // mapped 0.0.0.0
    }

    #[test]
    fn blocks_special_use_ranges() {
        for s in [
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "fec0::1",
            "ff02::1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::7f00:1",
            "2002:7f00:1::1", // 6to4 embedding 127.0.0.1
            "2001::1",        // Teredo
            "2001:db8::1",
            "100::1",
        ] {
            assert!(!p(s), "{s} must be blocked");
        }
    }

    #[test]
    fn literal_check_covers_bracketed_ipv6() {
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        assert!(check_literal(&u("http://[::ffff:7f00:1]:8080/x.ics")).is_err());
        assert!(check_literal(&u("http://0.0.0.1/x.ics")).is_err());
        assert!(check_literal(&u("http://127.0.0.1/x.ics")).is_err());
        assert!(check_literal(&u("http://93.184.216.34/x.ics")).is_ok());
        assert!(check_literal(&u("https://example.com/x.ics")).is_ok()); // domain: vetted at fetch
    }

    #[tokio::test]
    async fn guarded_client_rejects_blocked_literals_and_domains() {
        let t = std::time::Duration::from_secs(1);
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        assert!(
            guarded_client(&u("http://[::ffff:7f00:1]:9/x"), t, false)
                .await
                .is_err()
        );
        assert!(
            guarded_client(&u("http://localhost:9/x"), t, false)
                .await
                .is_err()
        );
        // operator opt-in lets private targets through
        assert!(
            guarded_client(&u("http://127.0.0.1:9/x"), t, true)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn guarded_client_does_not_follow_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let url = reqwest::Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let client = guarded_client(&url, std::time::Duration::from_secs(5), true)
            .await
            .unwrap();
        let resp = client.get(url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
    }
}
