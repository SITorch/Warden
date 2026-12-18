//! net_canon.rs — Canonical network address & endpoint normalization shared
//! across IoC matching, quarantine, wire-tap DNS pinning, DoH detection,
//! network defense, and socket inventory.

use std::net::{IpAddr, Ipv6Addr};

/// Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into canonical `IpAddr::V4` so
/// dual-stack sockets, BPF ring events, CIDRs, and allowlists compare identically.
#[inline]
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Strip surrounding `[...]` brackets, optional `%scope` zone ID, and
/// whitespace, then parse & canonicalize an IP literal (`::ffff:a.b.c.d` -> `a.b.c.d`).
pub fn parse_canonical_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let no_zone = unbracketed.split('%').next().unwrap_or(unbracketed);
    if let Ok(ip) = no_zone.parse::<IpAddr>() {
        return Some(canonicalize_ip(ip));
    }
    if let Ok(v6) = no_zone.parse::<Ipv6Addr>() {
        return Some(canonicalize_ip(IpAddr::V6(v6)));
    }
    None
}

/// Canonicalize an IP literal string if parseable (e.g. `"[::ffff:1.1.1.1]"` -> `"1.1.1.1"`).
pub fn canonicalize_ip_str(raw: &str) -> Option<String> {
    parse_canonical_ip(raw).map(|ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_ipv4_mapped_and_bracketed_zone_literals() {
        assert_eq!(
            canonicalize_ip_str("[::ffff:192.0.2.10]").as_deref(),
            Some("192.0.2.10")
        );
        assert_eq!(
            canonicalize_ip_str("fe80::1%eth0").as_deref(),
            Some("fe80::1")
        );
        assert_eq!(
            canonicalize_ip_str("203.0.113.5").as_deref(),
            Some("203.0.113.5")
        );
        assert!(parse_canonical_ip("not-an-ip").is_none());
    }
}
