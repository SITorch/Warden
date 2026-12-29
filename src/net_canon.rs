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

/// Strip surrounding `[...]` brackets, optional `%scope` zone ID (strictly on
/// genuine non-IPv4-mapped IPv6 literals per RFC 6874), and whitespace, then
/// parse & canonicalize an IP literal (`::ffff:a.b.c.d` -> `a.b.c.d`).
pub fn parse_canonical_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unbracketed = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.strip_suffix(']')?
    } else if trimmed.contains(']') {
        return None;
    } else {
        trimmed
    };
    if let Some((addr_part, zone)) = unbracketed.split_once('%') {
        // RFC 6874: non-empty zone ID with unreserved characters only; never allow
        // secondary '%' or zone suffixes on IPv4 or IPv4-mapped IPv6 literals.
        if zone.is_empty()
            || !zone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            return None;
        }
        let v6 = addr_part.parse::<Ipv6Addr>().ok()?;
        if v6.to_ipv4_mapped().is_some() {
            return None;
        }
        return Some(IpAddr::V6(v6));
    }
    let ip = unbracketed.parse::<IpAddr>().ok()?;
    Some(canonicalize_ip(ip))
}

/// Parse and canonicalize a CIDR string (`ip/prefix`).
///
/// For IPv4-mapped IPv6 CIDRs (`::ffff:a.b.c.d/N`):
/// - When `96 <= N <= 128`, converts to canonical IPv4 `(a.b.c.d, N - 96)`.
/// - When `N < 96`, preserves the full IPv6 address and prefix without underflow
///   or silent dropping.
pub fn parse_canonical_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let cidr = raw.trim();
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    if prefix_str.is_empty()
        || prefix_str.contains('/')
        || !prefix_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let prefix = prefix_str.parse::<u32>().ok()?;
    let ip = parse_canonical_ip(ip_str)?;
    if ip_str.contains(':') {
        let trimmed = ip_str.trim();
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        let addr_part = unbracketed.split('%').next().unwrap_or(unbracketed);
        let v6 = addr_part.parse::<Ipv6Addr>().ok()?;
        if prefix > 128 {
            return None;
        }
        if let Some(v4) = v6.to_ipv4_mapped() {
            if prefix >= 96 {
                return Some((IpAddr::V4(v4), (prefix - 96) as u8));
            }
            return Some((IpAddr::V6(v6), prefix as u8));
        }
        return Some((IpAddr::V6(v6), prefix as u8));
    }
    if prefix > 32 {
        return None;
    }
    Some((ip, prefix as u8))
}

/// Canonicalize an IP literal string if parseable (e.g. `"[::ffff:1.1.1.1]"` -> `"1.1.1.1"`).
pub fn canonicalize_ip_str(raw: &str) -> Option<String> {
    parse_canonical_ip(raw).map(|ip| ip.to_string())
}

/// Does an allow/deny rule entry (`ip`, `ip:port`, canonical or non-canonical,
/// optionally bracketed/whitespace-padded) match a resolved destination?
///
/// Raw string equality is preserved first for operators who list an opaque
/// destination verbatim; otherwise the entry is parsed as a `SocketAddr` or
/// canonical IP so `[::ffff:10.0.0.5]`, `2001:0db8::1`, and whitespace-padded
/// spellings compare identically to decoded destinations.
pub fn endpoint_matches_rule_entry(
    rule: &str,
    dest: Option<&str>,
    ip: Option<&str>,
    port: Option<u16>,
) -> bool {
    let trimmed = rule.trim();
    if trimmed.is_empty() {
        return false;
    }
    if dest.is_some_and(|d| d == trimmed) {
        return true;
    }
    if ip.is_some_and(|b| !b.is_empty() && b == trimmed) {
        return true;
    }
    let target_ip = ip.and_then(parse_canonical_ip);
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return target_ip == Some(canonicalize_ip(sa.ip())) && port == Some(sa.port());
    }
    if let Some(rule_ip) = parse_canonical_ip(trimmed) {
        return target_ip == Some(rule_ip);
    }
    false
}

/// Canonical destination-rule matching used by `deny_destinations`: endpoint/IP
/// entries via [`endpoint_matches_rule_entry`], plus CIDR entries (including
/// canonical IPv4/mapped-IPv6 cross-family prefix comparison).
pub fn destination_matches_rule_entry(
    rule: &str,
    dest: Option<&str>,
    ip: Option<&str>,
    port: Option<u16>,
) -> bool {
    if endpoint_matches_rule_entry(rule, dest, ip, port) {
        return true;
    }
    let trimmed = rule.trim();
    let Some(target_ip) = ip.and_then(parse_canonical_ip) else {
        return false;
    };
    let Some((net_ip, prefix)) = parse_canonical_cidr(trimmed) else {
        return false;
    };
    match (target_ip, net_ip) {
        (IpAddr::V4(t), IpAddr::V4(n)) => {
            let mask = if prefix == 0 {
                0u32
            } else if prefix >= 32 {
                u32::MAX
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(t) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(t), IpAddr::V6(n)) => {
            let mask = if prefix == 0 {
                0u128
            } else if prefix >= 128 {
                u128::MAX
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(t) & mask) == (u128::from(n) & mask)
        }
        // R36-T2-06: Match canonical IPv4 target against IPv6-mapped CIDRs (e.g. ::ffff:10.0.0.0/104).
        (IpAddr::V4(t), IpAddr::V6(n)) => {
            let mask = if prefix == 0 {
                0u128
            } else if prefix >= 128 {
                u128::MAX
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(t.to_ipv6_mapped()) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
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
            canonicalize_ip_str("[fe80::1%eth0]").as_deref(),
            Some("fe80::1")
        );
        assert_eq!(
            canonicalize_ip_str("203.0.113.5").as_deref(),
            Some("203.0.113.5")
        );
        assert!(parse_canonical_ip("not-an-ip").is_none());
    }

    #[test]
    fn rejects_invalid_zone_suffixes() {
        assert!(parse_canonical_ip("127.0.0.1%foo").is_none());
        assert!(parse_canonical_ip("::ffff:1.2.3.4%bar").is_none());
        assert!(parse_canonical_ip("fe80::1%").is_none());
        assert!(parse_canonical_ip("fe80::1%eth0%extra").is_none());
        assert!(parse_canonical_ip("fe80::1%bad zone").is_none());
        assert!(parse_canonical_ip("[fe80::1").is_none());
    }

    #[test]
    fn parses_canonical_cidrs_including_ipv4_mapped_below_96() {
        assert_eq!(
            parse_canonical_cidr("::ffff:192.0.2.0/120"),
            Some((IpAddr::V4("192.0.2.0".parse().unwrap()), 24))
        );
        assert_eq!(
            parse_canonical_cidr("::ffff:192.0.2.0/80"),
            Some((IpAddr::V6("::ffff:192.0.2.0".parse().unwrap()), 80))
        );
        assert_eq!(
            parse_canonical_cidr("198.51.100.0/24"),
            Some((IpAddr::V4("198.51.100.0".parse().unwrap()), 24))
        );
        assert!(parse_canonical_cidr("198.51.100.0/33").is_none());
        assert!(parse_canonical_cidr("::1/129").is_none());
        assert!(parse_canonical_cidr("127.0.0.1%foo/32").is_none());
    }
}
