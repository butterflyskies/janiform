//! The addresses a metadata fetch may reach (D59; the draft, section
//! 10.7): global unicast only, checked against IANA's IPv4 and IPv6
//! special-purpose registries.
//!
//! Refused, IPv4: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
//! `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`,
//! `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
//! `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`
//! (which holds `255.255.255.255`).
//!
//! Refused, IPv6: everything outside `2000::/3`, and inside it
//! `2001::/23`, `2001:db8::/32`, `2002::/16` and `3fff::/20`; but
//! `::ffff:0:0/96` (IPv4-mapped) and `64:ff9b::/96` (NAT64) are judged by
//! the IPv4 address in their last 32 bits.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use openidconnect::url::{Host, Url};

/// The refused IPv4 blocks, as (first address, prefix length).
const V4: &[(Ipv4Addr, u32)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// The refused IPv6 blocks inside `2000::/3`, as (first address, prefix
/// length).
const V6: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

/// `::ffff:0:0/96`, IPv4-mapped (RFC 4291, section 2.5.5.2), as its first
/// 96 bits.
const MAPPED: u128 = 0xffff;

/// `64:ff9b::/96`, the well-known NAT64 prefix (RFC 6052, section 2.1), as
/// its first 96 bits.
const NAT64: u128 = 0x0064_ff9b << 64;

/// Whether `addr`, `bits` long, lies in the block `base`/`len`.
fn within(addr: u128, base: u128, len: u32, bits: u32) -> bool {
    let shift = bits - len;
    addr >> shift == base >> shift
}

fn refused_v4(ip: Ipv4Addr) -> bool {
    let a = u128::from(u32::from(ip));
    V4.iter()
        .any(|&(base, len)| within(a, u128::from(u32::from(base)), len, 32))
}

fn refused_v6(ip: Ipv6Addr) -> bool {
    let a = u128::from(ip);
    // Judged by the IPv4 address in the last 32 bits; truncation keeps
    // exactly those bits.
    if a >> 32 == MAPPED || a >> 32 == NAT64 {
        return refused_v4(Ipv4Addr::from(a as u32));
    }
    // Global unicast is 2000::/3; everything outside it is refused.
    if a >> 125 != 0b001 {
        return true;
    }
    V6.iter()
        .any(|&(base, len)| within(a, u128::from(base), len, 128))
}

/// The address `url`'s host names when it is an IP literal, which no
/// resolver sees, so the id check and the transport check it here; `None`
/// for a domain or no host.
pub(crate) fn literal(url: &Url) -> Option<IpAddr> {
    match url.host()? {
        Host::Ipv4(a) => Some(IpAddr::V4(a)),
        Host::Ipv6(a) => Some(IpAddr::V6(a)),
        Host::Domain(_) => None,
    }
}

/// Whether a fetch must not connect to `ip`.
pub(crate) fn refused(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => refused_v4(a),
        IpAddr::V6(a) => refused_v6(a),
    }
}

/// Invariant 32 (tier 1), the address half: every refused block is
/// refused at both edges and its neighbours outside are not; mapped and
/// NAT64 forms follow the IPv4 address they embed; and `refused` agrees
/// with a bit-pattern oracle over random addresses.
///
/// The blocks are IANA's IPv4 and IPv6 special-purpose registries
/// (<https://www.iana.org/assignments/iana-ipv4-special-registry/>,
/// <https://www.iana.org/assignments/iana-ipv6-special-registry/>, both
/// last updated 2025-10-09, read 2026-11-02), with `224.0.0.0/4`
/// (multicast, RFC 5771) and, for IPv6, everything outside `2000::/3`
/// (global unicast, RFC 4291 section 2.4) added: D59. Where the registry
/// marks an assignment inside a refused block globally reachable
/// (`192.0.0.9`, `192.0.0.10`, `2001:1::1` and others), the block is
/// refused whole; that is D59's choice, not the registry's.
///
/// Mutant to record once the table is built: the IPv4-mapped check
/// removed, so `::ffff:127.0.0.1` passes as an address outside the
/// table (`v4_mapped_and_nat64_follow_the_embedded_v4`).
#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::refused;

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().unwrap())
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    /// Each refused block: its first and last address, and the addresses
    /// just outside it, `None` where the neighbour is itself refused.
    /// Written out by hand from the registries, not computed.
    const V4_EDGES: &[(&str, &str, Option<&str>, Option<&str>)] = &[
        ("0.0.0.0", "0.255.255.255", None, Some("1.0.0.0")),
        (
            "10.0.0.0",
            "10.255.255.255",
            Some("9.255.255.255"),
            Some("11.0.0.0"),
        ),
        (
            "100.64.0.0",
            "100.127.255.255",
            Some("100.63.255.255"),
            Some("100.128.0.0"),
        ),
        (
            "127.0.0.0",
            "127.255.255.255",
            Some("126.255.255.255"),
            Some("128.0.0.0"),
        ),
        (
            "169.254.0.0",
            "169.254.255.255",
            Some("169.253.255.255"),
            Some("169.255.0.0"),
        ),
        (
            "172.16.0.0",
            "172.31.255.255",
            Some("172.15.255.255"),
            Some("172.32.0.0"),
        ),
        (
            "192.0.0.0",
            "192.0.0.255",
            Some("191.255.255.255"),
            Some("192.0.1.0"),
        ),
        (
            "192.0.2.0",
            "192.0.2.255",
            Some("192.0.1.255"),
            Some("192.0.3.0"),
        ),
        (
            "192.88.99.0",
            "192.88.99.255",
            Some("192.88.98.255"),
            Some("192.88.100.0"),
        ),
        (
            "192.168.0.0",
            "192.168.255.255",
            Some("192.167.255.255"),
            Some("192.169.0.0"),
        ),
        (
            "198.18.0.0",
            "198.19.255.255",
            Some("198.17.255.255"),
            Some("198.20.0.0"),
        ),
        (
            "198.51.100.0",
            "198.51.100.255",
            Some("198.51.99.255"),
            Some("198.51.101.0"),
        ),
        (
            "203.0.113.0",
            "203.0.113.255",
            Some("203.0.112.255"),
            Some("203.0.114.0"),
        ),
        (
            "224.0.0.0",
            "239.255.255.255",
            Some("223.255.255.255"),
            None,
        ),
        ("240.0.0.0", "255.255.255.255", None, None),
    ];

    const V6_EDGES: &[(&str, &str, Option<&str>, Option<&str>)] = &[
        // Outside 2000::/3, below it.
        (
            "::",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            None,
            Some("2000::"),
        ),
        (
            "2001::",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            Some("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            Some("2001:200::"),
        ),
        (
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            Some("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff"),
            Some("2001:db9::"),
        ),
        (
            "2002::",
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Some("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            Some("2003::"),
        ),
        (
            "3fff::",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
            Some("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            Some("3fff:1000::"),
        ),
        // Outside 2000::/3, above it.
        (
            "4000::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            Some("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            None,
        ),
    ];

    /// Registry entries outside `2000::/3`, each refused by that rule:
    /// named so a reader can find each block of the registry here.
    const V6_MEMBERS: &[&str] = &[
        "::1",                // loopback
        "::",                 // unspecified
        "100::",              // discard-only, 100::/64
        "100:0:0:1::1",       // dummy prefix, 100:0:0:1::/64
        "64:ff9b:1::808:808", // local-use NAT64, 64:ff9b:1::/48: not followed
        "5f00::1",            // SRv6 SIDs, 5f00::/16
        "fc00::1",            // unique-local
        "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "fe80::1", // link-local
        "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "ff02::1",    // multicast
        "::808:808",  // deprecated IPv4-compatible: not followed
        "2001:1::1",  // PCP anycast: globally reachable, refused with 2001::/23
        "2001:20::1", // ORCHIDv2: likewise
    ];

    #[test]
    fn every_special_use_range_is_refused_at_both_edges() {
        for (table, parse) in [
            (V4_EDGES, v4 as fn(&str) -> IpAddr),
            (V6_EDGES, v6 as fn(&str) -> IpAddr),
        ] {
            for (first, last, before, after) in table {
                assert!(refused(parse(first)), "{first} is refused");
                assert!(refused(parse(last)), "{last} is refused");
                for out in [before, after].into_iter().flatten() {
                    assert!(
                        !refused(parse(out)),
                        "{out}, outside {first}..{last}, is not"
                    );
                }
            }
        }
        for m in V6_MEMBERS {
            assert!(refused(v6(m)), "{m} is refused");
        }
        // Controls: ordinary global addresses.
        for ok in ["1.1.1.1", "8.8.8.8", "93.184.215.14", "223.255.255.255"] {
            assert!(!refused(v4(ok)), "{ok}");
        }
        for ok in ["2606:4700::1111", "2a00:1450:4001::1"] {
            assert!(!refused(v6(ok)), "{ok}");
        }
    }

    #[test]
    fn v4_mapped_and_nat64_follow_the_embedded_v4() {
        for (refused_v4, global_v4) in [
            ("127.0.0.1", "8.8.8.8"),
            ("10.0.0.1", "1.1.1.1"),
            ("169.254.169.254", "93.184.215.14"),
            ("0.0.0.0", "223.255.255.255"),
            ("255.255.255.255", "100.128.0.0"),
        ] {
            let (r, g): (Ipv4Addr, Ipv4Addr) =
                (refused_v4.parse().unwrap(), global_v4.parse().unwrap());
            assert!(refused(IpAddr::V6(r.to_ipv6_mapped())), "::ffff:{r}");
            assert!(!refused(IpAddr::V6(g.to_ipv6_mapped())), "::ffff:{g}");
            assert!(refused(IpAddr::V6(nat64(r))), "64:ff9b::{r}");
            assert!(!refused(IpAddr::V6(nat64(g))), "64:ff9b::{g}");
        }
        // The edges of the two prefixes: one address outside each is
        // judged as plain IPv6, outside 2000::/3, so refused even with a
        // global address in its last 32 bits.
        assert!(refused(v6("::fffe:808:808")));
        assert!(refused(v6("64:ff9b::1:808:808")));
    }

    /// `64:ff9b::/96` followed by `v4` (RFC 6052, section 2.4).
    fn nat64(v4: Ipv4Addr) -> Ipv6Addr {
        let [a, b, c, d] = v4.octets();
        Ipv6Addr::new(
            0x64,
            0xff9b,
            0,
            0,
            0,
            0,
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
        )
    }

    /// The oracle's IPv4 blocks, as (base, prefix length).
    const ORACLE_V4: &[(u32, u32)] = &[
        (0x0000_0000, 8),
        (0x0a00_0000, 8),
        (0x6440_0000, 10),
        (0x7f00_0000, 8),
        (0xa9fe_0000, 16),
        (0xac10_0000, 12),
        (0xc000_0000, 24),
        (0xc000_0200, 24),
        (0xc058_6300, 24),
        (0xc0a8_0000, 16),
        (0xc612_0000, 15),
        (0xc633_6400, 24),
        (0xcb00_7100, 24),
        (0xe000_0000, 4),
        (0xf000_0000, 4),
    ];

    /// The oracle's refused IPv6 blocks inside `2000::/3`.
    const ORACLE_V6: &[(u128, u32)] = &[
        (0x2001_0000 << 96, 23),
        (0x2001_0db8 << 96, 32),
        (0x2002 << 112, 16),
        (0x3fff << 112, 20),
    ];

    fn in_block(addr: u128, bits: u32, base: u128, len: u32) -> bool {
        len == 0 || (addr >> (bits - len)) == (base >> (bits - len))
    }

    fn oracle_v4(a: u32) -> bool {
        ORACLE_V4
            .iter()
            .any(|&(base, len)| in_block(a.into(), 32, base.into(), len))
    }

    fn oracle_v6(a: u128) -> bool {
        // ::ffff:0:0/96 and 64:ff9b::/96 follow the embedded IPv4.
        if a >> 32 == 0xffff || a >> 32 == 0x0064_ff9b_u128 << 64 {
            return oracle_v4(a as u32);
        }
        !in_block(a, 128, 0x2 << 124, 3)
            || ORACLE_V6
                .iter()
                .any(|&(base, len)| in_block(a, 128, base, len))
    }

    /// Addresses near the edges of the oracle's blocks, where a wrong
    /// prefix length shows, as well as anywhere.
    fn v4_addr() -> impl Strategy<Value = u32> {
        prop_oneof![
            any::<u32>(),
            (0..ORACLE_V4.len(), -2i64..=2, any::<bool>()).prop_map(|(i, d, end)| {
                let (base, len) = ORACLE_V4[i];
                let edge = if end {
                    base as i64 + (1i64 << (32 - len)) - 1
                } else {
                    base as i64
                };
                (edge + d).rem_euclid(1 << 32) as u32
            }),
        ]
    }

    fn v6_addr() -> impl Strategy<Value = u128> {
        prop_oneof![
            any::<u128>(),
            (0..ORACLE_V6.len(), -2i128..=2, any::<bool>()).prop_map(|(i, d, end)| {
                let (base, len) = ORACLE_V6[i];
                let edge = if end {
                    base + ((1u128 << (128 - len)) - 1)
                } else {
                    base
                };
                edge.wrapping_add_signed(d)
            }),
            (any::<u32>(), any::<bool>()).prop_map(|(v4, mapped)| {
                let prefix: u128 = if mapped {
                    0xffff << 32
                } else {
                    0x0064_ff9b_u128 << 96
                };
                prefix | u128::from(v4)
            }),
            // Anywhere inside 2000::/3, where the refused blocks are.
            any::<u128>().prop_map(|low| (1u128 << 125) | (low >> 3)),
        ]
    }

    proptest! {
        #[test]
        fn refused_agrees_with_a_bit_pattern_oracle(a in v4_addr(), b in v6_addr()) {
            prop_assert_eq!(refused(IpAddr::V4(Ipv4Addr::from(a))), oracle_v4(a), "{}", Ipv4Addr::from(a));
            prop_assert_eq!(refused(IpAddr::V6(Ipv6Addr::from(b))), oracle_v6(b), "{}", Ipv6Addr::from(b));
        }
    }
}
