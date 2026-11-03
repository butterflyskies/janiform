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

use std::net::IpAddr;

/// Whether a fetch must not connect to `ip`.
pub(crate) fn refused(ip: IpAddr) -> bool {
    let _ = ip;
    todo!("#25 increment 4: the address table (D59)")
}
