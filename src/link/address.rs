//! The address an Ethernet interface has on its link.

use std::net::Ipv6Addr;

use crate::random::Key;
use crate::wire::ethernet::Address;

/// The interface identifier of an address in `prefix` that is the same every time and tells
/// nobody the hardware address (RFC 7217): a hash of the prefix, the hardware address and
/// how many addresses were given up as duplicates before, under a key of the stack.
pub(crate) fn stable_id(key: &Key, prefix: Ipv6Addr, link: Address, attempt: u8) -> u64 {
    key.hash_parts(&[&prefix.octets()[..8], &link.0, &[attempt]])
}

/// The address in the `/64` of `prefix` with the interface identifier `id`.
pub(crate) fn with_id(prefix: Ipv6Addr, id: u64) -> Ipv6Addr {
    let mut octets = prefix.octets();
    octets[8..].copy_from_slice(&id.to_be_bytes());
    Ipv6Addr::from(octets)
}
