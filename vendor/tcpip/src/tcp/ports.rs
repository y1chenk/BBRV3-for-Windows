//! Ports for connections that the stack opens: chosen so that nobody outside can tell which
//! one comes next, and so that a port is not used again for the same peer before the others
//! have had their turn (RFC 6056, section 3.3.4).

use std::net::{IpAddr, SocketAddr};

use crate::random::Keys;

/// The first port that is handed out.
pub(crate) const FIRST: u16 = 49_152;
/// How many ports are handed out: up to 65,535.
const COUNT: u32 = 65_536 - FIRST as u32;
/// How many counters the choice is spread over.
const COUNTERS: usize = 1024;

/// The state of the choice of ports.
pub(crate) struct Ports {
    counters: Box<[u16]>,
}

fn bytes(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}

impl Ports {
    pub fn new() -> Ports {
        Ports {
            counters: vec![0; COUNTERS].into_boxed_slice(),
        }
    }

    /// A port for a connection from `local` to `remote`: the first one that `suitable` takes,
    /// starting where the two ends and the keys of the stack say.
    pub fn choose(
        &mut self,
        keys: &Keys,
        local: IpAddr,
        remote: SocketAddr,
        mut suitable: impl FnMut(u16) -> bool,
    ) -> Option<u16> {
        let parts: [&[u8]; 3] = [
            &bytes(local),
            &bytes(remote.ip()),
            &remote.port().to_be_bytes(),
        ];
        let offset = keys.port_offset.hash_parts(&parts) as u32;
        let counter = &mut self.counters[keys.port_step.hash_parts(&parts) as usize % COUNTERS];
        for _ in 0..COUNT {
            let port = FIRST + (offset.wrapping_add(u32::from(*counter)) % COUNT) as u16;
            *counter = counter.wrapping_add(1);
            if suitable(port) {
                return Some(port);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn every_port_has_its_turn_before_one_comes_again() {
        let keys = Keys::new([2; 32]);
        let mut ports = Ports::new();
        let remote: SocketAddr = "192.0.2.7:443".parse().unwrap();
        let local: IpAddr = "10.0.0.1".parse().unwrap();
        let mut seen = HashSet::new();
        for _ in 0..COUNT {
            let port = ports.choose(&keys, local, remote, |_| true).unwrap();
            assert!(port >= FIRST);
            assert!(seen.insert(port), "{port} came twice");
        }
        assert_eq!(seen.len(), COUNT as usize);
    }

    #[test]
    fn ports_in_use_are_passed_over_and_peers_start_at_places_of_their_own() {
        let keys = Keys::new([2; 32]);
        let mut ports = Ports::new();
        let local: IpAddr = "10.0.0.1".parse().unwrap();
        let first = ports
            .choose(&keys, local, "192.0.2.7:443".parse().unwrap(), |_| true)
            .unwrap();
        let mut ports = Ports::new();
        let second = ports
            .choose(&keys, local, "192.0.2.7:443".parse().unwrap(), |port| {
                port != first
            })
            .unwrap();
        assert_ne!(first, second);
        let mut ports = Ports::new();
        let other = ports
            .choose(&keys, local, "192.0.2.8:443".parse().unwrap(), |_| true)
            .unwrap();
        assert_ne!(first, other, "another peer starts somewhere else");
        assert_eq!(
            ports.choose(&keys, local, "192.0.2.8:443".parse().unwrap(), |_| false),
            None
        );
        let mut ports = Ports::new();
        assert_ne!(
            Ports::choose(
                &mut ports,
                &Keys::new([3; 32]),
                local,
                "192.0.2.7:443".parse().unwrap(),
                |_| true
            ),
            Some(first)
        );
    }
}
