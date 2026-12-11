//! TCP Fast Open (RFC 7413): data in the SYN. A server gives a client a cookie that only it
//! can make for the client's address; a SYN that brings the cookie back is from an address
//! that has finished a handshake before, and its data is handed on at once.

use std::net::IpAddr;
use std::time::Duration;

use hashbrown::HashMap;

use crate::random::{Key, Keys};
use crate::time::Instant;
use crate::wire::tcp::Cookie;

/// For how long a server is not tried with Fast Open after a SYN that tried it went
/// unanswered: something on the way may drop such SYNs (RFC 7413, section 4.1.3).
const SET_ASIDE: Duration = Duration::from_secs(3600);
/// How many servers a stack remembers.
const REMEMBERED: usize = 1024;
/// How long the key that cookies are made with is used. A cookie is taken while its key or
/// the one after it is in use, for one to two of these: one that has been learned from the
/// stack's answers stops being of use after that (RFC 7413, section 4.1.2).
const KEY_LIFE: Duration = Duration::from_secs(24 * 3600);

fn period(now: Instant) -> u64 {
    now.since(Instant::ZERO).as_secs() / KEY_LIFE.as_secs()
}

fn made(keys: &Keys, peer: IpAddr, period: u64) -> Cookie {
    let key = keys.fast_open.derive(period);
    let hash = match peer {
        IpAddr::V4(ip) => key.hash(&ip.octets()),
        IpAddr::V6(ip) => key.hash(&ip.octets()),
    };
    Cookie::new(&hash.to_be_bytes()).expect("eight bytes make a cookie")
}

/// The cookie a server gives the client at `peer` at `now`.
pub(crate) fn cookie(keys: &Keys, peer: IpAddr, now: Instant) -> Cookie {
    made(keys, peer, period(now))
}

/// Whether `brought` is a cookie the server gave the client at `peer` not too long ago.
pub(crate) fn check(keys: &Keys, peer: IpAddr, brought: Cookie, now: Instant) -> bool {
    let current = period(now);
    [Some(current), current.checked_sub(1)]
        .into_iter()
        .flatten()
        .any(|period| made(keys, peer, period) == brought)
}

/// What the SYN of a connection that is being opened does about Fast Open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Client {
    /// It asks the server for a cookie.
    Request,
    /// It brings the cookie the server gave before, and data if there is any. The server
    /// named segments of `mss` bytes then.
    Cookie { cookie: Cookie, mss: u16 },
}

#[derive(Clone, Copy, Debug)]
struct Server {
    cookie: Option<(Cookie, u16)>,
    /// Until when Fast Open is not tried with it.
    set_aside: Instant,
    used: Instant,
}

/// What a stack remembers about the servers it has opened connections to.
#[derive(Debug)]
pub(crate) struct Cache {
    servers: HashMap<IpAddr, Server, Key>,
}

impl Cache {
    pub fn new(key: Key) -> Cache {
        Cache {
            servers: HashMap::with_hasher(key),
        }
    }

    /// What a SYN to `peer` does about Fast Open at `now`; nothing while the server is set
    /// aside.
    pub fn plan(&mut self, peer: IpAddr, now: Instant) -> Option<Client> {
        let Some(server) = self.servers.get_mut(&peer) else {
            return Some(Client::Request);
        };
        if now < server.set_aside {
            return None;
        }
        server.used = now;
        Some(
            server
                .cookie
                .map_or(Client::Request, |(cookie, mss)| Client::Cookie {
                    cookie,
                    mss,
                }),
        )
    }

    fn server(&mut self, peer: IpAddr, now: Instant) -> &mut Server {
        if self.servers.len() >= REMEMBERED && !self.servers.contains_key(&peer) {
            // The one that was not used for the longest gives its place.
            let oldest = self
                .servers
                .iter()
                .min_by_key(|(_, server)| server.used)
                .map(|(peer, _)| *peer);
            self.servers
                .remove(&oldest.expect("a full cache has an oldest entry"));
        }
        self.servers.entry(peer).or_insert(Server {
            cookie: None,
            set_aside: Instant::ZERO,
            used: now,
        })
    }

    /// Notes the cookie that the server at `peer` gave, and the segment size it named.
    pub fn learned(&mut self, peer: IpAddr, cookie: Cookie, mss: u16, now: Instant) {
        let server = self.server(peer, now);
        server.cookie = Some((cookie, mss));
        server.used = now;
    }

    /// Notes that the server at `peer` did not take the cookie it was brought.
    pub fn refused(&mut self, peer: IpAddr) {
        if let Some(server) = self.servers.get_mut(&peer) {
            server.cookie = None;
        }
    }

    /// Notes that a SYN to `peer` that tried Fast Open went unanswered.
    pub fn unanswered(&mut self, peer: IpAddr, now: Instant) {
        self.server(peer, now).set_aside = now + SET_ASIDE;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u32) -> IpAddr {
        IpAddr::from((0x0a00_0000 + last).to_be_bytes())
    }

    #[test]
    fn a_cookie_is_for_one_address_and_from_one_stack() {
        let keys = Keys::new([1; 32]);
        let now = Instant::from_secs(1000);
        assert_eq!(cookie(&keys, ip(1), now), cookie(&keys, ip(1), now));
        assert_ne!(cookie(&keys, ip(1), now), cookie(&keys, ip(2), now));
        assert_ne!(
            cookie(&keys, ip(1), now),
            cookie(&Keys::new([2; 32]), ip(1), now)
        );
        assert_eq!(
            cookie(&keys, "fd00::1".parse().unwrap(), now)
                .as_bytes()
                .len(),
            8
        );
        assert!(check(&keys, ip(1), cookie(&keys, ip(1), now), now));
        assert!(!check(&keys, ip(2), cookie(&keys, ip(1), now), now));
    }

    #[test]
    fn a_cookie_is_good_for_a_day_or_two() {
        let keys = Keys::new([1; 32]);
        let day = KEY_LIFE.as_secs();
        let given = Instant::from_secs(day * 10 + 5);
        let brought = cookie(&keys, ip(1), given);
        assert!(
            check(&keys, ip(1), brought, Instant::from_secs(day * 11 + 1)),
            "the key after the one it was made with is in use"
        );
        assert!(!check(&keys, ip(1), brought, Instant::from_secs(day * 12)));
        // The stack gives out another one by then.
        assert_ne!(cookie(&keys, ip(1), Instant::from_secs(day * 12)), brought);
    }

    #[test]
    fn a_stack_remembers_what_servers_gave_it() {
        let mut cache = Cache::new(Keys::new([1; 32]).tables);
        let now = Instant::from_secs(10);
        assert_eq!(cache.plan(ip(1), now), Some(Client::Request));
        let given = Cookie::new(&[7; 8]).unwrap();
        cache.learned(ip(1), given, 1400, now);
        assert_eq!(
            cache.plan(ip(1), now),
            Some(Client::Cookie {
                cookie: given,
                mss: 1400
            })
        );
        assert_eq!(cache.plan(ip(2), now), Some(Client::Request));
        // The server no longer knows the cookie.
        cache.refused(ip(1));
        assert_eq!(cache.plan(ip(1), now), Some(Client::Request));
        // A SYN that tried went unanswered: not again for an hour.
        cache.learned(ip(1), given, 1400, now);
        cache.unanswered(ip(1), now);
        assert_eq!(cache.plan(ip(1), now + Duration::from_secs(3599)), None);
        assert_eq!(
            cache.plan(ip(1), now + Duration::from_secs(3600)),
            Some(Client::Cookie {
                cookie: given,
                mss: 1400
            })
        );
        cache.unanswered(ip(3), now);
        assert_eq!(cache.plan(ip(3), now), None);
    }

    #[test]
    fn the_server_that_was_not_used_for_the_longest_is_forgotten_first() {
        let mut cache = Cache::new(Keys::new([1; 32]).tables);
        let given = Cookie::new(&[7; 8]).unwrap();
        for index in 0..REMEMBERED as u32 {
            cache.learned(ip(index), given, 1460, Instant::from_secs(u64::from(index)));
        }
        // The first one is used again; the second is now the oldest.
        assert!(matches!(
            cache.plan(ip(0), Instant::from_secs(5000)),
            Some(Client::Cookie { .. })
        ));
        cache.learned(ip(100_000), given, 1460, Instant::from_secs(5001));
        assert_eq!(cache.servers.len(), REMEMBERED);
        assert_eq!(
            cache.plan(ip(1), Instant::from_secs(5002)),
            Some(Client::Request)
        );
        assert!(matches!(
            cache.plan(ip(0), Instant::from_secs(5002)),
            Some(Client::Cookie { .. })
        ));
    }
}
