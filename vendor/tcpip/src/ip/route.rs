//! The routing table: a compressed prefix tree that finds the longest prefix an address lies
//! in.

use std::net::IpAddr;

use crate::address::{Prefix, bits, mask};

/// A node of the tree: a prefix, what is stored for exactly that prefix, and the two nodes
/// whose prefixes extend it with a zero bit and with a one bit.
#[derive(Clone, Debug)]
struct Node<T> {
    bits: u128,
    len: u8,
    value: Option<T>,
    children: [Option<u32>; 2],
}

/// A compressed prefix tree over 128-bit keys: chains of nodes with one child are folded into
/// the child, so a lookup visits as many nodes as the stored prefixes branch.
#[derive(Clone, Debug)]
pub struct Trie<T> {
    nodes: Vec<Node<T>>,
    root: Option<u32>,
    len: usize,
}

impl<T> Default for Trie<T> {
    fn default() -> Trie<T> {
        Trie {
            nodes: Vec::new(),
            root: None,
            len: 0,
        }
    }
}

/// Bit `at` of `bits`, counted from the most significant one.
fn bit(bits: u128, at: u8) -> usize {
    (bits >> (127 - u32::from(at)) & 1) as usize
}

/// How many leading bits two keys share, up to `limit`.
fn common(a: u128, b: u128, limit: u8) -> u8 {
    ((a ^ b).leading_zeros() as u8).min(limit)
}

impl<T> Trie<T> {
    /// How many prefixes are stored.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push(&mut self, bits: u128, len: u8, value: Option<T>) -> u32 {
        self.nodes.push(Node {
            bits: bits & mask(len),
            len,
            value,
            children: [None, None],
        });
        (self.nodes.len() - 1) as u32
    }

    /// Stores `value` for the prefix of `len` bits of `bits` and returns what was stored for
    /// that prefix before.
    pub fn insert(&mut self, bits: u128, len: u8, value: T) -> Option<T> {
        let bits = bits & mask(len);
        let mut link: Option<(u32, usize)> = None;
        let mut at = self.root;
        loop {
            let Some(index) = at else {
                let node = self.push(bits, len, Some(value));
                self.attach(link, node);
                self.len += 1;
                return None;
            };
            let (node_bits, node_len) = (
                self.nodes[index as usize].bits,
                self.nodes[index as usize].len,
            );
            let shared = common(bits, node_bits, len.min(node_len));
            if shared == node_len && node_len == len {
                let before = self.nodes[index as usize].value.replace(value);
                self.len += usize::from(before.is_none());
                return before;
            }
            if shared == node_len {
                // The node's prefix is a proper prefix of the new one: go on below it.
                let side = bit(bits, node_len);
                link = Some((index, side));
                at = self.nodes[index as usize].children[side];
                continue;
            }
            // The two part ways at bit `shared`: a node for what they share goes in between.
            let node = if shared == len {
                let node = self.push(bits, len, Some(value));
                self.nodes[node as usize].children[bit(node_bits, len)] = Some(index);
                node
            } else {
                let fork = self.push(bits, shared, None);
                let leaf = self.push(bits, len, Some(value));
                self.nodes[fork as usize].children[bit(bits, shared)] = Some(leaf);
                self.nodes[fork as usize].children[bit(node_bits, shared)] = Some(index);
                fork
            };
            self.attach(link, node);
            self.len += 1;
            return None;
        }
    }

    fn attach(&mut self, link: Option<(u32, usize)>, node: u32) {
        match link {
            Some((parent, side)) => self.nodes[parent as usize].children[side] = Some(node),
            None => self.root = Some(node),
        }
    }

    /// What is stored for the longest prefix that `bits` lies in, with the length of that
    /// prefix.
    pub fn longest(&self, bits: u128) -> Option<(u8, &T)> {
        let mut best = None;
        let mut at = self.root;
        while let Some(index) = at {
            let node = &self.nodes[index as usize];
            if (bits ^ node.bits) & mask(node.len) != 0 {
                break;
            }
            if let Some(value) = &node.value {
                best = Some((node.len, value));
            }
            if node.len == 128 {
                break;
            }
            at = node.children[bit(bits, node.len)];
        }
        best
    }

    /// What is stored for exactly the prefix of `len` bits of `bits`.
    pub fn exact(&self, bits: u128, len: u8) -> Option<&T> {
        let bits = bits & mask(len);
        let mut at = self.root;
        while let Some(index) = at {
            let node = &self.nodes[index as usize];
            if node.len > len || (bits ^ node.bits) & mask(node.len) != 0 {
                return None;
            }
            if node.len == len {
                return node.value.as_ref();
            }
            at = node.children[bit(bits, node.len)];
        }
        None
    }
}

/// Where packets for a prefix go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    /// The interface they leave through.
    pub interface: u32,
    /// The router they are handed to; none when the destination is on the link.
    pub gateway: Option<IpAddr>,
}

/// The routes of a stack, IPv4 and IPv6 apart.
#[derive(Clone, Debug, Default)]
pub struct Routes {
    v4: Trie<Hop>,
    v6: Trie<Hop>,
}

impl Routes {
    /// Adds the route for a prefix, in place of the one the prefix had.
    pub fn insert(&mut self, prefix: Prefix, hop: Hop) {
        let (bits, len) = prefix.bits();
        if prefix.is_ipv4() {
            self.v4.insert(bits, len, hop)
        } else {
            self.v6.insert(bits, len, hop)
        };
    }

    /// The route of the longest prefix that `dst` lies in.
    pub fn lookup(&self, dst: IpAddr) -> Option<Hop> {
        let trie = if dst.is_ipv4() { &self.v4 } else { &self.v6 };
        trie.longest(bits(dst)).map(|(_, hop)| *hop)
    }

    /// How many routes there are.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Whether there is no route.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn key(text: &str) -> (u128, u8) {
        text.parse::<Prefix>().unwrap().bits()
    }

    fn addr(text: &str) -> u128 {
        bits(text.parse().unwrap())
    }

    #[test]
    fn the_longest_prefix_wins() {
        let mut trie = Trie::default();
        for (name, prefix) in [
            ("default", "0.0.0.0/0"),
            ("ten", "10.0.0.0/8"),
            ("lan", "10.1.0.0/16"),
            ("host", "10.1.2.3/32"),
            ("other", "192.168.0.0/16"),
        ] {
            let (bits, len) = key(prefix);
            assert_eq!(trie.insert(bits, len, name), None);
        }
        assert_eq!(trie.len(), 5);
        assert_eq!(trie.longest(addr("10.1.2.3")), Some((32, &"host")));
        assert_eq!(trie.longest(addr("10.1.2.4")), Some((16, &"lan")));
        assert_eq!(trie.longest(addr("10.2.0.1")), Some((8, &"ten")));
        assert_eq!(trie.longest(addr("192.168.255.255")), Some((16, &"other")));
        assert_eq!(trie.longest(addr("8.8.8.8")), Some((0, &"default")));
        let (bits, len) = key("10.1.0.0/16");
        assert_eq!(trie.insert(bits, len, "again"), Some("lan"));
        assert_eq!((trie.len(), trie.exact(bits, len)), (5, Some(&"again")));
        assert_eq!(trie.exact(bits, 15), None);
        assert_eq!(trie.exact(addr("10.1.2.3"), 32), Some(&"host"));
    }

    #[test]
    fn an_empty_tree_and_a_tree_without_default_find_nothing() {
        let mut trie = Trie::default();
        assert_eq!(trie.longest(addr("10.0.0.1")), None);
        assert!(trie.is_empty());
        let (bits, len) = key("10.0.0.0/8");
        trie.insert(bits, len, 1);
        assert_eq!(trie.longest(addr("11.0.0.1")), None);
        assert_eq!(trie.longest(addr("10.255.0.1")), Some((8, &1)));
    }

    #[test]
    fn routes_keep_the_families_apart() {
        let mut routes = Routes::default();
        routes.insert(
            "0.0.0.0/0".parse().unwrap(),
            Hop {
                interface: 1,
                gateway: Some("10.0.0.254".parse().unwrap()),
            },
        );
        routes.insert(
            "fd00::/8".parse().unwrap(),
            Hop {
                interface: 2,
                gateway: None,
            },
        );
        assert_eq!(
            routes.lookup("1.1.1.1".parse().unwrap()).unwrap().interface,
            1
        );
        assert_eq!(
            routes.lookup("fd12::1".parse().unwrap()).unwrap().interface,
            2
        );
        assert_eq!(routes.lookup("2001:db8::1".parse().unwrap()), None);
        assert_eq!(routes.len(), 2);
    }

    proptest! {
        /// The tree answers as a search through all prefixes does.
        #[test]
        fn the_tree_agrees_with_a_plain_search(
            prefixes in prop::collection::vec((any::<u128>(), 0u8..=128), 0..40),
            short in prop::collection::vec((any::<u8>(), 0u8..=8), 0..12),
            lookups in prop::collection::vec(any::<u128>(), 0..40),
        ) {
            // Short prefixes over few bits make prefixes that contain each other likely.
            let short = short.into_iter().map(|(bits, len)| (u128::from(bits) << 120, len));
            let all: Vec<(u128, u8)> = prefixes.into_iter().chain(short).collect();
            let mut trie = Trie::default();
            let mut plain: Vec<(u128, u8, usize)> = Vec::new();
            for (index, (bits, len)) in all.iter().enumerate() {
                let bits = bits & mask(*len);
                let before = trie.insert(bits, *len, index);
                let had = plain.iter().position(|(b, l, _)| *b == bits && *l == *len);
                prop_assert_eq!(before, had.map(|at| plain[at].2));
                match had {
                    Some(at) => plain[at].2 = index,
                    None => plain.push((bits, *len, index)),
                }
            }
            prop_assert_eq!(trie.len(), plain.len());
            let keys = lookups.into_iter().chain(all.iter().map(|(bits, _)| *bits));
            for key in keys {
                let expected = plain.iter().filter(|(bits, len, _)| (key ^ bits) & mask(*len) == 0).max_by_key(|(_, len, _)| *len);
                prop_assert_eq!(trie.longest(key), expected.map(|(_, len, value)| (*len, value)));
            }
            for (bits, len, value) in &plain {
                prop_assert_eq!(trie.exact(*bits, *len), Some(value));
            }
        }
    }
}
