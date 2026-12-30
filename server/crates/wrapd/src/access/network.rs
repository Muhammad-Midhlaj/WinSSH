//! Which addresses may connect (PROTOCOL.md 4.5): the `[network]` table of `access.toml`.
//!
//! Two sources of admission, checked before the TLS handshake on every accepted connection:
//! the tailnet (`tailscale = true`: every Tailscale address, provided the connection also
//! arrived **on** this machine's Tailscale adapter) and an explicit list of addresses and ranges
//! (`allow`). Loopback is always admitted. The installer writes the firewall rule from the same
//! table, so the two layers cannot disagree. Being admitted authenticates nobody: the peer still
//! has to prove possession of an accepted key.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Tailscale's IPv4 range (100.64.0.0/10, the carrier-grade NAT block).
pub const TAILSCALE_V4: Cidr = Cidr {
    addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)),
    prefix: 10,
};
/// Tailscale's IPv6 range (fd7a:115c:a1e0::/48).
pub const TAILSCALE_V6: Cidr = Cidr {
    addr: IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0)),
    prefix: 48,
};

/// The widest range `allow` accepts: anything wider is "everyone", which is never what a list
/// of agent addresses means.
const MIN_PREFIX_V4: u8 = 8;
/// See [`MIN_PREFIX_V4`].
const MIN_PREFIX_V6: u8 = 16;

/// An address or an address range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let m = u32::MAX
                .checked_shl(32 - u32::from(prefix))
                .unwrap_or_default();
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = u128::MAX
                .checked_shl(128 - u32::from(prefix))
                .unwrap_or_default();
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

impl Cidr {
    /// Whether `ip` lies in the range (an IPv4-mapped IPv6 address counts as its IPv4 address).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.prefix) == self.addr
    }

    /// The first address of the range (the address itself for a single host).
    pub fn first(&self) -> IpAddr {
        self.addr
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let bad = || format!("{s:?} is not an IP address or a range such as 192.168.1.0/24");
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, Some(p.parse::<u8>().map_err(|_| bad())?)),
            None => (s, None),
        };
        let addr = ip.parse::<IpAddr>().map_err(|_| bad())?.to_canonical();
        let (max, min) = if addr.is_ipv4() {
            (32, MIN_PREFIX_V4)
        } else {
            (128, MIN_PREFIX_V6)
        };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(bad());
        }
        if prefix < min {
            return Err(format!(
                "{s} is too wide: list the agents' addresses or their network (/{min} or narrower)"
            ));
        }
        if addr.is_unspecified() || addr.is_multicast() {
            return Err(format!("{s} is not an address an agent can connect from"));
        }
        Ok(Cidr {
            addr: mask(addr, prefix),
            prefix,
        })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let full = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == full {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

impl Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Whether `ip` is in one of Tailscale's ranges.
pub fn is_tailscale_range(ip: IpAddr) -> bool {
    TAILSCALE_V4.contains(ip) || TAILSCALE_V6.contains(ip)
}

/// The `[network]` table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Admit every machine of the tailnet.
    #[serde(default)]
    pub tailscale: bool,
    /// Addresses and ranges admitted besides.
    #[serde(default)]
    pub allow: Vec<Cidr>,
}

impl Network {
    /// Whether a connection from `peer` that arrived at the local address `local` is admitted.
    /// `on_tailscale(local)` says whether `local` belongs to this machine's Tailscale adapter;
    /// it is asked only when it decides. An address in 100.64.0.0/10 alone proves nothing:
    /// carriers and hotspots hand out the same range.
    pub fn admits(
        &self,
        peer: IpAddr,
        local: IpAddr,
        on_tailscale: impl FnOnce(IpAddr) -> bool,
    ) -> bool {
        let peer = peer.to_canonical();
        let local = local.to_canonical();
        peer.is_loopback()
            || self.allow.iter().any(|c| c.contains(peer))
            || (self.tailscale
                && is_tailscale_range(peer)
                && is_tailscale_range(local)
                && on_tailscale(local))
    }

    /// Whether an already admitted `peer` is still covered (after the table changed).
    pub fn still_covers(&self, peer: IpAddr) -> bool {
        self.admits(peer, TAILSCALE_V4.first(), |_| true)
    }

    /// `remoteip=` of the firewall rule; `None` when nobody is admitted.
    pub fn firewall_remote(&self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        if self.tailscale {
            parts.push(TAILSCALE_V4.to_string());
            parts.push(TAILSCALE_V6.to_string());
        }
        parts.extend(self.allow.iter().map(ToString::to_string));
        (!parts.is_empty()).then(|| parts.join(","))
    }

    /// One line for people.
    pub fn describe(&self) -> String {
        let list = self
            .allow
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        match (self.tailscale, list.is_empty()) {
            (true, true) => "every machine of the tailnet".to_owned(),
            (true, false) => format!("every machine of the tailnet, and {list}"),
            (false, false) => format!("only {list}"),
            (false, true) => "nobody (this machine only)".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    fn net(tailscale: bool, allow: &[&str]) -> Network {
        Network {
            tailscale,
            allow: allow.iter().map(|s| s.parse().expect("cidr")).collect(),
        }
    }

    #[test]
    fn ranges_parse_normalise_and_refuse_everyone() {
        for (text, shown) in [
            ("192.168.1.20", "192.168.1.20"),
            ("192.168.1.20/24", "192.168.1.0/24"),
            ("::ffff:10.0.0.1", "10.0.0.1"),
            ("fd00:1::5/64", "fd00:1::/64"),
        ] {
            assert_eq!(text.parse::<Cidr>().expect(text).to_string(), shown);
        }
        for bad in [
            "",
            "any",
            "0.0.0.0/0",
            "0.0.0.0",
            "1.2.3.4/33",
            "10.0.0.0/7",
            "::/0",
            "10.0.0",
            "host.example",
            "1.2.3.4/x",
            "224.0.0.1",
            "1.2.3.4,5.6.7.8",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad:?}");
        }
        let c: Cidr = "10.20.0.0/16".parse().expect("cidr");
        assert!(c.contains(ip("10.20.255.1")) && c.contains(ip("::ffff:10.20.0.9")));
        assert!(!c.contains(ip("10.21.0.1")) && !c.contains(ip("fd00::1")));
    }

    #[test]
    fn tailscale_needs_both_ends_on_the_tailscale_adapter() {
        let n = net(true, &[]);
        let ts = ip("100.99.1.2");
        let yes = |_| true;
        assert!(n.admits(ts, ip("100.70.0.1"), yes));
        assert!(n.admits(ip("fd7a:115c:a1e0::5"), ip("fd7a:115c:a1e0::9"), yes));
        // The same range on another adapter (carrier-grade NAT), or arriving over the LAN.
        assert!(!n.admits(ts, ip("100.70.0.1"), |_| false));
        assert!(!n.admits(ts, ip("192.168.1.5"), |_| panic!("not asked")));
        assert!(!n.admits(ip("192.168.1.9"), ip("192.168.1.5"), |_| panic!(
            "not asked"
        )));
        // 100.128/9 is outside the range.
        assert!(!n.admits(ip("100.128.0.1"), ip("100.70.0.1"), yes));
        assert!(!net(false, &[]).admits(ts, ip("100.70.0.1"), yes));
    }

    #[test]
    fn direct_mode_admits_the_list_and_loopback_only() {
        let n = net(false, &["192.168.1.20", "10.0.0.0/24"]);
        let no = |_| false;
        let me = ip("192.168.1.5");
        assert!(n.admits(ip("192.168.1.20"), me, no));
        assert!(n.admits(ip("10.0.0.77"), me, no));
        assert!(n.admits(ip("127.0.0.1"), ip("127.0.0.1"), no));
        assert!(!n.admits(ip("192.168.1.21"), me, no));
        assert!(n.still_covers(ip("10.0.0.1")) && !n.still_covers(ip("100.64.0.9")));
        assert!(net(true, &[]).still_covers(ip("100.64.0.9")));
        let nobody = Network::default();
        assert!(nobody.admits(ip("::1"), ip("::1"), no) && !nobody.admits(me, me, no));
    }

    #[test]
    fn the_firewall_scope_is_the_same_list() {
        assert_eq!(
            net(true, &["10.0.0.7"]).firewall_remote().as_deref(),
            Some("100.64.0.0/10,fd7a:115c:a1e0::/48,10.0.0.7")
        );
        assert_eq!(Network::default().firewall_remote(), None);
    }
}
