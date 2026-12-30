//! This machine's network adapters: which addresses are Tailscale's, and which address an agent
//! on another network should dial.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

use super::network::is_tailscale_range;

/// One adapter that is up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    /// The connection name (`Ethernet`, `Wi-Fi`, `Tailscale`).
    pub name: String,
    /// The driver's description (`Tailscale Tunnel`).
    pub description: String,
    /// It has a default gateway.
    pub gateway: bool,
    /// Its unicast addresses.
    pub addresses: Vec<IpAddr>,
}

impl Adapter {
    /// Whether this is the Tailscale tunnel. Only an administrator can create or rename adapters.
    pub fn is_tailscale(&self) -> bool {
        let named = |s: &str| s.to_ascii_lowercase().contains("tailscale");
        named(&self.name) || named(&self.description)
    }
}

/// # Safety
/// `sa` is null or points to a socket address valid for its family.
unsafe fn ip_of(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: per the contract, `sa_family` is readable and says which structure follows.
    unsafe {
        match (*sa).sa_family {
            AF_INET => {
                let v4 = &*sa.cast::<SOCKADDR_IN>();
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    v4.sin_addr.S_un.S_addr,
                ))))
            }
            AF_INET6 => {
                let v6 = &*sa.cast::<SOCKADDR_IN6>();
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

/// Every adapter that is up.
pub fn adapters() -> io::Result<Vec<Adapter>> {
    let flags = GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 32 * 1024;
    for _ in 0..4 {
        // u64 elements: the structures need 8-byte alignment.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `first` points to `size` writable, suitably aligned bytes.
        let rc = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(first), &mut size)
        };
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if rc == ERROR_NO_DATA.0 {
            return Ok(Vec::new());
        }
        if rc != NO_ERROR.0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let mut out = Vec::new();
        let mut cur = first.cast_const();
        while !cur.is_null() {
            // SAFETY: the call succeeded, so `cur` walks the list it built inside `buf`; every
            // pointer in it is null or valid while `buf` lives.
            unsafe {
                let a = &*cur;
                if a.OperStatus == IfOperStatusUp {
                    let mut addresses = Vec::new();
                    let mut u = a.FirstUnicastAddress.cast_const();
                    while !u.is_null() {
                        addresses.extend(ip_of((*u).Address.lpSockaddr));
                        u = (*u).Next;
                    }
                    out.push(Adapter {
                        name: a.FriendlyName.to_string().unwrap_or_default(),
                        description: a.Description.to_string().unwrap_or_default(),
                        gateway: !a.FirstGatewayAddress.is_null(),
                        addresses,
                    });
                }
                cur = a.Next;
            }
        }
        return Ok(out);
    }
    Err(io::Error::other("the adapter list keeps growing"))
}

/// The Tailscale addresses of this machine, IPv4 first; empty when Tailscale is not connected.
pub fn tailscale_addresses() -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = adapters()
        .unwrap_or_default()
        .iter()
        .filter(|a| a.is_tailscale())
        .flat_map(|a| a.addresses.iter().copied())
        .filter(|ip| is_tailscale_range(*ip))
        .collect();
    v.sort_by_key(|ip| !ip.is_ipv4());
    v
}

/// Whether `local` is an address of the Tailscale adapter.
pub fn on_tailscale(local: IpAddr) -> bool {
    tailscale_addresses().contains(&local.to_canonical())
}

/// The local address this machine uses to talk to `peer` (nothing is sent), i.e. the address
/// that peer should dial.
pub fn local_address_for(peer: IpAddr) -> Option<IpAddr> {
    let any: SocketAddr = if peer.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let s = UdpSocket::bind(any).ok()?;
    s.connect((peer, 9)).ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapters_are_listed_and_loopback_is_not_tailscale() {
        let all = adapters().expect("adapters");
        assert!(all.iter().any(|a| !a.addresses.is_empty()), "{all:?}");
        assert!(!on_tailscale(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        for ip in tailscale_addresses() {
            assert!(on_tailscale(ip));
        }
    }
}
