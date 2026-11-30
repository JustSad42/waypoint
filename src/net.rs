//! The Windows routing table and network adapters.
use crate::rules::Prefix;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::{io, mem::zeroed, ptr::null};
use windows_sys::Win32::NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_NETMGMT, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET};

/// Seconds a route lives unless renewed. If the process dies, its routes vanish by themselves: otherwise they
/// would outlive the firewall permits and cut those destinations (in "all direct" mode, the whole internet).
const LIFETIME: u32 = 30;

/// Where a route sends packets: a network adapter and the next hop on it.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub struct Gateway {
    pub luid: u64,
    pub hop: IpAddr,
}

#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub struct Route {
    pub prefix: Prefix,
    pub via: Gateway,
}

#[derive(Default, Clone, Copy)]
pub struct Gateways {
    /// Tailscale's default routes; present only while an exit node is selected.
    pub exit4: Option<Gateway>,
    pub exit6: Option<Gateway>,
    /// The normal internet connection.
    pub direct4: Option<Gateway>,
    pub direct6: Option<Gateway>,
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    unsafe {
        let mut a: SOCKADDR_INET = zeroed();
        match ip {
            IpAddr::V4(v) => {
                a.Ipv4.sin_family = AF_INET;
                a.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
            }
            IpAddr::V6(v) => {
                a.Ipv6.sin6_family = AF_INET6;
                a.Ipv6.sin6_addr.u.Byte = v.octets();
            }
        }
        a
    }
}

fn ip_of(a: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match a.si_family {
            AF_INET => Some(IpAddr::from(a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
            AF_INET6 => Some(IpAddr::from(a.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}

fn error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

fn table() -> io::Result<Vec<MIB_IPFORWARD_ROW2>> {
    unsafe {
        let mut t: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let e = GetIpForwardTable2(AF_UNSPEC, &mut t);
        if e != 0 {
            return Err(error(e));
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize).to_vec();
        FreeMibTable(t.cast());
        Ok(rows)
    }
}

pub fn adapter_name(luid: u64) -> String {
    let mut buf = [0u16; 257];
    let luid = NET_LUID_LH { Value: luid };
    if unsafe { ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) } != 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..buf.iter().position(|c| *c == 0).unwrap_or(0)])
}

pub fn tailscale_luid() -> Option<u64> {
    let mut luid = NET_LUID_LH { Value: 0 };
    let code = unsafe { ConvertInterfaceAliasToLuid(crate::system::wide("Tailscale").as_ptr(), &mut luid) };
    (code == 0).then(|| unsafe { luid.Value })
}

pub fn is_tailscale(luid: u64) -> bool {
    adapter_name(luid) == "Tailscale"
}

/// Metric of a connected adapter, or None when it is down.
fn adapter_metric(luid: u64, family: u16) -> Option<u32> {
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = family;
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        (GetIpInterfaceEntry(&mut row) == 0 && row.Connected != 0).then_some(row.Metric)
    }
}

pub fn gateways() -> io::Result<Gateways> {
    let mut found = Gateways::default();
    let (mut best4, mut best6) = (u32::MAX, u32::MAX);
    for row in table()?.iter().filter(|r| r.DestinationPrefix.PrefixLength == 0) {
        let Some(hop) = ip_of(&row.NextHop) else { continue };
        let via = Gateway { luid: unsafe { row.InterfaceLuid.Value }, hop };
        let (exit, direct, best, family) = if hop.is_ipv4() {
            (&mut found.exit4, &mut found.direct4, &mut best4, AF_INET)
        } else {
            (&mut found.exit6, &mut found.direct6, &mut best6, AF_INET6)
        };
        if is_tailscale(via.luid) {
            *exit = Some(via);
        } else if let Some(metric) = adapter_metric(via.luid, family) {
            let total = metric.saturating_add(row.Metric);
            if total < *best {
                *best = total;
                *direct = Some(via);
            }
        }
    }
    Ok(found)
}

/// An adapter's own IPv4 address and the DNS servers set on it.
#[derive(Default)]
pub struct Adapter {
    pub address: Option<Ipv4Addr>,
    /// Its first IPv6 address that isn't link-local.
    pub address6: Option<Ipv6Addr>,
    pub dns: Vec<IpAddr>,
}

/// `a` is null or points at a socket address filled in by Windows.
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn socket_ip(a: *const SOCKADDR) -> Option<IpAddr> {
    if a.is_null() {
        return None;
    }
    match (*a).sa_family {
        AF_INET => Some(IpAddr::from((*a.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes())),
        AF_INET6 => Some(IpAddr::from((*a.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte)),
        _ => None,
    }
}

pub fn adapter(luid: u64) -> io::Result<Adapter> {
    // 8-byte aligned, as the structures written into it need.
    let mut buffer = vec![0u64; 2048];
    loop {
        let mut size = (buffer.len() * 8) as u32;
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let code = unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), flags, null(), buffer.as_mut_ptr().cast(), &mut size) };
        match code {
            0 => break,
            111 if buffer.len() < 1 << 20 => buffer.resize(size as usize / 8 + 128, 0), // ERROR_BUFFER_OVERFLOW
            e => return Err(error(e)),
        }
    }
    let mut out = Adapter::default();
    unsafe {
        let mut a = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !a.is_null() {
            if (*a).Luid.Value == luid {
                let mut u = (*a).FirstUnicastAddress;
                while !u.is_null() {
                    match socket_ip((*u).Address.lpSockaddr) {
                        Some(IpAddr::V4(ip)) => out.address = out.address.or(Some(ip)),
                        Some(IpAddr::V6(ip)) if ip.segments()[0] & 0xffc0 != 0xfe80 => out.address6 = out.address6.or(Some(ip)),
                        _ => {}
                    }
                    u = (*u).Next;
                }
                let mut d = (*a).FirstDnsServerAddress;
                while !d.is_null() {
                    out.dns.extend(socket_ip((*d).Address.lpSockaddr));
                    d = (*d).Next;
                }
                break;
            }
            a = (*a).Next;
        }
    }
    Ok(out)
}

fn row(route: Route) -> MIB_IPFORWARD_ROW2 {
    unsafe {
        let mut r: MIB_IPFORWARD_ROW2 = zeroed();
        InitializeIpForwardEntry(&mut r);
        r.InterfaceLuid = NET_LUID_LH { Value: route.via.luid };
        r.DestinationPrefix.Prefix = sockaddr(route.prefix.addr);
        r.DestinationPrefix.PrefixLength = route.prefix.len;
        r.NextHop = sockaddr(route.via.hop);
        r.Metric = 1;
        r.ValidLifetime = LIFETIME;
        r.PreferredLifetime = LIFETIME;
        r.Protocol = MIB_IPPROTO_NETMGMT;
        r
    }
}

/// Adds a route that expires after `LIFETIME`. `Ok(false)`: the same route already existed and isn't ours to remove.
pub fn add(route: Route) -> io::Result<bool> {
    match unsafe { CreateIpForwardEntry2(&row(route)) } {
        0 => Ok(true),
        5010 => Ok(false), // ERROR_OBJECT_ALREADY_EXISTS
        e => Err(error(e)),
    }
}

/// Starts the lifetime over. A route that already expired is left for `existing` to notice.
pub fn renew(route: Route) {
    unsafe { SetIpForwardEntry2(&row(route)) };
}

pub fn delete(route: Route) -> io::Result<()> {
    match unsafe { DeleteIpForwardEntry2(&row(route)) } {
        0 | 1168 => Ok(()), // 1168 = ERROR_NOT_FOUND
        e => Err(error(e)),
    }
}

/// Which of `routes` Windows still has (it drops them when an adapter goes down).
pub fn existing(routes: &[Route]) -> io::Result<Vec<bool>> {
    if routes.is_empty() {
        return Ok(vec![]);
    }
    let have: std::collections::HashSet<(IpAddr, u8, u64, IpAddr)> = table()?
        .iter()
        .filter_map(|r| Some((ip_of(&r.DestinationPrefix.Prefix)?, r.DestinationPrefix.PrefixLength, unsafe { r.InterfaceLuid.Value }, ip_of(&r.NextHop)?)))
        .collect();
    Ok(routes.iter().map(|w| have.contains(&(w.prefix.addr, w.prefix.len, w.via.luid, w.via.hop))).collect())
}

/// The adapter Windows would use for `ip` right now.
pub fn adapter_for(ip: IpAddr) -> io::Result<u64> {
    unsafe {
        let dest = sockaddr(ip);
        let mut best: MIB_IPFORWARD_ROW2 = zeroed();
        let mut source: SOCKADDR_INET = zeroed();
        match GetBestRoute2(null(), 0, null(), &dest, 0, &mut best, &mut source) {
            0 => Ok(best.InterfaceLuid.Value),
            e => Err(error(e)),
        }
    }
}
