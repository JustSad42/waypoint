//! The Windows IPv4 routing table.
use crate::rules::Prefix;
use serde::{Deserialize, Serialize};
use std::{io, mem::zeroed, net::Ipv4Addr, ptr::null};
use windows_sys::Win32::NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{AF_INET, MIB_IPPROTO_NETMGMT, SOCKADDR_INET};

/// Seconds a route lives unless renewed. If the process dies, its routes vanish by themselves: otherwise they
/// would outlive the firewall permits and cut those destinations (in "all direct" mode, the whole internet).
const LIFETIME: u32 = 30;

/// Where a route sends packets: a network adapter and the next hop on it.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub struct Gateway {
    pub luid: u64,
    pub hop: u32,
}

#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
pub struct Route {
    pub prefix: Prefix,
    pub via: Gateway,
}

#[derive(Default, Clone, Copy)]
pub struct Gateways {
    /// Tailscale's default route; present only while an exit node is selected.
    pub exit: Option<Gateway>,
    /// The normal internet connection.
    pub direct: Option<Gateway>,
}

fn sockaddr(ip: u32) -> SOCKADDR_INET {
    unsafe {
        let mut a: SOCKADDR_INET = zeroed();
        a.Ipv4.sin_family = AF_INET;
        a.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(Ipv4Addr::from(ip).octets());
        a
    }
}

fn ip_of(a: &SOCKADDR_INET) -> u32 {
    u32::from(Ipv4Addr::from(unsafe { a.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes()))
}

fn table() -> io::Result<Vec<MIB_IPFORWARD_ROW2>> {
    unsafe {
        let mut t: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let e = GetIpForwardTable2(AF_INET, &mut t);
        if e != 0 {
            return Err(io::Error::from_raw_os_error(e as i32));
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

pub fn is_tailscale(luid: u64) -> bool {
    adapter_name(luid) == "Tailscale"
}

/// Metric of a connected adapter, or None when it is down.
fn adapter_metric(luid: u64) -> Option<u32> {
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = AF_INET;
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        (GetIpInterfaceEntry(&mut row) == 0 && row.Connected != 0).then_some(row.Metric)
    }
}

pub fn gateways() -> io::Result<Gateways> {
    let mut found = Gateways::default();
    let mut best = u32::MAX;
    for row in table()?.iter().filter(|r| r.DestinationPrefix.PrefixLength == 0) {
        let via = Gateway { luid: unsafe { row.InterfaceLuid.Value }, hop: ip_of(&row.NextHop) };
        if is_tailscale(via.luid) {
            found.exit = Some(via);
        } else if let Some(metric) = adapter_metric(via.luid) {
            let total = metric.saturating_add(row.Metric);
            if total < best {
                best = total;
                found.direct = Some(via);
            }
        }
    }
    Ok(found)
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
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

/// Starts the lifetime over. A route that already expired is left for `existing` to notice.
pub fn renew(route: Route) {
    unsafe { SetIpForwardEntry2(&row(route)) };
}

pub fn delete(route: Route) -> io::Result<()> {
    match unsafe { DeleteIpForwardEntry2(&row(route)) } {
        0 | 1168 => Ok(()), // 1168 = ERROR_NOT_FOUND
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

/// Which of `routes` Windows still has (it drops them when an adapter goes down).
pub fn existing(routes: &[Route]) -> io::Result<Vec<bool>> {
    let table = table()?;
    Ok(routes
        .iter()
        .map(|w| {
            table.iter().any(|r| {
                r.DestinationPrefix.PrefixLength == w.prefix.len
                    && ip_of(&r.DestinationPrefix.Prefix) == w.prefix.addr
                    && unsafe { r.InterfaceLuid.Value } == w.via.luid
                    && ip_of(&r.NextHop) == w.via.hop
            })
        })
        .collect())
}

/// The adapter Windows would use for `ip` right now.
pub fn adapter_for(ip: Ipv4Addr) -> io::Result<u64> {
    unsafe {
        let dest = sockaddr(ip.into());
        let mut best: MIB_IPFORWARD_ROW2 = zeroed();
        let mut source: SOCKADDR_INET = zeroed();
        match GetBestRoute2(null(), 0, null(), &dest, 0, &mut best, &mut source) {
            0 => Ok(best.InterfaceLuid.Value),
            e => Err(io::Error::from_raw_os_error(e as i32)),
        }
    }
}
