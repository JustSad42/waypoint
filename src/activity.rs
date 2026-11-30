//! What the PC is doing: open connections, looked-up names, data used and the exit node's response times.
use crate::rules::{self, Prefix};
use crate::system;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

const ESTABLISHED: u32 = 5;
/// About an hour of pings.
const SAMPLES: usize = 120;
const DAYS_KEPT: usize = 62;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Way {
    Direct,
    Exit,
}

#[derive(Clone, Debug)]
pub struct Connection {
    pub pid: u32,
    pub local: IpAddr,
    pub remote: IpAddr,
    pub port: u16,
}

/// One program and where it is connected to.
#[derive(Clone, Debug)]
pub struct Program {
    /// Empty when Windows won't say.
    pub path: String,
    pub name: String,
    /// Distinct destinations: address, port, and the way it goes.
    pub peers: Vec<(IpAddr, u16, Way)>,
}

/// One of Windows' connection tables, as raw bytes.
fn table(family: u16) -> Vec<u32> {
    let mut size = 0u32;
    let mut buffer: Vec<u32> = vec![];
    for _ in 0..4 {
        let pointer = if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr().cast() };
        let code = unsafe { GetExtendedTcpTable(pointer, &mut size, 0, family.into(), TCP_TABLE_OWNER_PID_ALL, 0) };
        if code == 0 && !buffer.is_empty() {
            return buffer;
        }
        buffer = vec![0; size as usize / 4 + 256]; // it can grow between the two calls
        size = (buffer.len() * 4) as u32;
    }
    vec![]
}

/// The established TCP connections. (Windows keeps no destination for UDP, so games' traffic isn't listed.)
pub fn connections() -> Vec<Connection> {
    // ports are in network byte order in the low half
    let port = |p: u32| u16::from_be(p as u16);
    let v4 = |a: u32| IpAddr::from(a.to_ne_bytes());
    let mut out = vec![];
    unsafe {
        let buffer = table(AF_INET);
        if let Some(&count) = buffer.first() {
            let rows = std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), count as usize);
            out.extend(rows.iter().filter(|r| r.dwState == ESTABLISHED).map(|r| Connection { pid: r.dwOwningPid, local: v4(r.dwLocalAddr), remote: v4(r.dwRemoteAddr), port: port(r.dwRemotePort) }));
        }
        let buffer = table(AF_INET6);
        if let Some(&count) = buffer.first() {
            let rows = std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<MIB_TCP6ROW_OWNER_PID>(), count as usize);
            out.extend(rows.iter().filter(|r| r.dwState == ESTABLISHED).map(|r| Connection { pid: r.dwOwningPid, local: IpAddr::from(r.ucLocalAddr), remote: IpAddr::from(r.ucRemoteAddr), port: port(r.dwRemotePort) }));
        }
    }
    out
}

/// Groups internet connections by program, told apart by the local address each one uses.
pub fn group(connections: &[Connection], exit: &[IpAddr], direct: &[IpAddr], path_of: impl Fn(u32) -> String) -> Vec<Program> {
    let mut programs: BTreeMap<String, Program> = BTreeMap::new();
    let mut paths: std::collections::HashMap<u32, String> = Default::default();
    for c in connections {
        let way = if exit.contains(&c.local) { Way::Exit } else if direct.contains(&c.local) { Way::Direct } else { continue };
        if rules::reserved(Prefix::host(c.remote)).is_some() {
            continue; // the local network, this PC, or the tailnet
        }
        let path = paths.entry(c.pid).or_insert_with(|| path_of(c.pid)).clone();
        let name = path.rsplit('\\').next().filter(|n| !n.is_empty()).map_or_else(|| "Windows".to_string(), |n| n.trim_end_matches(".exe").to_string());
        let program = programs.entry(path.to_ascii_lowercase()).or_insert_with(|| Program { path, name, peers: vec![] });
        if !program.peers.contains(&(c.remote, c.port, way)) {
            program.peers.push((c.remote, c.port, way));
        }
    }
    let mut out: Vec<_> = programs.into_values().collect();
    out.sort_by(|a, b| b.peers.len().cmp(&a.peers.len()).then_with(|| a.name.cmp(&b.name)));
    out
}

/// Internet names Windows looked up recently, with their addresses.
pub fn recent_names() -> Result<Vec<(String, Vec<IpAddr>)>, String> {
    let out = system::powershell("Get-DnsClientCache -Type A,AAAA -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.Entry)|$($_.Data)\" }")?;
    Ok(parse_names(&out))
}

pub fn parse_names(out: &str) -> Vec<(String, Vec<IpAddr>)> {
    let mut names: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    for line in out.lines() {
        let Some((name, address)) = line.trim().split_once('|') else { continue };
        let Ok(ip) = address.parse::<IpAddr>() else { continue };
        if rules::reserved(Prefix::host(ip)).is_some() {
            continue;
        }
        let Ok(rules::Target::Domain { name, wildcard: false }) = rules::parse_target(name) else { continue };
        if name.ends_with(".arpa") || name.ends_with(".local") {
            continue;
        }
        let ips = names.entry(name).or_default();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    names.into_iter().collect()
}

/// Bytes through each connection, by day.
#[derive(Default, Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Usage {
    /// The adapters' counters at the last sample: normal connection, Tailscale.
    last: Option<(u64, u64)>,
    /// "2026-11-30" to (direct, exit node) bytes.
    pub days: BTreeMap<String, (u64, u64)>,
}

impl Usage {
    /// `normal` and `tailscale` are running totals that restart from 0 after a reboot.
    pub fn sample(&mut self, day: &str, normal: u64, tailscale: u64) {
        if let Some((n, t)) = self.last.replace((normal, tailscale)) {
            let since = |now: u64, then: u64| now.checked_sub(then).unwrap_or(now);
            let (normal, exit) = (since(normal, n), since(tailscale, t));
            let total = self.days.entry(day.to_string()).or_default();
            // Tailscale's packets travel over the normal connection too, so they are taken off it.
            total.0 += normal.saturating_sub(exit);
            total.1 += exit;
            while self.days.len() > DAYS_KEPT {
                self.days.pop_first();
            }
        }
    }
    /// Sum over the days starting with `prefix`: a day, or a month such as "2026-11".
    pub fn total(&self, prefix: &str) -> (u64, u64) {
        self.days.iter().filter(|d| d.0.starts_with(prefix)).fold((0, 0), |a, d| (a.0 + d.1 .0, a.1 + d.1 .1))
    }
}

/// Bytes in and out of an adapter since it came up.
pub fn counter(luid: u64) -> Option<u64> {
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        (GetIfEntry2(&mut row) == 0).then(|| row.InOctets.saturating_add(row.OutOctets))
    }
}

/// Today's date on this PC's clock.
pub fn today() -> String {
    let mut t = unsafe { std::mem::zeroed() };
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t) };
    format!("{:04}-{:02}-{:02}", t.wYear, t.wMonth, t.wDay)
}

pub fn bytes_text(b: u64) -> String {
    match b {
        0..1_000_000 => format!("{} KB", b / 1_000),
        1_000_000..1_000_000_000 => format!("{:.0} MB", b as f64 / 1e6),
        _ => format!("{:.1} GB", b as f64 / 1e9),
    }
}

/// The exit node's recent ping times; None is a ping without an answer.
#[derive(Default, Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Latency {
    pub samples: Vec<Option<u32>>,
}

impl Latency {
    pub fn push(&mut self, ms: Option<u32>) {
        self.samples.push(ms);
        let extra = self.samples.len().saturating_sub(SAMPLES);
        self.samples.drain(..extra);
    }
    fn median(values: impl Iterator<Item = u32>) -> Option<u32> {
        let mut v: Vec<_> = values.collect();
        v.sort_unstable();
        v.get(v.len() / 2).copied()
    }
    pub fn usual(&self) -> Option<u32> {
        Self::median(self.samples.iter().flatten().copied())
    }
    /// (recent, usual) when the last few pings are far worse than normal.
    pub fn slow(&self) -> Option<(u32, u32)> {
        let answered: Vec<u32> = self.samples.iter().flatten().copied().collect();
        if answered.len() < 20 {
            return None;
        }
        let (recent, usual) = (Self::median(answered[answered.len() - 5..].iter().copied())?, self.usual()?);
        (recent > (usual * 2).max(usual + 60)).then_some((recent, usual))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_are_grouped_by_program_and_way() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let c = |pid, local: &str, remote: &str| Connection { pid, local: ip(local), remote: ip(remote), port: 443 };
        let list = [
            c(1, "100.1.1.1", "1.1.1.1"),
            c(1, "100.1.1.1", "1.1.1.1"),
            c(1, "192.168.0.2", "8.8.8.8"),
            c(2, "100.1.1.1", "9.9.9.9"),
            c(2, "100.1.1.1", "100.100.2.2"), // tailnet
            c(2, "192.168.0.2", "192.168.0.1"), // LAN
            c(3, "127.0.0.1", "1.1.1.1"),
        ];
        let out = group(&list, &[ip("100.1.1.1")], &[ip("192.168.0.2")], |p| if p == 1 { r"C:\a\Browser.exe".into() } else { String::new() });
        assert_eq!(out.iter().map(|p| (p.name.as_str(), p.peers.len())).collect::<Vec<_>>(), [("Browser", 2), ("Windows", 1)]);
        assert_eq!(out[0].peers[1], (ip("8.8.8.8"), 443, Way::Direct));
    }

    #[test]
    fn recent_names_skip_local_ones() {
        let out = "a.com|1.2.3.4\r\nA.com|1.2.3.5\na.com|1.2.3.4\nrouter.local|1.2.3.4\nnas.home|192.168.0.5\n4.3.2.1.in-addr.arpa|1.2.3.4\npc.x.ts.net|1.2.3.4\nbad line\n";
        let names = parse_names(out);
        assert_eq!((names.len(), names[0].0.as_str(), names[0].1.len()), (1, "a.com", 2));
    }

    #[test]
    fn usage_adds_what_moved_and_survives_a_reboot() {
        let mut u = Usage::default();
        u.sample("2026-11-30", 1000, 100); // first look: nothing to compare with
        u.sample("2026-11-30", 1600, 300);
        u.sample("2026-12-01", 50, 10); // counters restarted
        assert_eq!(u.total("2026-11-30"), (400, 200));
        assert_eq!(u.total("2026-12"), (40, 10));
        assert_eq!((bytes_text(5_000), bytes_text(1_500_000_000)), ("5 KB".into(), "1.5 GB".into()));
    }

    #[test]
    fn slowness_is_judged_against_the_usual_time() {
        let mut l = Latency::default();
        for _ in 0..30 {
            l.push(Some(70));
        }
        assert_eq!(l.slow(), None);
        for _ in 0..5 {
            l.push(Some(250));
            l.push(None);
        }
        assert_eq!(l.slow(), Some((250, 70)));
        for _ in 0..200 {
            l.push(Some(70));
        }
        assert_eq!((l.samples.len(), l.slow()), (SAMPLES, None));
    }
}
