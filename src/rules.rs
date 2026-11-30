//! Settings, what a rule means, and which routes and firewall permits follow. No Windows calls here.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::Path;

pub const LEAGUE: &str = "preset:league";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub struct Prefix {
    pub addr: u32,
    pub len: u8,
}

impl Prefix {
    pub fn new(ip: Ipv4Addr, len: u8) -> Self {
        Prefix { addr: u32::from(ip) & mask(len), len }
    }
    pub fn ip(self) -> Ipv4Addr {
        self.addr.into()
    }
    pub fn mask(self) -> u32 {
        mask(self.len)
    }
    pub fn contains(self, ip: u32) -> bool {
        ip & self.mask() == self.addr
    }
    fn overlaps(self, other: Prefix) -> bool {
        self.contains(other.addr) || other.contains(self.addr)
    }
}

fn mask(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0)
}

/// Ranges a rule may never touch: rerouting them would break the tailnet or the local network.
pub fn reserved(p: Prefix) -> Option<&'static str> {
    let ranges = [
        ([100, 64, 0, 0], 10, "That is a Tailscale address; it always goes through Tailscale."),
        ([10, 0, 0, 0], 8, LOCAL),
        ([172, 16, 0, 0], 12, LOCAL),
        ([192, 168, 0, 0], 16, LOCAL),
        ([169, 254, 0, 0], 16, LOCAL),
        ([127, 0, 0, 0], 8, "That address is this PC itself."),
        ([0, 0, 0, 0], 8, "That is not an internet address."),
        ([224, 0, 0, 0], 3, "That is not an internet address."),
    ];
    ranges.iter().find(|(a, l, _)| p.overlaps(Prefix::new((*a).into(), *l))).map(|r| r.2)
}
const LOCAL: &str = "That is on your local network; it already connects directly.";

#[derive(Debug, PartialEq)]
pub enum Target {
    Net(Prefix),
    Domain(String),
    League,
}

/// Accepts a link, a domain, an IPv4 address or a range such as 1.2.3.0/24.
pub fn parse_target(input: &str) -> Result<Target, String> {
    let s = input.trim();
    if s == LEAGUE {
        return Ok(Target::League);
    }
    let (net, bits) = match s.split_once("://") {
        // A link: only its host matters, never a range.
        Some((_, rest)) => (rest.split(['/', '?', '#', ':']).next().unwrap_or(""), None),
        None => s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b))),
    };
    if let Ok(ip) = net.parse::<Ipv4Addr>() {
        let len = match bits {
            None | Some("") => 32,
            Some(b) => b.parse::<u8>().ok().filter(|l| *l <= 32).ok_or("A range ends in /8 to /32.")?,
        };
        if len < 8 {
            return Err("That range is too large. Use /8 or smaller ranges, or switch the mode.".into());
        }
        let p = Prefix::new(ip, len);
        return reserved(p).map_or(Ok(Target::Net(p)), |why| Err(why.into()));
    }
    let host = s.split_once("://").map_or(s, |x| x.1);
    let host = host.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    if host.matches(':').count() > 1 || host.starts_with('[') {
        return Err("IPv6 addresses aren't supported yet.".into());
    }
    let host = host.split(':').next().unwrap_or("").trim_end_matches('.').to_ascii_lowercase();
    if host.contains('*') {
        return Err("Wildcards aren't supported. Add each name, such as images.example.com.".into());
    }
    let label = |l: &str| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let valid = host.len() <= 253 && host.contains('.') && host.split('.').all(label) && host.rsplit('.').next().is_some_and(|t| t.chars().any(|c| c.is_ascii_alphabetic()));
    if valid {
        Ok(Target::Domain(host))
    } else {
        Err(format!("\"{s}\" isn't a link, domain or IP address."))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub enum Mode {
    /// Everything goes through the exit node except the list.
    #[default]
    ViaExit,
    /// Everything goes direct except the list.
    Direct,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Rule {
    pub target: String,
    pub on: bool,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub on: bool,
    pub mode: Mode,
    /// Used in `ViaExit` mode: these go direct.
    pub direct: Vec<Rule>,
    /// Used in `Direct` mode: these go through the exit node.
    pub exit: Vec<Rule>,
    pub tray: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { on: true, mode: Mode::ViaExit, direct: vec![Rule { target: LEAGUE.into(), on: false }], exit: vec![], tray: true }
    }
}

impl Config {
    /// A missing file means defaults; a damaged one is an error, so it is never silently overwritten.
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s).map_err(|e| format!("The settings file is damaged ({e}): {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("Couldn't read the settings: {e}")),
        }
    }
    pub fn list(&self) -> &[Rule] {
        match self.mode {
            Mode::ViaExit => &self.direct,
            Mode::Direct => &self.exit,
        }
    }
    pub fn list_mut(&mut self) -> &mut Vec<Rule> {
        match self.mode {
            Mode::ViaExit => &mut self.direct,
            Mode::Direct => &mut self.exit,
        }
    }
    /// Adds every link, domain or address in `text` to the current list. Returns how many, plus the problems.
    pub fn add(&mut self, text: &str) -> (usize, Vec<String>) {
        let (mut added, mut errors) = (0, vec![]);
        for word in text.split([' ', ',', ';', '\n', '\r', '\t']).filter(|w| !w.is_empty()) {
            let target = match parse_target(word) {
                Ok(Target::Domain(d)) => d,
                Ok(Target::Net(p)) if p.len == 32 => p.ip().to_string(),
                Ok(Target::Net(p)) => format!("{}/{}", p.ip(), p.len),
                Ok(Target::League) => LEAGUE.into(),
                Err(e) => {
                    errors.push(e);
                    continue;
                }
            };
            let list = self.list_mut();
            match list.iter_mut().find(|r| r.target == target) {
                Some(r) => r.on = true,
                None => list.push(Rule { target, on: true }),
            }
            added += 1;
        }
        (added, errors)
    }
}

/// Writes beside the file and renames, so a crash never leaves half a file.
pub fn save_json(path: &Path, value: &impl Serialize) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    std::fs::rename(tmp, path)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Via {
    Direct,
    Exit,
}

#[derive(Default, PartialEq, Debug)]
pub struct Plan {
    pub routes: BTreeMap<Prefix, Via>,
    /// Destinations allowed past Tailscale's firewall; /0 means all of them.
    pub permits: BTreeSet<Prefix>,
}

/// `listed` are the resolved prefixes of the enabled rules in the current mode.
pub fn plan(config: &Config, exit_active: bool, listed: &[Prefix]) -> Plan {
    let mut plan = Plan::default();
    // With no exit node selected in Tailscale everything is direct already.
    if !config.on || !exit_active {
        return plan;
    }
    let listed = listed.iter().copied().filter(|p| p.len >= 8 && reserved(*p).is_none());
    match config.mode {
        Mode::ViaExit => {
            for p in listed {
                plan.routes.insert(p, Via::Direct);
                plan.permits.insert(p);
            }
        }
        Mode::Direct => {
            // Two halves beat Tailscale's single default route without touching it.
            for half in [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)] {
                plan.routes.insert(Prefix::new(half, 1), Via::Direct);
            }
            plan.permits.insert(Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
            plan.routes.extend(listed.map(|p| (p, Via::Exit)));
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        match parse_target(s) {
            Ok(Target::Net(p)) => p,
            other => panic!("{s}: {other:?}"),
        }
    }

    #[test]
    fn reads_links_domains_and_addresses() {
        for s in ["https://user@Images.Example.com:443/a/b.png?x=1", "images.example.com.", " images.example.com "] {
            assert_eq!(parse_target(s), Ok(Target::Domain("images.example.com".into())), "{s}");
        }
        assert_eq!(p("1.2.3.4"), Prefix::new([1, 2, 3, 4].into(), 32));
        assert_eq!(p("1.2.3.200/24"), Prefix::new([1, 2, 3, 0].into(), 24));
        assert_eq!(p("http://8.8.8.8/"), Prefix::new([8, 8, 8, 8].into(), 32));
    }

    #[test]
    fn refuses_what_would_break_the_network() {
        for s in ["100.100.100.100", "192.168.1.1", "10.0.0.0/8", "127.0.0.1", "0.0.0.0/0", "8.0.0.0/7", "1.2.3.4/33", "*.example.com", "localhost", "2001:db8::1", "1.2.3", ""] {
            assert!(parse_target(s).is_err(), "{s}");
        }
    }

    #[test]
    fn adding_skips_duplicates_and_reports_bad_words() {
        let mut c = Config::default();
        let (n, errors) = c.add("https://a.com/x.png, a.com nonsense 1.2.3.4");
        assert_eq!((n, errors.len(), c.direct.len(), c.exit.len()), (3, 1, 3, 0));
    }

    #[test]
    fn via_exit_mode_routes_only_the_list_direct() {
        let c = Config::default();
        let plan = plan(&c, true, &[p("1.2.3.4"), Prefix::new([192, 168, 0, 1].into(), 32)]);
        assert_eq!(plan.routes.into_iter().collect::<Vec<_>>(), [(p("1.2.3.4"), Via::Direct)]);
        assert_eq!(plan.permits.into_iter().collect::<Vec<_>>(), [p("1.2.3.4")]);
    }

    #[test]
    fn direct_mode_sends_everything_direct_but_the_list() {
        let c = Config { mode: Mode::Direct, ..Config::default() };
        let plan = plan(&c, true, &[p("1.2.3.4")]);
        assert_eq!(plan.routes.len(), 3);
        assert_eq!(plan.routes[&p("1.2.3.4")], Via::Exit);
        assert_eq!(plan.permits.into_iter().collect::<Vec<_>>(), [Prefix { addr: 0, len: 0 }]);
    }

    #[test]
    fn nothing_changes_when_off_or_without_an_exit_node() {
        let off = Config { on: false, mode: Mode::Direct, ..Config::default() };
        assert_eq!(plan(&off, true, &[p("1.2.3.4")]), Plan::default());
        assert_eq!(plan(&Config::default(), false, &[p("1.2.3.4")]), Plan::default());
    }

    #[test]
    fn bundled_riot_ranges_are_usable() {
        let list = include_str!("../assets/riot-prefixes.txt");
        assert!(list.lines().count() > 5);
        for line in list.lines() {
            p(line);
        }
    }
}
