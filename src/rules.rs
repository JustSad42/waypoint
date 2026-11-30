//! Settings, what a rule means, and which routes and firewall permits follow. No Windows calls here.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub const LEAGUE: &str = "preset:league";

/// A service whose own network can be listed: everything its autonomous system announces.
#[derive(Debug, PartialEq)]
pub struct Preset {
    pub id: &'static str,
    pub name: &'static str,
    pub asn: u32,
    pub covers: &'static str,
}

pub const PRESETS: [Preset; 4] = [
    Preset { id: LEAGUE, name: "League of Legends", asn: 6507, covers: "Game servers (Riot's network)" },
    Preset { id: "preset:steam", name: "Steam", asn: 32590, covers: "Valve's network: store, matchmaking, Valve games" },
    Preset { id: "preset:blizzard", name: "Battle.net", asn: 57976, covers: "Blizzard's network" },
    Preset { id: "preset:roblox", name: "Roblox", asn: 22697, covers: "Roblox's network" },
];

pub fn preset(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.id == id)
}

/// Programs that must never be pulled out of Tailscale: it, the system's shared services, and ourselves.
const NEVER: [&str; 6] = ["tailscaled.exe", "tailscale.exe", "tailscale-ipn.exe", "svchost.exe", "services.exe", "waypoint.exe"];
const MAX_APPS: usize = 100;

/// A program chosen to skip the exit node, by its full path.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct AppRule {
    pub path: String,
    pub on: bool,
}

impl AppRule {
    /// The file name without `.exe`.
    pub fn name(&self) -> &str {
        let file = self.path.rsplit(['\\', '/']).next().unwrap_or(&self.path);
        file.strip_suffix(".exe").or_else(|| file.strip_suffix(".EXE")).unwrap_or(file)
    }
}

/// A full path to a program on a local drive that may skip the exit node.
pub fn check_app(path: &str) -> Result<String, String> {
    let path = path.trim().trim_matches('"').replace('/', "\\");
    let mut chars = path.chars();
    let drive = chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.next() == Some(':') && chars.next() == Some('\\');
    let file = path.rsplit('\\').next().unwrap_or("").to_ascii_lowercase();
    if !drive || path.len() > 520 || path.chars().any(char::is_control) || !file.ends_with(".exe") {
        Err("Choose a program (.exe) on this PC.".into())
    } else if NEVER.contains(&file.as_str()) {
        Err(format!("{file} can't skip the exit node: Tailscale or Windows depends on it."))
    } else {
        Ok(path)
    }
}
const MAX_RULES: usize = 500;
const MAX_PROFILES: usize = 20;

/// An address range, IPv4 or IPv6.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

pub fn width(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u32::from(a).into(),
        IpAddr::V6(a) => a.into(),
    }
}

fn mask(len: u8, width: u8) -> u128 {
    let host = u32::from(width - len.min(width));
    let all = u128::MAX >> (128 - u32::from(width));
    all & u128::MAX.checked_shl(host).unwrap_or(0)
}

impl Prefix {
    pub fn new(ip: IpAddr, len: u8) -> Self {
        let len = len.min(width(ip));
        let net = bits(ip) & mask(len, width(ip));
        let addr = match ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from(net as u32)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(net)),
        };
        Prefix { addr, len }
    }
    pub fn host(ip: IpAddr) -> Self {
        Prefix { addr: ip, len: width(ip) }
    }
    pub fn is_v6(self) -> bool {
        self.addr.is_ipv6()
    }
    pub fn contains(self, ip: IpAddr) -> bool {
        ip.is_ipv6() == self.is_v6() && bits(ip) & mask(self.len, width(ip)) == bits(self.addr)
    }
    fn overlaps(self, other: Prefix) -> bool {
        self.contains(other.addr) || other.contains(self.addr)
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.len == width(self.addr) { write!(f, "{}", self.addr) } else { write!(f, "{}/{}", self.addr, self.len) }
    }
}

const LOCAL: &str = "That is on your local network; it already connects directly.";
const NOT_PUBLIC: &str = "That is not an internet address.";

/// Ranges a rule may never touch: rerouting them would break the tailnet or the local network.
pub fn reserved(p: Prefix) -> Option<&'static str> {
    let v4 = |a: [u8; 4], len| Prefix::new(IpAddr::from(a), len);
    let v6 = |a: u16, len| Prefix::new(IpAddr::from([a, 0, 0, 0, 0, 0, 0, 0]), len);
    let ranges = [
        (v4([100, 64, 0, 0], 10), "That is a Tailscale address; it always goes through Tailscale."),
        (v4([10, 0, 0, 0], 8), LOCAL),
        (v4([172, 16, 0, 0], 12), LOCAL),
        (v4([192, 168, 0, 0], 16), LOCAL),
        (v4([169, 254, 0, 0], 16), LOCAL),
        (v4([127, 0, 0, 0], 8), "That address is this PC itself."),
        (v4([0, 0, 0, 0], 8), NOT_PUBLIC),
        (v4([224, 0, 0, 0], 3), NOT_PUBLIC),
        (v6(0, 8), NOT_PUBLIC),
        (v6(0xfc00, 7), "That is a local or Tailscale address; it is never rerouted."),
        (v6(0xfe80, 10), LOCAL),
        (v6(0xff00, 8), NOT_PUBLIC),
    ];
    ranges.iter().find(|r| p.overlaps(r.0)).map(|r| r.1)
}

#[derive(Debug, PartialEq, Clone)]
pub enum Target {
    Net(Prefix),
    /// `wildcard` also covers every subdomain.
    Domain { name: String, wildcard: bool },
    Preset(&'static Preset),
}

impl Target {
    /// The form kept in the settings file.
    pub fn canonical(&self) -> String {
        match self {
            Target::Net(p) => p.to_string(),
            Target::Domain { name, wildcard: true } => format!("*.{name}"),
            Target::Domain { name, .. } => name.clone(),
            Target::Preset(p) => p.id.into(),
        }
    }
    /// Whether a looked-up name belongs to this rule.
    pub fn covers(&self, host: &str) -> bool {
        let Target::Domain { name, wildcard } = self else { return false };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if *wildcard {
            host == *name || host.strip_suffix(name.as_str()).is_some_and(|h| h.ends_with('.'))
        } else {
            host == *name || host.strip_prefix("www.") == Some(name.as_str()) || name.strip_prefix("www.") == Some(host.as_str())
        }
    }
    /// The names looked up regularly for this rule (both spellings, since sites redirect between them).
    pub fn hosts(&self) -> Vec<String> {
        match self {
            Target::Domain { name, wildcard: false } => {
                let other = name.strip_prefix("www.").map_or_else(|| format!("www.{name}"), String::from);
                vec![name.clone(), other]
            }
            Target::Domain { name, .. } => vec![name.clone()],
            _ => vec![],
        }
    }
}

/// The host part of what follows `://` in a link.
fn url_host(rest: &str) -> &str {
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    if let Some(inside) = host.strip_prefix('[') {
        return inside.split(']').next().unwrap_or("");
    }
    match host.split_once(':') {
        Some((h, port)) if !port.contains(':') => h,
        _ => host,
    }
}

/// Accepts a link, a domain (also `*.example.com`), an IPv4 or IPv6 address, or a range.
pub fn parse_target(input: &str) -> Result<Target, String> {
    let s = input.trim();
    if let Some(p) = preset(s) {
        return Ok(Target::Preset(p));
    }
    let (net, range) = match s.split_once("://") {
        // A link: only its host matters, never a range.
        Some((_, rest)) => (url_host(rest), None),
        None => s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b))),
    };
    let net = net.strip_prefix('[').and_then(|n| n.strip_suffix(']')).unwrap_or(net);
    if let Ok(ip) = net.parse::<IpAddr>() {
        let full = width(ip);
        let len = match range {
            None | Some("") => full,
            Some(b) => b.parse::<u8>().ok().filter(|l| *l <= full).ok_or("A range ends in a number, such as /24.")?,
        };
        let min = if ip.is_ipv4() { 8 } else { 16 };
        if len < min {
            return Err(format!("That range is too large. Use /{min} or smaller ranges, or switch the mode."));
        }
        let p = Prefix::new(ip, len);
        return reserved(p).map_or(Ok(Target::Net(p)), |why| Err(why.into()));
    }
    let host = url_host(s.split_once("://").map_or(s, |x| x.1)).trim_end_matches('.').to_ascii_lowercase();
    let (name, wildcard) = match host.strip_prefix("*.") {
        Some(rest) => (rest.to_string(), true),
        None => (host, false),
    };
    if name.contains('*') {
        return Err("A * only works at the start, such as *.example.com.".into());
    }
    let label = |l: &str| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let valid = name.len() <= 253 && name.contains('.') && name.split('.').all(label) && name.rsplit('.').next().is_some_and(|t| t.chars().any(|c| c.is_ascii_alphabetic()));
    if !valid {
        Err(format!("\"{s}\" isn't a link, domain or IP address."))
    } else if name == "ts.net" || name.ends_with(".ts.net") {
        Err("Tailscale names always go through Tailscale.".into())
    } else {
        Ok(Target::Domain { name, wildcard })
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

fn zero(v: &u64) -> bool {
    *v == 0
}

fn no(v: &bool) -> bool {
    !*v
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Rule {
    pub target: String,
    pub on: bool,
    /// Unix time at which the rule switches itself off; 0 means never.
    #[serde(default, skip_serializing_if = "zero")]
    pub until: u64,
    /// Only while the game is running (League preset).
    #[serde(default, skip_serializing_if = "no")]
    pub auto: bool,
}

impl Rule {
    pub fn new(target: impl Into<String>, on: bool) -> Self {
        Rule { target: target.into(), on, until: 0, auto: false }
    }
    pub fn active(&self, now: u64, game: bool) -> bool {
        self.on && (self.until == 0 || now < self.until) && (!self.auto || game)
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub name: String,
    pub mode: Mode,
    /// Used in `ViaExit` mode: these go direct.
    pub direct: Vec<Rule>,
    /// Used in `Direct` mode: these go through the exit node.
    pub exit: Vec<Rule>,
    /// Used in `ViaExit` mode: these programs go direct, when per-program routing is on.
    pub apps: Vec<AppRule>,
}

impl Default for Profile {
    fn default() -> Self {
        Profile { name: "Default".into(), mode: Mode::ViaExit, direct: vec![Rule::new(LEAGUE, false)], exit: vec![], apps: vec![] }
    }
}

impl Profile {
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
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub on: bool,
    pub tray: bool,
    /// Waypoint answers lookups for listed names itself.
    pub dns: bool,
    /// Per-program routing, which loads a driver. Off unless the user asks.
    pub apps_on: bool,
    pub notify: bool,
    /// Ctrl+Alt+W switches to the next profile.
    pub hotkey: bool,
    pub paused_until: u64,
    pub active: usize,
    /// Never empty once loaded.
    pub profiles: Vec<Profile>,
    // Version 0.1.0 kept one list at the top level; `parse` moves it into a profile.
    #[serde(skip_serializing)]
    mode: Option<Mode>,
    #[serde(skip_serializing)]
    direct: Option<Vec<Rule>>,
    #[serde(skip_serializing)]
    exit: Option<Vec<Rule>>,
}

impl Default for Config {
    fn default() -> Self {
        Config { on: true, tray: true, dns: true, apps_on: false, notify: true, hotkey: true, paused_until: 0, active: 0, profiles: vec![Profile::default()], mode: None, direct: None, exit: None }
    }
}

impl Config {
    fn parse(json: &str) -> Result<Config, serde_json::Error> {
        let value: serde_json::Value = serde_json::from_str(json)?;
        let has_profiles = value.get("profiles").and_then(|p| p.as_array()).is_some_and(|p| !p.is_empty());
        let mut c: Config = serde_json::from_value(value)?;
        let (mode, direct, exit) = (c.mode.take(), c.direct.take(), c.exit.take());
        if !has_profiles {
            let base = Profile::default();
            c.profiles = vec![Profile { mode: mode.unwrap_or_default(), direct: direct.unwrap_or(base.direct), exit: exit.unwrap_or_default(), apps: vec![], name: base.name }];
        }
        c.active = c.active.min(c.profiles.len() - 1);
        Ok(c)
    }

    /// A missing file means defaults; a damaged one is an error, so it is never silently overwritten.
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(s) => Config::parse(&s).map_err(|e| format!("The settings file is damaged ({e}): {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("Couldn't read the settings: {e}")),
        }
    }

    pub fn profile(&self) -> &Profile {
        &self.profiles[self.active.min(self.profiles.len() - 1)]
    }
    pub fn profile_mut(&mut self) -> &mut Profile {
        let i = self.active.min(self.profiles.len() - 1);
        &mut self.profiles[i]
    }

    pub fn paused(&self, now: u64) -> bool {
        self.paused_until > now
    }
    /// Switched on and not paused.
    pub fn running(&self, now: u64) -> bool {
        self.on && !self.paused(now)
    }

    /// Switches off whatever ran out of time. True when something changed.
    pub fn expire(&mut self, now: u64) -> bool {
        let mut changed = false;
        if self.paused_until != 0 && self.paused_until <= now {
            self.paused_until = 0;
            changed = true;
        }
        for p in &mut self.profiles {
            for r in p.direct.iter_mut().chain(p.exit.iter_mut()) {
                if r.until != 0 && r.until <= now {
                    (r.on, r.until, changed) = (false, 0, true);
                }
            }
        }
        changed
    }

    /// Adds every link, domain or address in `text` to the current list, until `until` when it isn't 0.
    /// Returns how many, plus the problems.
    pub fn add(&mut self, text: &str, until: u64) -> (usize, Vec<String>) {
        let (mut added, mut errors) = (0, vec![]);
        for word in words(text) {
            let target = match parse_target(word) {
                Ok(t) => t.canonical(),
                Err(e) => {
                    errors.push(e);
                    continue;
                }
            };
            let list = self.profile_mut().list_mut();
            match list.iter().position(|r| r.target == target) {
                Some(i) => (list[i].on, list[i].until) = (true, until),
                None if list.len() >= MAX_RULES => {
                    errors.push(format!("A list holds at most {MAX_RULES} rules."));
                    break;
                }
                None => list.push(Rule { until, ..Rule::new(target, true) }),
            }
            added += 1;
        }
        (added, errors)
    }

    /// Adds a program to the current profile, or switches it on again.
    pub fn add_app(&mut self, path: &str) -> Result<(), String> {
        let path = check_app(path)?;
        let apps = &mut self.profile_mut().apps;
        match apps.iter().position(|a| a.path.eq_ignore_ascii_case(&path)) {
            Some(i) => apps[i].on = true,
            None if apps.len() >= MAX_APPS => return Err(format!("At most {MAX_APPS} programs.")),
            None => apps.push(AppRule { path, on: true }),
        }
        Ok(())
    }

    /// A new profile starting as a copy of the current one.
    pub fn add_profile(&mut self, name: &str) -> Result<(), String> {
        let name = clean_name(name).ok_or("Give the profile a name.")?;
        if self.profiles.len() >= MAX_PROFILES {
            return Err(format!("At most {MAX_PROFILES} profiles."));
        }
        if self.profiles.iter().any(|p| p.name.eq_ignore_ascii_case(&name)) {
            return Err("There is already a profile with that name.".into());
        }
        let copy = Profile { name, ..self.profile().clone() };
        self.profiles.push(copy);
        self.active = self.profiles.len() - 1;
        Ok(())
    }

    pub fn remove_profile(&mut self, index: usize) {
        if self.profiles.len() > 1 && index < self.profiles.len() {
            self.profiles.remove(index);
            if self.active >= index {
                self.active = self.active.saturating_sub(1);
            }
        }
    }

    /// Takes the profiles from an exported file, checking every rule. Settings of this PC stay as they are.
    /// Returns how many rules were left out because they weren't valid.
    pub fn import(&mut self, json: &str) -> Result<usize, String> {
        if json.len() > 1_000_000 {
            return Err("That file is too large to be a Waypoint export.".into());
        }
        let value: serde_json::Value = serde_json::from_str(json).map_err(|_| "That isn't a Waypoint export.")?;
        if value.get("profiles").is_none() && value.get("direct").is_none() {
            return Err("That isn't a Waypoint export.".into());
        }
        let mut incoming = Config::parse(json).map_err(|e| format!("That file couldn't be read: {e}"))?;
        let mut dropped = 0;
        incoming.profiles.truncate(MAX_PROFILES);
        for (i, p) in incoming.profiles.iter_mut().enumerate() {
            p.name = clean_name(&p.name).unwrap_or_else(|| format!("Profile {}", i + 1));
            for list in [&mut p.direct, &mut p.exit] {
                let before = list.len();
                list.retain_mut(|r| parse_target(&r.target).map(|t| r.target = t.canonical()).is_ok());
                list.truncate(MAX_RULES);
                dropped += before - list.len();
            }
            let before = p.apps.len();
            p.apps.retain_mut(|a| check_app(&a.path).map(|path| a.path = path).is_ok());
            p.apps.truncate(MAX_APPS);
            dropped += before - p.apps.len();
        }
        self.active = incoming.active.min(incoming.profiles.len() - 1);
        self.profiles = incoming.profiles;
        Ok(dropped)
    }
}

pub fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split([' ', ',', ';', '\n', '\r', '\t']).filter(|w| !w.is_empty())
}

fn clean_name(name: &str) -> Option<String> {
    let name: String = name.trim().chars().filter(|c| !c.is_control()).take(40).collect();
    (!name.is_empty()).then_some(name)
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
    /// Destinations allowed past Tailscale's firewall; a /0 means all of that family.
    pub permits: BTreeSet<Prefix>,
}

/// What the PC can currently reach.
#[derive(Clone, Copy, Default, Debug)]
pub struct Reach {
    pub exit4: bool,
    pub exit6: bool,
    pub direct6: bool,
}

/// `listed` are the resolved ranges of the active rules in the current mode.
pub fn plan(mode: Mode, running: bool, reach: Reach, listed: &[Prefix]) -> Plan {
    let mut plan = Plan::default();
    // With no exit node selected in Tailscale everything is direct already.
    if !running || !reach.exit4 {
        return plan;
    }
    let listed = listed.iter().copied().filter(|p| p.len >= if p.is_v6() { 16 } else { 8 } && reserved(*p).is_none());
    match mode {
        Mode::ViaExit => {
            for p in listed.filter(|p| !p.is_v6() || reach.direct6) {
                plan.routes.insert(p, Via::Direct);
                plan.permits.insert(p);
            }
        }
        Mode::Direct => {
            // Two halves beat Tailscale's single default route without touching it.
            let mut families = vec![(IpAddr::from([0u8; 4]), IpAddr::from([128, 0, 0, 0]))];
            if reach.direct6 {
                families.push((IpAddr::from([0u16; 8]), IpAddr::from([0x8000, 0, 0, 0, 0, 0, 0, 0])));
            }
            for (low, high) in families {
                plan.routes.insert(Prefix::new(low, 1), Via::Direct);
                plan.routes.insert(Prefix::new(high, 1), Via::Direct);
                plan.permits.insert(Prefix::new(low, 0));
            }
            plan.routes.extend(listed.filter(|p| !p.is_v6() || reach.exit6).map(|p| (p, Via::Exit)));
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
    fn domain(name: &str, wildcard: bool) -> Target {
        Target::Domain { name: name.into(), wildcard }
    }
    const V4: Reach = Reach { exit4: true, exit6: true, direct6: false };

    #[test]
    fn reads_links_domains_and_addresses() {
        for s in ["https://user@Images.Example.com:443/a/b.png?x=1", "images.example.com.", " images.example.com ", "images.example.com/a.png"] {
            assert_eq!(parse_target(s), Ok(domain("images.example.com", false)), "{s}");
        }
        assert_eq!(parse_target("*.Example.com"), Ok(domain("example.com", true)));
        assert_eq!(p("1.2.3.4").to_string(), "1.2.3.4");
        assert_eq!(p("1.2.3.200/24").to_string(), "1.2.3.0/24");
        assert_eq!(p("http://8.8.8.8:80/"), p("8.8.8.8"));
        assert_eq!(p("2606:4700::1111").to_string(), "2606:4700::1111");
        assert_eq!(p("[2606:4700::1111]"), p("2606:4700::1111"));
        assert_eq!(p("https://[2606:4700::1111]:443/x"), p("2606:4700::1111"));
        assert_eq!(p("2606:4700:aaaa::/32").to_string(), "2606:4700::/32");
    }

    #[test]
    fn refuses_what_would_break_the_network() {
        for s in [
            "100.100.100.100", "192.168.1.1", "10.0.0.0/8", "127.0.0.1", "0.0.0.0/0", "8.0.0.0/7", "1.2.3.4/33", "*.com", "a.*.com", "localhost",
            "::1", "fe80::1", "fd7a:115c:a1e0::53", "ff02::1", "::ffff:192.168.0.1", "::/0", "2000::/3", "pc.tail1234.ts.net", "*.ts.net", "1.2.3", "",
        ] {
            assert!(parse_target(s).is_err(), "{s}");
        }
    }

    #[test]
    fn names_match_their_rules() {
        let exact = domain("example.com", false);
        assert!(exact.covers("example.com") && exact.covers("WWW.example.com.") && !exact.covers("img.example.com"));
        let wild = domain("example.com", true);
        assert!(wild.covers("a.b.example.com") && wild.covers("example.com") && !wild.covers("badexample.com") && !wild.covers("example.com.evil.net"));
        assert_eq!(exact.hosts(), ["example.com", "www.example.com"]);
    }

    #[test]
    fn adding_skips_duplicates_and_reports_bad_words() {
        let mut c = Config::default();
        let (n, errors) = c.add("https://a.com/x.png, a.com nonsense 1.2.3.4", 0);
        assert_eq!((n, errors.len(), c.profile().direct.len(), c.profile().exit.len()), (3, 1, 3, 0));
    }

    #[test]
    fn temporary_rules_and_pauses_run_out() {
        let mut c = Config::default();
        c.add("a.com", 100);
        c.paused_until = 50;
        assert!(c.paused(49) && !c.running(49) && c.running(50));
        assert!(c.profile().direct[1].active(99, false) && !c.profile().direct[1].active(100, false));
        assert!(c.expire(100));
        assert_eq!((c.profile().direct[1].on, c.profile().direct[1].until, c.paused_until), (false, 0, 0));
        assert!(!c.expire(100));
    }

    #[test]
    fn auto_rules_need_the_game() {
        let r = Rule { auto: true, ..Rule::new(LEAGUE, true) };
        assert!(!r.active(1, false) && r.active(1, true));
    }

    #[test]
    fn settings_from_the_first_version_are_kept() {
        let old = r#"{"on":false,"mode":"Direct","direct":[{"target":"a.com","on":true}],"exit":[{"target":"b.com","on":true}],"tray":false}"#;
        let c = Config::parse(old).unwrap();
        assert_eq!((c.on, c.tray, c.dns, c.profiles.len(), c.profile().mode), (false, false, true, 1, Mode::Direct));
        assert_eq!((c.profile().direct[0].target.as_str(), c.profile().exit[0].target.as_str()), ("a.com", "b.com"));
        // and survive a save and reload
        assert_eq!(Config::parse(&serde_json::to_string(&c).unwrap()).unwrap(), c);
        assert_eq!(Config::parse("{}").unwrap(), Config::default());
        assert_eq!(Config::parse(r#"{"profiles":[],"active":7}"#).unwrap(), Config::default());
    }

    #[test]
    fn profiles_copy_and_remove() {
        let mut c = Config::default();
        c.add_profile("  Gaming ").unwrap();
        assert!(c.add_profile("gaming").is_err() && c.add_profile("   ").is_err());
        assert_eq!((c.active, c.profile().name.as_str()), (1, "Gaming"));
        c.remove_profile(1);
        c.remove_profile(0); // the last one stays
        assert_eq!((c.profiles.len(), c.active), (1, 0));
    }

    #[test]
    fn imports_check_every_rule() {
        let mut c = Config { tray: false, ..Config::default() };
        let file = r#"{"tray":true,"active":9,"profiles":[{"name":"","mode":"ViaExit","direct":[{"target":"HTTPS://A.com/x","on":true},{"target":"192.168.1.1","on":true},{"target":"';calc","on":true}]}]}"#;
        assert_eq!(c.import(file), Ok(2));
        assert_eq!((c.tray, c.active, c.profile().name.as_str(), c.profile().direct[0].target.as_str()), (false, 0, "Profile 1", "a.com"));
        let before = c.clone();
        for bad in ["", "[]", "{}", "{\"x\":1}", "not json"] {
            assert!(c.import(bad).is_err(), "{bad}");
        }
        assert_eq!(c, before);
    }

    #[test]
    fn only_sensible_programs_can_skip_the_exit_node() {
        let mut c = Config::default();
        c.add_app(r#""C:/Games/League of Legends/Game/League of Legends.exe""#).unwrap();
        c.add_app(r"c:\games\league of legends\game\LEAGUE OF LEGENDS.EXE").unwrap();
        assert_eq!((c.profile().apps.len(), c.profile().apps[0].name()), (1, "League of Legends"));
        for bad in [r"C:\Windows\System32\svchost.exe", r"C:\Program Files\Tailscale\tailscaled.exe", r"\\server\share\a.exe", "a.exe", r"C:\a.txt", ""] {
            assert!(c.add_app(bad).is_err(), "{bad}");
        }
        let file = r#"{"profiles":[{"apps":[{"path":"C:\\ok.exe","on":true},{"path":"calc","on":true}]}]}"#;
        assert_eq!(c.import(file), Ok(1));
        assert_eq!(c.profile().apps.len(), 1);
    }

    #[test]
    fn presets_are_targets() {
        for p in &PRESETS {
            assert_eq!(parse_target(p.id), Ok(Target::Preset(p)));
        }
        assert!(parse_target("preset:nothing").is_err());
    }

    #[test]
    fn via_exit_mode_routes_only_the_list_direct() {
        let out = plan(Mode::ViaExit, true, V4, &[p("1.2.3.4"), Prefix::host(IpAddr::from([192, 168, 0, 1])), p("2606:4700::1111")]);
        // no direct IPv6 here, and never a local address
        assert_eq!(out.routes.into_iter().collect::<Vec<_>>(), [(p("1.2.3.4"), Via::Direct)]);
        assert_eq!(out.permits.into_iter().collect::<Vec<_>>(), [p("1.2.3.4")]);
        let six = plan(Mode::ViaExit, true, Reach { direct6: true, ..V4 }, &[p("2606:4700::1111")]);
        assert_eq!(six.routes.len(), 1);
    }

    #[test]
    fn direct_mode_sends_everything_direct_but_the_list() {
        let out = plan(Mode::Direct, true, V4, &[p("1.2.3.4"), p("2606:4700::1111")]);
        // two IPv4 halves, the IPv4 rule, and the IPv6 rule through the exit node
        assert_eq!(out.routes.len(), 4);
        assert_eq!(out.routes[&p("1.2.3.4")], Via::Exit);
        assert_eq!(out.permits.into_iter().collect::<Vec<_>>(), [Prefix::new(IpAddr::from([0u8; 4]), 0)]);
        let six = plan(Mode::Direct, true, Reach { direct6: true, ..V4 }, &[]);
        assert_eq!((six.routes.len(), six.permits.len()), (4, 2));
    }

    #[test]
    fn nothing_changes_when_off_or_without_an_exit_node() {
        assert_eq!(plan(Mode::Direct, false, V4, &[p("1.2.3.4")]), Plan::default());
        assert_eq!(plan(Mode::ViaExit, true, Reach::default(), &[p("1.2.3.4")]), Plan::default());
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
