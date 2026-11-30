//! Turns the settings into live routes, permits and name rules, and keeps them right as things change.
use crate::activity::{self, Latency, Usage};
use crate::rules::{self, parse_target, plan, Config, Mode, Prefix, Preset, Reach, Target, Via, PRESETS};
use crate::{dns, net, probe, split, system, wfp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Addresses a name answered with stay routed this long: connections outlive the lookup that started them.
const REMEMBER: Duration = Duration::from_secs(6 * 3600);
const RESOLVE_EVERY: Duration = Duration::from_secs(60);
const MAX_NAMES: usize = 3000;
const TAILSCALE_DNS: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[derive(Default, Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct RuleStatus {
    pub addresses: usize,
    pub error: Option<String>,
    /// An "only while the game runs" rule that is waiting for it.
    pub waiting: bool,
}

/// What the window shows. Written by the background process.
#[derive(Default, Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub exit_active: bool,
    /// None until the exit node has been pinged.
    pub exit_online: Option<bool>,
    pub game: bool,
    pub routes: usize,
    pub rules: BTreeMap<String, RuleStatus>,
    pub warnings: Vec<String>,
    pub dns_error: Option<String>,
    pub error: Option<String>,
    /// Programs the driver is sending around the exit node.
    pub apps_routed: usize,
    pub apps_error: Option<String>,
    pub exit_slow: bool,
}

#[derive(Default)]
struct Name {
    seen: HashMap<IpAddr, Instant>,
    asked: Option<Instant>,
    error: Option<String>,
}

#[derive(Default)]
pub struct Engine {
    installed: Vec<net::Route>,
    /// What the route file on disk says, so it is only rewritten when it changes.
    noted: Vec<net::Route>,
    permits: Option<wfp::Permits>,
    names: HashMap<String, Name>,
    /// The address lists of the presets, by id.
    presets: HashMap<&'static str, Vec<Prefix>>,
    config: Config,
    game: bool,
    gateways: net::Gateways,
    /// The DNS server of the normal connection.
    local_dns: Option<IpAddr>,
    dns_up: bool,
    stopped: bool,
    pub status: Status,
}

fn public(ip: IpAddr) -> bool {
    rules::reserved(Prefix::host(ip)).is_none()
}

pub fn resolve(name: &str) -> Result<Vec<IpAddr>, String> {
    let found = (name, 443).to_socket_addrs().map_err(|_| "Couldn't look this name up.".to_string())?;
    let ips: Vec<_> = found.map(|a| a.ip()).filter(|ip| public(*ip)).collect();
    if ips.is_empty() {
        Err("This name has no internet address.".into())
    } else {
        Ok(ips)
    }
}

fn parse_list(text: &str) -> Vec<Prefix> {
    text.lines()
        .filter_map(|l| match parse_target(l) {
            Ok(Target::Net(p)) => Some(p),
            _ => None,
        })
        .collect()
}

fn cache(preset: &Preset) -> std::path::PathBuf {
    system::data_dir().join(format!("preset-{}.txt", preset.asn))
}

/// A preset's last saved address list (League also has one built in), without going online.
pub fn preset_saved(preset: &Preset) -> Vec<Prefix> {
    let saved = std::fs::read_to_string(cache(preset)).map(|s| parse_list(&s)).unwrap_or_default();
    if saved.is_empty() && preset.id == rules::LEAGUE {
        parse_list(include_str!("../assets/riot-prefixes.txt"))
    } else {
        saved
    }
}

/// The networks a preset's owner announces: downloaded weekly, else the saved copy.
fn preset_current(preset: &Preset) -> Vec<Prefix> {
    let fresh = cache(preset).metadata().and_then(|m| m.modified()).is_ok_and(|t| SystemTime::now().duration_since(t).is_ok_and(|a| a < Duration::from_secs(7 * 86400)));
    if !fresh {
        if let Some(list) = download(preset) {
            let text: String = list.iter().map(|p| format!("{}/{}\n", p.addr, p.len)).collect();
            let _ = std::fs::write(cache(preset), text);
            return list;
        }
    }
    preset_saved(preset)
}

fn download(preset: &Preset) -> Option<Vec<Prefix>> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).build().into();
    let url = format!("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{}", preset.asn);
    let mut answer = agent.get(&url).call().ok()?;
    let json: serde_json::Value = answer.body_mut().read_json().ok()?;
    let text: Vec<&str> = json["data"]["prefixes"].as_array()?.iter().filter_map(|p| p["prefix"].as_str()).collect();
    sensible(parse_list(&text.join("\n")))
}

/// Nothing very broad or very long is believable for one company: a bad answer must not reroute half the internet.
fn sensible(mut list: Vec<Prefix>) -> Option<Vec<Prefix>> {
    list.retain(|p| p.len >= if p.is_v6() { 28 } else { 12 });
    (4..=1500).contains(&list.len()).then_some(list)
}

fn journal() -> std::path::PathBuf {
    system::data_dir().join("routes.json")
}

impl Engine {
    /// Removes routes left behind by a copy that was killed.
    pub fn new() -> Self {
        let left: Vec<net::Route> = std::fs::read(journal()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let mut engine = Engine { installed: left.clone(), noted: left, ..Default::default() };
        engine.clear();
        engine
    }

    pub fn clear(&mut self) {
        // Routes first: a route without its permit would block that destination.
        self.installed.retain(|r| net::delete(*r).is_err());
        self.note(self.installed.clone());
        if self.installed.is_empty() {
            self.permits = None;
        }
    }

    /// Removes everything for good: lookups still in flight must not put routes back.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.clear();
    }

    fn note(&mut self, routes: Vec<net::Route>) {
        if routes != self.noted && rules::save_json(&journal(), &routes).is_ok() {
            self.noted = routes;
        }
    }

    pub fn update(&mut self, config: Config, game: bool) {
        (self.config, self.game) = (config, game);
    }

    pub fn set_preset(&mut self, id: &'static str, list: Vec<Prefix>) {
        self.presets.insert(id, list);
    }

    pub fn set_dns_up(&mut self, up: bool) {
        self.dns_up = up;
    }

    /// The rules in force right now.
    fn active(&self) -> Vec<(String, Target)> {
        let t = now();
        if !self.config.running(t) {
            return vec![];
        }
        self.config.profile().list().iter().filter(|r| r.active(t, self.game)).filter_map(|r| Some((r.target.clone(), parse_target(&r.target).ok()?))).collect()
    }

    /// Names due for a fresh lookup. The caller looks them up without holding the engine.
    pub fn due(&mut self) -> Vec<String> {
        let mut due = vec![];
        for host in self.active().iter().flat_map(|(_, t)| t.hosts()) {
            let name = self.names.entry(host.clone()).or_default();
            if name.asked.is_none_or(|t| t.elapsed() >= RESOLVE_EVERY) {
                name.asked = Some(Instant::now());
                due.push(host);
            }
        }
        due
    }

    /// Records a lookup. True when it brought an address that wasn't known.
    pub fn record(&mut self, host: &str, found: Result<Vec<IpAddr>, String>) -> bool {
        if self.names.len() >= MAX_NAMES && !self.names.contains_key(host) {
            return false;
        }
        let name = self.names.entry(host.to_string()).or_default();
        match found {
            Ok(ips) => {
                name.error = None;
                let before = name.seen.len();
                name.seen.extend(ips.into_iter().filter(|ip| public(*ip)).map(|ip| (ip, Instant::now())));
                name.seen.len() > before
            }
            Err(e) => {
                name.error = Some(e);
                false
            }
        }
    }

    /// Where lookups for `host` should go, if a rule in force covers it.
    fn verdict(&self, host: &str) -> dns::Verdict {
        if self.stopped || !self.active().iter().any(|(_, t)| t.covers(host)) {
            return dns::Verdict::Refuse;
        }
        let (server, v6) = match self.config.profile().mode {
            // Direct names are looked up on the normal connection, so sites pick servers near this PC.
            Mode::ViaExit => (self.local_dns.unwrap_or(TAILSCALE_DNS.into()), self.gateways.direct6.is_some()),
            Mode::Direct => (TAILSCALE_DNS.into(), self.gateways.exit6.is_some()),
        };
        dns::Verdict::Forward { upstream: SocketAddr::new(server, 53), no_v6: !v6 }
    }

    /// The namespaces Windows should send to our forwarder.
    pub fn namespaces(&self) -> BTreeSet<String> {
        if self.stopped || !self.config.dns || !self.dns_up || self.gateways.exit4.is_none() {
            return BTreeSet::new();
        }
        let mut out = BTreeSet::new();
        for (_, target) in self.active() {
            if let Target::Domain { name, wildcard } = &target {
                if *wildcard {
                    out.insert(format!(".{name}"));
                }
                out.extend(target.hosts());
            }
        }
        out
    }

    /// Brings Windows in line with the settings.
    pub fn apply(&mut self) {
        if self.stopped {
            return;
        }
        // Before anything slower, so a busy network can't let them expire.
        self.installed.iter().for_each(|r| net::renew(*r));
        for name in self.names.values_mut() {
            name.seen.retain(|_, at| at.elapsed() < REMEMBER);
        }
        // What this pass doesn't work out itself is carried over.
        let old = &self.status;
        let mut status = Status {
            game: self.game,
            exit_online: old.exit_online,
            exit_slow: old.exit_slow,
            warnings: old.warnings.clone(),
            dns_error: old.dns_error.clone(),
            apps_routed: old.apps_routed,
            apps_error: old.apps_error.clone(),
            ..Default::default()
        };
        if let Err(e) = self.reconcile(&mut status) {
            status.error = Some(e.to_string());
        }
        status.routes = self.installed.len();
        self.status = status;
    }

    fn listed(&self, status: &mut Status) -> Vec<Prefix> {
        let mut all = vec![];
        let t = now();
        if !self.config.running(t) {
            return all;
        }
        for rule in self.config.profile().list().iter().filter(|r| r.on) {
            let mut found = RuleStatus::default();
            if !rule.active(t, self.game) {
                found.waiting = rule.auto;
                status.rules.insert(rule.target.clone(), found);
                continue;
            }
            let prefixes = match parse_target(&rule.target) {
                Ok(Target::Net(p)) => vec![p],
                Ok(Target::Preset(p)) => {
                    let list = self.presets.get(p.id).cloned().unwrap_or_default();
                    if list.is_empty() {
                        found.error = Some("Couldn't download its address list yet.".into());
                    }
                    list
                }
                Ok(target @ Target::Domain { .. }) => {
                    let mut ips: Vec<_> = self.names.iter().filter(|(host, _)| target.covers(host)).flat_map(|(_, n)| n.seen.keys().map(|ip| Prefix::host(*ip))).collect();
                    ips.sort();
                    ips.dedup();
                    if ips.is_empty() {
                        found.error = target.hosts().first().and_then(|h| self.names.get(h)).and_then(|n| n.error.clone());
                    }
                    ips
                }
                Err(e) => {
                    found.error = Some(e);
                    vec![]
                }
            };
            found.addresses = prefixes.len();
            status.rules.insert(rule.target.clone(), found);
            all.extend(prefixes);
        }
        all
    }

    fn reconcile(&mut self, status: &mut Status) -> std::io::Result<()> {
        self.gateways = net::gateways()?;
        let g = self.gateways;
        self.local_dns = match g.direct4 {
            Some(d) => net::adapter(d.luid)?.dns.into_iter().find(|ip| ip.is_ipv4()),
            None => None,
        };
        status.exit_active = g.exit4.is_some();
        let mut listed = self.listed(status);
        let mode = self.config.profile().mode;
        // The forwarder must reach the normal connection's DNS server.
        let server = self.local_dns.filter(|_| mode == Mode::ViaExit && !self.namespaces().is_empty());
        listed.extend(server.filter(|ip| public(*ip)).map(Prefix::host));
        let reach = Reach { exit4: g.exit4.is_some(), exit6: g.exit6.is_some(), direct6: g.direct6.is_some() };
        let mut plan = plan(mode, self.config.running(now()), reach, &listed);
        plan.permits.extend(server.map(Prefix::host));

        let mut want = vec![];
        for (&prefix, &via) in &plan.routes {
            let gateway = match (via, prefix.is_v6()) {
                (Via::Direct, false) => g.direct4,
                (Via::Direct, true) => g.direct6,
                (Via::Exit, false) => g.exit4,
                (Via::Exit, true) => g.exit6,
            };
            let Some(via) = gateway else {
                self.clear();
                return Err(std::io::Error::other("No normal internet connection was found."));
            };
            want.push(net::Route { prefix, via });
        }
        if want.is_empty() && plan.permits.is_empty() {
            self.clear();
            return Ok(());
        }
        // Permits first, so a new route is never blocked while it is being added.
        if self.permits.is_none() {
            self.permits = Some(wfp::Permits::open()?);
        }
        self.permits.as_mut().expect("opened above").set(&plan.permits)?;

        let present = net::existing(&self.installed)?;
        let wanted: std::collections::HashSet<_> = want.iter().map(|r| (r.prefix, r.via.luid, r.via.hop)).collect();
        let mut keep = vec![];
        for (route, present) in std::mem::take(&mut self.installed).into_iter().zip(present) {
            if !wanted.contains(&(route.prefix, route.via.luid, route.via.hop)) {
                if net::delete(route).is_err() {
                    keep.push(route);
                }
            } else if present {
                keep.push(route);
            }
        }
        self.installed = keep;
        let have: std::collections::HashSet<_> = self.installed.iter().map(|r| (r.prefix, r.via.luid, r.via.hop)).collect();
        let missing: Vec<_> = want.into_iter().filter(|r| !have.contains(&(r.prefix, r.via.luid, r.via.hop))).collect();
        if !missing.is_empty() {
            // Noted before adding: if the process dies midway the next start still removes them.
            let mut noted = self.installed.clone();
            noted.extend(&missing);
            self.note(noted);
        }
        let mut failed = None;
        for route in missing {
            match net::add(route) {
                Ok(true) => self.installed.push(route),
                Ok(false) => {}
                Err(e) => failed = Some(e),
            }
        }
        self.note(self.installed.clone());
        failed.map_or(Ok(()), Err)
    }
}

impl Engine {
    /// What the driver should be doing, if anything.
    fn programs(&self) -> Option<(net::Gateway, net::Gateway, Vec<String>)> {
        let profile = self.config.profile();
        let (exit, direct) = (self.gateways.exit4?, self.gateways.direct4?);
        if self.stopped || !self.config.apps_on || !self.config.running(now()) || profile.mode != Mode::ViaExit {
            return None;
        }
        let apps: Vec<_> = profile.apps.iter().filter(|a| a.on).map(|a| a.path.clone()).collect();
        (!apps.is_empty()).then_some((exit, direct, apps))
    }
}

/// The driver's view of the two connections and of the chosen programs. Programs that aren't on disk are left out.
fn driver_wants(exit: net::Gateway, direct: net::Gateway, direct6: bool, apps: &[String]) -> Result<(split::Addresses, Vec<String>), String> {
    let address = |g: net::Gateway| net::adapter(g.luid).map_err(|e| e.to_string());
    let (e, d) = (address(exit)?, address(direct)?);
    let addresses = split::Addresses {
        exit4: e.address.ok_or("Tailscale has no address yet.")?,
        direct4: d.address.ok_or("The normal connection has no address yet.")?,
        exit6: e.address6.unwrap_or(Ipv6Addr::UNSPECIFIED),
        direct6: d.address6.filter(|_| direct6).unwrap_or(Ipv6Addr::UNSPECIFIED),
    };
    let images: Vec<_> = apps.iter().filter_map(|p| split::device_path(std::path::Path::new(p)).ok()).collect();
    if images.is_empty() {
        return Err("None of the chosen programs were found on this PC.".into());
    }
    Ok((addresses, images))
}

/// Keeps the driver matching the settings. It is only loaded while there is something for it to do.
#[derive(Default)]
struct Programs {
    split: Option<split::Split>,
    /// A failure is retried after a while, not on every look.
    failed: Option<(Instant, Vec<String>)>,
    error: Option<String>,
    cleaned: bool,
}

impl Programs {
    /// How many programs are being routed, and what went wrong.
    fn follow(&mut self, wanted: Option<(net::Gateway, net::Gateway, Vec<String>)>, direct6: bool) -> (usize, Option<String>) {
        let Some((exit, direct, apps)) = wanted else {
            self.failed = None;
            if self.split.take().is_none() && !self.cleaned {
                split::remove(); // left by a copy that was killed
            }
            self.cleaned = true;
            return (0, None);
        };
        self.cleaned = true;
        if let Some((at, list)) = &self.failed {
            if *list == apps && at.elapsed() < Duration::from_secs(60) {
                return (0, self.error.clone());
            }
        }
        let result = driver_wants(exit, direct, direct6, &apps).and_then(|(addresses, images)| {
            let count = images.len();
            match &mut self.split {
                Some(s) => s.update(addresses, images)?,
                None => self.split = Some(split::Split::start(addresses, images)?),
            }
            Ok(count)
        });
        match result {
            Ok(count) => {
                (self.failed, self.error) = (None, None);
                (count, None)
            }
            Err(e) => {
                self.split = None;
                (self.failed, self.error) = (Some((Instant::now(), apps)), Some(e.clone()));
                (0, Some(e))
            }
        }
    }
}

pub type Shared = Arc<Mutex<Engine>>;

pub fn lock(shared: &Shared) -> MutexGuard<'_, Engine> {
    shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Names(Shared);

impl dns::Router for Names {
    fn verdict(&self, name: &str) -> dns::Verdict {
        lock(&self.0).verdict(name)
    }
    fn learned(&self, name: &str, addresses: &[IpAddr]) {
        let mut engine = lock(&self.0);
        if engine.record(name, Ok(addresses.to_vec())) {
            engine.apply();
        }
    }
}

/// What changed between two looks that is worth telling the user.
pub fn news(before: &Status, after: &Status) -> Vec<String> {
    let mut out = vec![];
    if before.exit_active && !after.exit_active {
        out.push("No exit node is selected any more: everything connects directly.".into());
    }
    if before.exit_online != Some(false) && after.exit_online == Some(false) {
        out.push("The exit node isn't answering.".into());
    }
    if before.exit_online == Some(false) && after.exit_online == Some(true) {
        out.push("The exit node is answering again.".into());
    }
    for (rule, state) in &after.rules {
        let was = before.rules.get(rule);
        if let Some(e) = &state.error {
            if was.is_some_and(|w| w.error.is_none() && w.addresses > 0) {
                out.push(format!("The rule {rule} stopped working. {e}"));
            }
        }
    }
    if after.exit_slow && !before.exit_slow {
        out.push("The exit node is much slower than usual.".into());
    }
    if let Some(e) = after.apps_error.as_ref().filter(|_| before.apps_error != after.apps_error) {
        out.push(format!("Per-program routing stopped. {e}"));
    }
    if after.error.is_some() && before.error != after.error {
        out.push(format!("Waypoint has a problem: {}", after.error.as_deref().unwrap_or_default()));
    }
    out
}

/// The background loop. `wait` sleeps until the next look and returns false when it is time to stop;
/// `looked` is called after every look with anything worth announcing.
pub fn run(mut wait: impl FnMut(Duration) -> bool, mut looked: impl FnMut(Vec<String>)) {
    struct Cleanup(Shared);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            lock(&self.0).stop();
            let _ = system::set_name_rules(&BTreeSet::new());
        }
    }
    let shared: Shared = Arc::new(Mutex::new(Engine::new()));
    let _cleanup = Cleanup(shared.clone()); // also runs if this thread panics
    let mut name_rules = BTreeSet::new();
    let _ = system::set_name_rules(&name_rules); // leftovers of a copy that was killed
    let dns = dns::serve(Arc::new(Names(shared.clone())));
    {
        let mut engine = lock(&shared);
        engine.set_dns_up(dns.is_ok());
        engine.status.dns_error = dns.err().map(|e| format!("Waypoint couldn't answer name lookups ({e}). Wildcard rules won't work."));
        for p in &PRESETS {
            engine.set_preset(p.id, preset_saved(p));
        }
    }
    let config_path = system::data_dir().join("config.json");
    let status_path = system::data_dir().join("status.json");
    let mut last = Status::default();
    let mut tried: HashMap<&str, Instant> = HashMap::new();
    let mut programs = Programs::default(); // dropped before the cleanup above: the driver goes first
    let usage_path = system::data_dir().join("usage.json");
    let mut usage: Usage = std::fs::read(&usage_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut usage_saved = Instant::now();
    let mut latency = Latency::default();
    let mut exit: Option<system::ExitNode> = None;
    let mut exit_checked: Option<Instant> = None;
    let mut pinged: Option<Instant> = None;
    let mut misses = 0;
    loop {
        let mut config = match Config::load(&config_path) {
            Ok(c) => c,
            Err(e) => {
                lock(&shared).clear();
                last = Status { error: Some(e), ..Default::default() };
                let _ = rules::save_json(&status_path, &last);
                looked(vec![]);
                if !wait(Duration::from_secs(10)) {
                    break;
                }
                continue;
            }
        };
        if config.expire(now()) {
            let _ = rules::save_json(&config_path, &config);
        }
        let processes = system::processes();
        let running = |name: &str| processes.iter().any(|p| p == name);
        let game = running("leagueclient.exe") || running("league of legends.exe");
        let waits_for_game = config.profile().list().iter().any(|r| r.on && r.auto);

        for p in PRESETS.iter().filter(|p| config.profile().list().iter().any(|r| r.on && r.target == p.id)) {
            // hourly while there is nothing at all, daily to see whether the saved list has aged
            let empty = lock(&shared).presets.get(p.id).is_none_or(Vec::is_empty);
            let wait = Duration::from_secs(if empty { 60 } else { 86400 });
            if tried.get(p.id).is_none_or(|t| t.elapsed() > wait) {
                tried.insert(p.id, Instant::now());
                let list = preset_current(p);
                lock(&shared).set_preset(p.id, list);
            }
        }
        let due = {
            let mut engine = lock(&shared);
            engine.update(config.clone(), game);
            let mut warnings = vec![];
            if running("exitlag.exe") {
                warnings.push("ExitLag is running. It reroutes game traffic too: if a game misbehaves, use one of the two.".to_string());
            }
            if let Some(d) = engine.gateways.direct4 {
                if net::adapter_name(d.luid).starts_with("CloudflareWARP") {
                    warnings.push("Cloudflare WARP is connected. \"Direct\" traffic goes through WARP while it is.".to_string());
                }
            }
            engine.status.warnings = warnings;
            engine.apply();
            engine.due()
        };
        // Windows must know where to send these lookups before they are made.
        let wanted = lock(&shared).namespaces();
        if wanted != name_rules {
            match system::set_name_rules(&wanted) {
                Ok(()) => {
                    name_rules = wanted;
                    lock(&shared).status.dns_error = None;
                }
                Err(e) => lock(&shared).status.dns_error = Some(format!("Couldn't set the name lookup rules: {e}")),
            }
        }
        for host in due {
            let found = resolve(&host);
            lock(&shared).record(&host, found);
        }

        if exit_checked.is_none_or(|t| t.elapsed() > Duration::from_secs(600)) && lock(&shared).status.exit_active {
            exit_checked = Some(Instant::now());
            exit = system::exit_node();
        }
        if pinged.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
            pinged = Some(Instant::now());
            let active = lock(&shared).status.exit_active;
            let address = exit.as_ref().and_then(|e| e.address.parse::<Ipv4Addr>().ok()).filter(|_| active);
            let online = address.map(|ip| {
                let time = probe::ping(ip, None, 1500);
                misses = if time.is_some() { 0 } else { misses + 1 };
                latency.push(time);
                let _ = rules::save_json(&system::data_dir().join("latency.json"), &latency);
                misses < 3
            });
            let mut engine = lock(&shared);
            engine.status.exit_online = online;
            engine.status.exit_slow = online == Some(true) && latency.slow().is_some();
        }

        // The driver can take a moment to load, so it is handled without holding the engine.
        let (wanted, direct6) = {
            let engine = lock(&shared);
            (engine.programs(), engine.gateways.direct6.is_some())
        };
        let (routed, trouble) = programs.follow(wanted, direct6);
        {
            let mut engine = lock(&shared);
            (engine.status.apps_routed, engine.status.apps_error) = (routed, trouble);
        }

        let normal = lock(&shared).gateways.direct4.and_then(|g| activity::counter(g.luid));
        if let (Some(normal), Some(tailscale)) = (normal, net::tailscale_luid().and_then(activity::counter)) {
            usage.sample(&activity::today(), normal, tailscale);
            if usage_saved.elapsed() >= Duration::from_secs(60) {
                usage_saved = Instant::now();
                let _ = rules::save_json(&usage_path, &usage);
            }
        }

        let status = {
            let mut engine = lock(&shared);
            engine.apply();
            engine.status.clone()
        };
        let announce = if config.notify { news(&last, &status) } else { vec![] };
        if status != last {
            let _ = rules::save_json(&status_path, &status);
            last = status;
        }
        looked(announce);
        // Looking more often while waiting for the game costs one process list.
        if !wait(Duration::from_secs(if waits_for_game { 5 } else { 10 })) {
            break;
        }
    }
    let _ = rules::save_json(&usage_path, &usage);
    let _ = std::fs::remove_file(status_path);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_downloads_are_checked() {
        let list = parse_list("1.0.0.0/8\n43.229.64.0/22\n45.7.36.0/22\n45.250.208.0/22\n103.219.128.0/22\n2a04:82c0::/29\n2000::/16");
        assert_eq!(sensible(list).unwrap().len(), 5);
        assert!(sensible(parse_list("43.229.64.0/22")).is_none());
    }

    #[test]
    fn the_driver_is_wanted_only_when_it_has_work() {
        let mut e = engine(Mode::ViaExit, "a.com");
        e.gateways.direct4 = e.gateways.exit4;
        assert!(e.programs().is_none());
        e.config.add_app(r"C:\x\game.exe").unwrap();
        assert!(e.programs().is_none()); // switched off by default
        e.config.apps_on = true;
        assert_eq!(e.programs().unwrap().2, [r"C:\x\game.exe"]);
        e.config.profile_mut().mode = Mode::Direct;
        assert!(e.programs().is_none());
    }

    #[test]
    fn announces_changes_once() {
        let ok = Status { exit_active: true, exit_online: Some(true), rules: [("a.com".to_string(), RuleStatus { addresses: 1, ..Default::default() })].into(), ..Default::default() };
        let mut bad = ok.clone();
        bad.exit_online = Some(false);
        bad.rules.insert("a.com".into(), RuleStatus { error: Some("Couldn't look this name up.".into()), ..Default::default() });
        assert_eq!(news(&ok, &bad).len(), 2);
        assert!(news(&bad, &bad).is_empty() && news(&Status::default(), &ok).is_empty());
        assert_eq!(news(&bad, &ok), ["The exit node is answering again."]);
    }

    fn engine(mode: Mode, text: &str) -> Engine {
        let mut config = Config::default();
        config.profile_mut().mode = mode;
        config.add(text, 0);
        let mut e = Engine { dns_up: true, ..Default::default() };
        e.update(config, false);
        e.gateways.exit4 = Some(net::Gateway { luid: 1, hop: [100, 100, 100, 100].into() });
        e.local_dns = Some([192, 168, 1, 1].into());
        e
    }

    #[test]
    fn only_listed_names_are_answered_and_routed() {
        let mut e = engine(Mode::ViaExit, "a.com *.b.com");
        assert!(matches!(e.verdict("c.com"), dns::Verdict::Refuse));
        assert!(matches!(e.verdict("x.b.com"), dns::Verdict::Forward { upstream, no_v6: true } if upstream.to_string() == "192.168.1.1:53"));
        assert_eq!(e.namespaces().into_iter().collect::<Vec<_>>(), [".b.com", "a.com", "b.com", "www.a.com"]);
        assert_eq!(e.due(), ["a.com", "www.a.com", "b.com"]);
        assert!(e.due().is_empty());
        assert!(e.record("x.b.com", Ok(vec![[1, 2, 3, 4].into(), [192, 168, 0, 9].into()])));
        assert!(!e.record("x.b.com", Ok(vec![[1, 2, 3, 4].into()])));
        let mut status = Status::default();
        assert_eq!(e.listed(&mut status), [Prefix::host([1, 2, 3, 4].into())]);
        assert_eq!(status.rules["*.b.com"].addresses, 1);
        // in "all direct" mode the listed names go through the exit node, looked up there
        let d = engine(Mode::Direct, "a.com");
        assert!(matches!(d.verdict("a.com"), dns::Verdict::Forward { upstream, .. } if upstream.ip() == IpAddr::from(TAILSCALE_DNS)));
        e.config.dns = false;
        assert!(e.namespaces().is_empty());
    }
}
