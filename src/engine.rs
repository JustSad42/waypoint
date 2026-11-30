//! Turns the settings into live routes and permits, and keeps them right as things change.
use crate::rules::{self, parse_target, plan, Config, Prefix, Target, Via};
use crate::{net, system, wfp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime};

/// Addresses a name answered with stay routed this long: big sites rotate between many.
const REMEMBER: Duration = Duration::from_secs(3600);
const RESOLVE_EVERY: Duration = Duration::from_secs(60);

#[derive(Default, Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct RuleStatus {
    pub addresses: usize,
    pub error: Option<String>,
}

/// What the window shows. Written by the background process.
#[derive(Default, Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub exit_active: bool,
    pub routes: usize,
    pub rules: BTreeMap<String, RuleStatus>,
    pub error: Option<String>,
}

#[derive(Default)]
struct Name {
    seen: HashMap<Ipv4Addr, Instant>,
    asked: Option<Instant>,
    error: Option<String>,
}

#[derive(Default)]
pub struct Engine {
    installed: Vec<net::Route>,
    permits: Option<wfp::Permits>,
    names: HashMap<String, Name>,
    riot: Vec<Prefix>,
    riot_tried: Option<Instant>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.clear();
    }
}

pub fn resolve(name: &str) -> Result<Vec<Ipv4Addr>, String> {
    let found = (name, 443).to_socket_addrs().map_err(|_| "Couldn't look this name up.".to_string())?;
    let ips: Vec<_> = found
        .filter_map(|a| match a.ip() {
            IpAddr::V4(ip) if rules::reserved(Prefix::new(ip, 32)).is_none() => Some(ip),
            _ => None,
        })
        .collect();
    if ips.is_empty() {
        Err("No internet IPv4 address for this name.".into())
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

/// Riot's announced networks (AS6507): fresh weekly, else the saved copy, else the bundled one.
fn riot_prefixes() -> Vec<Prefix> {
    let cache = system::data_dir().join("riot-prefixes.txt");
    let fresh = cache.metadata().and_then(|m| m.modified()).is_ok_and(|t| SystemTime::now().duration_since(t).is_ok_and(|a| a < Duration::from_secs(7 * 86400)));
    if !fresh {
        if let Some(list) = download_riot() {
            let text: String = list.iter().map(|p| format!("{}/{}\n", p.ip(), p.len)).collect();
            let _ = std::fs::write(&cache, text);
            return list;
        }
    }
    riot_saved()
}

/// The Riot networks last saved, without going online.
pub fn riot_saved() -> Vec<Prefix> {
    let saved = std::fs::read_to_string(system::data_dir().join("riot-prefixes.txt")).map(|s| parse_list(&s)).unwrap_or_default();
    if saved.is_empty() {
        parse_list(include_str!("../assets/riot-prefixes.txt"))
    } else {
        saved
    }
}

fn download_riot() -> Option<Vec<Prefix>> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).build().into();
    let mut answer = agent.get("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS6507").call().ok()?;
    let json: serde_json::Value = answer.body_mut().read_json().ok()?;
    let text: Vec<&str> = json["data"]["prefixes"].as_array()?.iter().filter_map(|p| p["prefix"].as_str()).filter(|p| !p.contains(':')).collect();
    // Nothing broader than /12 is believable for Riot: a bad answer must not reroute half the internet.
    let list: Vec<_> = parse_list(&text.join("\n")).into_iter().filter(|p| p.len >= 12).collect();
    (list.len() >= 5).then_some(list)
}

fn journal() -> std::path::PathBuf {
    system::data_dir().join("routes.json")
}

impl Engine {
    /// Removes routes left behind by a copy that was killed.
    pub fn new() -> Self {
        let left: Vec<net::Route> = std::fs::read(journal()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let mut engine = Engine::default();
        engine.installed = left;
        engine.clear();
        engine
    }

    pub fn clear(&mut self) {
        // Routes first: a route without its permit would block that destination.
        self.installed.retain(|r| net::delete(*r).is_err());
        self.save_journal();
        if self.installed.is_empty() {
            self.permits = None;
        }
    }

    fn save_journal(&self) {
        let _ = rules::save_json(&journal(), &self.installed);
    }

    fn listed(&mut self, config: &Config, status: &mut Status) -> Vec<Prefix> {
        let mut all = vec![];
        for rule in config.list().iter().filter(|r| r.on) {
            let mut found = RuleStatus::default();
            let prefixes = match parse_target(&rule.target) {
                Ok(Target::Net(p)) => vec![p],
                Ok(Target::League) => {
                    if self.riot_tried.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
                        self.riot = riot_prefixes();
                        self.riot_tried = Some(Instant::now());
                    }
                    self.riot.clone()
                }
                Ok(Target::Domain(domain)) => {
                    // Both spellings, since sites redirect between them.
                    let other = domain.strip_prefix("www.").map_or_else(|| format!("www.{domain}"), String::from);
                    let mut ips = vec![];
                    for (i, host) in [domain, other].into_iter().enumerate() {
                        let name = self.names.entry(host.clone()).or_default();
                        if name.asked.is_none_or(|t| t.elapsed() >= RESOLVE_EVERY) {
                            name.asked = Some(Instant::now());
                            match resolve(&host) {
                                Ok(now) => {
                                    name.error = None;
                                    name.seen.extend(now.into_iter().map(|ip| (ip, Instant::now())));
                                }
                                Err(e) => name.error = Some(e),
                            }
                        }
                        name.seen.retain(|_, at| at.elapsed() < REMEMBER);
                        if i == 0 {
                            found.error = name.error.clone();
                        }
                        ips.extend(name.seen.keys().map(|ip| Prefix::new(*ip, 32)));
                    }
                    ips.sort();
                    ips.dedup();
                    if !ips.is_empty() {
                        found.error = None;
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

    /// Brings Windows in line with `config`.
    pub fn apply(&mut self, config: &Config) -> Status {
        let mut status = Status::default();
        if let Err(e) = self.reconcile(config, &mut status) {
            status.error = Some(e.to_string());
        }
        status.routes = self.installed.len();
        status
    }

    fn reconcile(&mut self, config: &Config, status: &mut Status) -> std::io::Result<()> {
        // Before the name lookups, which can be slow when the network is.
        self.installed.iter().for_each(|r| net::renew(*r));
        let gateways = net::gateways()?;
        status.exit_active = gateways.exit.is_some();
        let listed = if config.on { self.listed(config, status) } else { vec![] };
        let plan = plan(config, status.exit_active, &listed);
        let mut want = vec![];
        for (&prefix, &via) in &plan.routes {
            let gateway = match via {
                Via::Direct => gateways.direct,
                Via::Exit => gateways.exit,
            };
            let Some(via) = gateway else {
                self.clear();
                return Err(std::io::Error::other("No normal internet connection was found."));
            };
            want.push(net::Route { prefix, via });
        }
        if want.is_empty() {
            self.clear();
            return Ok(());
        }
        // Permits first, so a new route is never blocked while it is being added.
        if self.permits.is_none() {
            self.permits = Some(wfp::Permits::open()?);
        }
        self.permits.as_mut().expect("opened above").set(&plan.permits)?;

        let present = net::existing(&self.installed)?;
        let mut keep = vec![];
        for (route, present) in std::mem::take(&mut self.installed).into_iter().zip(present) {
            if !want.contains(&route) {
                if net::delete(route).is_err() {
                    keep.push(route);
                }
            } else if present {
                keep.push(route);
            }
        }
        self.installed = keep;
        let missing: Vec<_> = want.into_iter().filter(|w| !self.installed.contains(w)).collect();
        // Noted before adding: if the process dies midway the next start still removes them.
        let mut noted = self.installed.clone();
        noted.extend(&missing);
        rules::save_json(&journal(), &noted)?;
        let mut failed = None;
        for route in missing {
            match net::add(route) {
                Ok(true) => self.installed.push(route),
                Ok(false) => {}
                Err(e) => failed = Some(e),
            }
        }
        self.save_journal();
        failed.map_or(Ok(()), Err)
    }
}
