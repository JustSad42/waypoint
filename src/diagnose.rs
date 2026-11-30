//! "Why isn't this working?": gathers the facts, then says in plain words what is wrong and what would fix it.
use crate::engine::{self, Status};
use crate::probe::{self, Comparison};
use crate::rules::{parse_target, Config, Mode, Target};
use crate::{net, system};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Level {
    Good,
    Warn,
    Bad,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Fix {
    Start,
    TurnOn,
    UseExit,
    /// Add this to the current list.
    Add(String),
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub level: Level,
    pub text: String,
    pub fix: Option<Fix>,
}

/// What was found out about the website asked about.
#[derive(Default)]
pub struct Site {
    pub name: String,
    /// A rule that is in force covers it.
    pub listed: bool,
    /// Which way Windows sends it now.
    pub through_exit: Option<bool>,
    pub test: Option<Result<Comparison, String>>,
}

#[derive(Default)]
pub struct Facts {
    pub running: bool,
    pub status: Status,
    pub site: Option<Site>,
    /// Browsers set to look names up through their own provider.
    pub secure_dns: Vec<&'static str>,
}

pub fn findings(config: &Config, now: u64, facts: &Facts) -> Vec<Finding> {
    let mut out = vec![];
    let mut say = |level, text: String, fix| out.push(Finding { level, text, fix });
    let on = config.on && !config.paused(now);
    if !facts.running {
        say(Level::Bad, "Waypoint's background process isn't running.".into(), Some(Fix::Start));
    } else if !on {
        say(Level::Bad, "Waypoint is off or paused, so no rule applies.".into(), Some(Fix::TurnOn));
    } else {
        say(Level::Good, "Waypoint is running.".into(), None);
    }
    if !facts.status.exit_active {
        say(Level::Warn, "No exit node is selected in Tailscale, so everything connects directly.".into(), Some(Fix::UseExit));
    } else if facts.status.exit_online == Some(false) {
        say(Level::Bad, "The exit node isn't answering.".into(), None);
    } else if facts.status.exit_slow {
        say(Level::Warn, "The exit node is much slower than usual right now.".into(), None);
    } else {
        say(Level::Good, "The exit node is selected and answering.".into(), None);
    }
    for e in facts.status.error.iter().chain(&facts.status.dns_error).chain(&facts.status.apps_error) {
        say(Level::Bad, e.clone(), None);
    }
    for w in &facts.status.warnings {
        say(Level::Warn, w.clone(), None);
    }
    if !facts.secure_dns.is_empty() {
        let names = facts.secure_dns.join(" and ");
        say(Level::Warn, format!("{names} uses its own secure DNS. Wildcard rules are skipped there; turn that off in the browser's settings."), None);
    }
    let Some(site) = &facts.site else { return out };
    let direct_mode = config.profile().mode == Mode::Direct;
    let name = &site.name;
    if site.listed {
        let wanted_exit = direct_mode;
        match site.through_exit {
            Some(actual) if actual != wanted_exit && on && facts.status.exit_active => say(Level::Bad, format!("A rule covers {name}, but it isn't taking effect yet. Reload the page; if it stays, restart Waypoint."), None),
            _ => say(Level::Good, format!("A rule covers {name} and it goes the way the rule says."), None),
        }
    } else {
        say(Level::Warn, format!("No rule covers {name}, so the mode decides."), None);
    }
    match &site.test {
        Some(Ok(c)) => match (c.direct.works(), c.exit.works()) {
            (true, false) if !direct_mode && !site.listed => say(Level::Bad, format!("{name} works directly but not through the exit node."), Some(Fix::Add(name.clone()))),
            (false, true) if direct_mode && !site.listed => say(Level::Bad, format!("{name} works through the exit node but not directly."), Some(Fix::Add(name.clone()))),
            (true, false) => say(Level::Warn, format!("{name} works directly but not through the exit node."), None),
            (false, true) => say(Level::Warn, format!("{name} works through the exit node but not directly."), None),
            (true, true) => say(Level::Good, format!("{name} answers both ways. If pictures are missing, find the page's picture servers on the Rules page."), None),
            (false, false) => say(Level::Bad, format!("{name} answers neither way: the site itself may be down or refuse this kind of test."), None),
        },
        Some(Err(e)) => say(Level::Warn, e.clone(), None),
        None => {}
    }
    out
}

/// Whether a Chrome-style "Local State" file says secure DNS is forced on.
fn chromium_secure(local_state: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(local_state).is_ok_and(|v| v["dns_over_https"]["mode"] == "secure")
}

/// Whether Firefox preferences switch on DNS over HTTPS (modes 2 and 3).
fn firefox_secure(prefs: &str) -> bool {
    prefs.lines().any(|l| l.contains("\"network.trr.mode\"") && (l.contains(", 2)") || l.contains(", 3)")))
}

fn secure_dns_browsers() -> Vec<&'static str> {
    let folder = |v| std::path::PathBuf::from(std::env::var_os(v).unwrap_or_default());
    let local = folder("LOCALAPPDATA");
    let mut found = vec![];
    for (browser, path) in [("Chrome", r"Google\Chrome\User Data\Local State"), ("Edge", r"Microsoft\Edge\User Data\Local State"), ("Brave", r"BraveSoftware\Brave-Browser\User Data\Local State")] {
        if std::fs::read_to_string(local.join(path)).is_ok_and(|s| chromium_secure(&s)) {
            found.push(browser);
        }
    }
    let profiles = folder("APPDATA").join(r"Mozilla\Firefox\Profiles");
    if std::fs::read_dir(profiles).into_iter().flatten().flatten().any(|p| std::fs::read_to_string(p.path().join("prefs.js")).is_ok_and(|s| firefox_secure(&s))) {
        found.push("Firefox");
    }
    found
}

/// Looks everything up (slow: call off the window's thread) and judges it.
pub fn run(config: &Config, status: Status, input: &str) -> Vec<Finding> {
    let now = engine::now();
    let mut facts = Facts { running: system::is_claimed(system::AGENT), status, secure_dns: secure_dns_browsers(), site: None };
    let input = input.trim();
    if !input.is_empty() {
        match parse_target(input) {
            Ok(target) => {
                let rules: Vec<_> = config.profile().list().iter().filter(|r| r.active(now, facts.status.game)).filter_map(|r| parse_target(&r.target).ok()).collect();
                let (name, ip) = match &target {
                    Target::Domain { name, .. } => (name.clone(), engine::resolve(name).ok().and_then(|ips| ips.into_iter().find(|i| i.is_ipv4()))),
                    Target::Net(p) => (p.to_string(), Some(p.addr)),
                    Target::Preset(p) => (p.name.to_string(), None),
                };
                let listed = rules.iter().any(|r| match (r, &target) {
                    (Target::Net(range), Target::Net(p)) => range.contains(p.addr),
                    (r, Target::Domain { name, .. }) => r.covers(name),
                    (r, t) => r == t,
                });
                let through_exit = ip.and_then(|ip| net::adapter_for(ip).ok()).map(net::is_tailscale);
                let test = Some(probe::compare(input));
                facts.site = Some(Site { name, listed, through_exit, test });
            }
            Err(e) => facts.site = Some(Site { name: input.to_string(), test: Some(Err(e)), ..Default::default() }),
        }
    }
    findings(config, now, &facts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::Measure;

    #[test]
    fn names_the_problem_and_the_fix() {
        let config = Config::default();
        let works = Measure { ms: Some(10), status: Some(200), problem: None };
        let refused = Measure { ms: Some(10), status: Some(403), problem: None };
        let facts = Facts {
            running: true,
            status: Status { exit_active: true, exit_online: Some(true), ..Default::default() },
            site: Some(Site { name: "img.com".into(), listed: false, through_exit: Some(true), test: Some(Ok(Comparison { label: String::new(), direct: works, exit: refused })) }),
            secure_dns: vec!["Chrome"],
        };
        let out = findings(&config, 1, &facts);
        assert!(out.iter().any(|f| f.level == Level::Bad && f.fix == Some(Fix::Add("img.com".into()))));
        assert!(out.iter().any(|f| f.text.starts_with("Chrome uses its own secure DNS")));
        let off = findings(&config, 1, &Facts::default());
        assert_eq!((off[0].fix.clone(), off[1].fix.clone()), (Some(Fix::Start), Some(Fix::UseExit)));
    }

    #[test]
    fn reads_browser_settings() {
        assert!(chromium_secure(r#"{"dns_over_https":{"mode":"secure"}}"#) && !chromium_secure(r#"{"dns_over_https":{"mode":"automatic"}}"#) && !chromium_secure("x"));
        assert!(firefox_secure(r#"user_pref("network.trr.mode", 3);"#) && !firefox_secure(r#"user_pref("network.trr.mode", 5);"#));
    }
}
