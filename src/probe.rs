//! Tries a destination both ways (normal connection and exit node) without changing any route: each test is
//! tied to one adapter's address, and the direct one gets a firewall permit for as long as it runs.
use crate::rules::{parse_target, reserved, Prefix, Target};
use crate::{engine, net, system, wfp};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use windows_sys::Win32::NetworkManagement::IpHelper::{IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, IcmpSendEcho2Ex, ICMP_ECHO_REPLY};

const BROWSER: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
/// Round trip in milliseconds, or None without an answer.
pub fn ping(dest: Ipv4Addr, source: Option<Ipv4Addr>, timeout_ms: u32) -> Option<u32> {
    let raw = |ip: Ipv4Addr| u32::from_ne_bytes(ip.octets());
    let data = [0u8; 32];
    let mut reply = [0u64; 64]; // aligned room for the reply and the echoed data
    unsafe {
        let handle = IcmpCreateFile();
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        let (out, size) = (reply.as_mut_ptr().cast(), std::mem::size_of_val(&reply) as u32);
        let got = match source {
            Some(s) => IcmpSendEcho2Ex(handle, std::ptr::null_mut(), None, std::ptr::null(), raw(s), raw(dest), data.as_ptr().cast(), 32, std::ptr::null(), out, size, timeout_ms),
            None => IcmpSendEcho(handle, raw(dest), data.as_ptr().cast(), 32, std::ptr::null(), out, size, timeout_ms),
        };
        let answer = &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>();
        let ok = got > 0 && answer.Status == 0;
        let time = answer.RoundTripTime;
        IcmpCloseHandle(handle);
        ok.then_some(time)
    }
}

/// The best of a few pings.
fn best_ping(dest: Ipv4Addr, source: Ipv4Addr) -> Option<u32> {
    (0..4).filter_map(|_| ping(dest, Some(source), 1500)).min()
}

#[derive(Clone, Default, Debug)]
pub struct Measure {
    /// Time to connect (websites) or to ping, in milliseconds.
    pub ms: Option<u32>,
    /// The website's answer, such as 200 or 403.
    pub status: Option<u16>,
    pub problem: Option<String>,
}

impl Measure {
    fn failed(why: impl Into<String>) -> Self {
        Measure { problem: Some(why.into()), ..Default::default() }
    }
    /// Reached, and not turned away.
    pub fn works(&self) -> bool {
        self.ms.is_some() && self.status.is_none_or(|s| s < 400)
    }
}

#[derive(Clone, Debug)]
pub struct Comparison {
    pub label: String,
    pub direct: Measure,
    pub exit: Measure,
}

/// The two source addresses tests are tied to.
struct Paths {
    direct: Option<Ipv4Addr>,
    exit: Option<Ipv4Addr>,
}

fn paths() -> Result<Paths, String> {
    let g = net::gateways().map_err(|e| e.to_string())?;
    let address = |luid: u64| net::adapter(luid).ok().and_then(|a| a.address);
    Ok(Paths { direct: g.direct4.and_then(|d| address(d.luid)), exit: g.exit4.and_then(|e| address(e.luid)) })
}

/// Keeps `ips` reachable on the normal connection while it lives.
fn permit(ips: &[Ipv4Addr]) -> Result<wfp::Permits, String> {
    let mut permits = wfp::Permits::open().map_err(|e| format!("Couldn't open the firewall: {e}"))?;
    let set: BTreeSet<_> = ips.iter().map(|ip| Prefix::host(IpAddr::V4(*ip))).collect();
    permits.set(&set).map_err(|e| format!("Couldn't allow the test through: {e}"))?;
    Ok(permits)
}

fn public_v4(host: &str) -> Result<Ipv4Addr, String> {
    engine::resolve(host)?.into_iter().find_map(|ip| match ip {
        IpAddr::V4(v) => Some(v),
        _ => None,
    }).ok_or_else(|| format!("{host} has no IPv4 address."))
}

/// `https://host/...` for whatever was typed, with the host and port it goes to.
fn link(input: &str) -> Result<(String, String, u16), String> {
    let input = input.trim();
    let url = if input.contains("://") { input.to_string() } else { format!("https://{input}") };
    let (scheme, rest) = url.split_once("://").ok_or("That isn't a link.")?;
    let default = match scheme.to_ascii_lowercase().as_str() {
        "https" => 443,
        "http" => 80,
        _ => return Err("Only http and https links can be tested.".into()),
    };
    let Ok(Target::Domain { name, wildcard: false }) = parse_target(&url) else { return Err("Enter a website link or domain.".into()) };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("");
    let port = authority.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(default);
    Ok((url, name, port))
}

fn curl(args: &[&str]) -> Result<String, String> {
    // "-q" must come first: it stops curl reading a config file any of the user's programs could write,
    // which would otherwise steer this elevated process.
    system::run(&system::system32("curl.exe"), &[&["-q"], args].concat())
}

/// One request over the path whose adapter has address `source`.
fn request(url: &str, host: &str, port: u16, ip: Ipv4Addr, source: Ipv4Addr) -> Measure {
    let (source, pin) = (source.to_string(), format!("{host}:{port}:{ip}"));
    let args = ["-s", "-g", "-o", "NUL", "--max-time", "8", "-A", BROWSER, "-r", "0-2047", "-w", "%{http_code} %{time_connect}", "--interface", &source, "--resolve", &pin, "--url", url];
    // curl exits with an error on a failed connection; that is a result, not a fault.
    match curl(&args) {
        Ok(out) => read_result(&out),
        Err(_) => Measure::failed("No connection"),
    }
}

fn read_result(out: &str) -> Measure {
    let mut words = out.split_whitespace();
    let status = words.next().and_then(|s| s.parse::<u16>().ok()).filter(|s| *s > 0);
    let seconds = words.next().and_then(|s| s.replace(',', ".").parse::<f64>().ok());
    match status {
        Some(status) => Measure { ms: seconds.map(|s| (s * 1000.0).round() as u32), status: Some(status), problem: None },
        None => Measure::failed("No answer"),
    }
}

/// Tests a website link, domain or IP address both ways.
pub fn compare(input: &str) -> Result<Comparison, String> {
    let paths = paths()?;
    let direct = paths.direct.ok_or("No normal internet connection was found.")?;
    let (label, ip, web) = match parse_target(input)? {
        Target::Net(p) => match p.addr {
            IpAddr::V4(ip) => (ip.to_string(), ip, None),
            IpAddr::V6(_) => return Err("Only IPv4 addresses can be tested.".into()),
        },
        Target::Domain { wildcard: true, name } => return compare(&name),
        Target::Domain { .. } => {
            let (url, host, port) = link(input)?;
            (host.clone(), public_v4(&host)?, Some((url, host, port)))
        }
        Target::Preset(_) => return Err("Riot's servers ignore tests from outside. In a game, Ctrl+F shows your ping: compare with the rule on and off.".into()),
    };
    let _open = permit(&[ip])?;
    let measure = |source: Ipv4Addr| match &web {
        Some((url, host, port)) => request(url, host, *port, ip, source),
        None => best_ping(ip, source).map_or_else(|| Measure::failed("No ping answer"), |ms| Measure { ms: Some(ms), ..Default::default() }),
    };
    let exit = paths.exit.map_or_else(|| Measure::failed("No exit node selected"), measure);
    Ok(Comparison { label, direct: measure(direct), exit })
}

const SPEED_HOST: &str = "speed.cloudflare.com";

/// Download speed in megabits a second, over each path in turn. Uses up to 25 MB on each.
pub fn speed() -> Result<(Option<f64>, Option<f64>), String> {
    let paths = paths()?;
    let direct = paths.direct.ok_or("No normal internet connection was found.")?;
    let ip = public_v4(SPEED_HOST)?;
    let _open = permit(&[ip])?;
    let url = format!("https://{SPEED_HOST}/__down?bytes=25000000");
    let measure = |source: Ipv4Addr| {
        let (source, pin) = (source.to_string(), format!("{SPEED_HOST}:443:{ip}"));
        // A slow line is cut off after 12 s, which curl calls a failure although the speed is known.
        let args = ["-q", "-s", "-o", "NUL", "--max-time", "12", "-A", BROWSER, "-w", "%{http_code} %{speed_download}", "--interface", &source, "--resolve", &pin, "--url", &url];
        read_speed(&system::output(&system::system32("curl.exe"), &args)?)
    };
    // one after the other, so they don't compete
    let first = measure(direct);
    Ok((first, paths.exit.and_then(measure)))
}

fn read_speed(out: &str) -> Option<f64> {
    let mut words = out.split_whitespace();
    let status: u16 = words.next()?.parse().ok()?;
    let bytes: f64 = words.next()?.replace(',', ".").parse().ok()?;
    (status == 200 && bytes > 0.0).then_some(bytes * 8.0 / 1e6)
}

/// Separates the page from what curl reports about it.
const REPORT: &str = "\nWAYPOINT-REPORT ";

/// The page, its status and where it redirects to, from curl's output.
fn read_page(out: &str) -> Option<(&str, u16, Option<&str>)> {
    let (body, report) = out.rsplit_once(REPORT)?;
    let mut words = report.split_whitespace();
    Some((body, words.next()?.parse().ok()?, words.next()))
}

/// Reads a page, following redirects, over the normal connection when `direct` is given.
fn fetch(input: &str, direct: Option<Ipv4Addr>) -> Result<(String, String), String> {
    let report = format!("{REPORT}%{{http_code}} %{{redirect_url}}");
    let mut next = input.to_string();
    for _ in 0..6 {
        let (url, host, port) = link(&next)?;
        let ip = public_v4(&host)?;
        let _open = direct.map(|_| permit(&[ip])).transpose()?;
        let pin = format!("{host}:{port}:{ip}");
        let source = direct.map(|d| d.to_string());
        let mut args = vec!["-s", "-g", "--max-time", "12", "--max-filesize", "5000000", "-A", BROWSER, "--resolve", &pin, "-w", &report];
        if let Some(source) = &source {
            args.extend(["--interface", source]);
        }
        args.extend(["--url", &url]);
        let out = curl(&args).map_err(|_| "The page didn't load.".to_string())?;
        match read_page(&out) {
            Some((_, 300..=399, Some(to))) => next = to.to_string(),
            Some((body, 200..=299, _)) => return Ok((body.to_string(), host)),
            Some((_, status, _)) => return Err(format!("The page answered {status}.")),
            None => return Err("The page didn't load.".into()),
        }
    }
    Err("The page redirects too many times.".into())
}

/// The servers a page loads its pictures from, busiest first (the page's own server is always first).
pub fn scan(input: &str) -> Result<Vec<(String, usize)>, String> {
    let direct = paths()?.direct;
    // Direct first: the usual problem is a page that refuses the exit node.
    let (body, host) = fetch(input, direct).or_else(|_| fetch(input, None))?;
    Ok(image_hosts(&body, &host))
}

/// Pure part of `scan`.
pub fn image_hosts(html: &str, page: &str) -> Vec<(String, usize)> {
    let text = html.replace("\\/", "/").replace("\\u002F", "/").replace("&amp;", "&");
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut after_source = false;
    for token in text.split(|c: char| c.is_whitespace() || "\"'<>()\\".contains(c)) {
        if token.is_empty() {
            continue;
        }
        let start = token.find("https://").or_else(|| token.find("http://")).or_else(|| token.starts_with("//").then_some(0));
        if let Some(start) = start {
            let found = &token[start..];
            let found = if found.starts_with("//") { format!("https:{found}") } else { found.to_string() };
            if let Ok(Target::Domain { name, wildcard: false }) = parse_target(&found) {
                let path = found.split(['?', '#', ',']).next().unwrap_or("").to_ascii_lowercase();
                let picture = [".jpg", ".jpeg", ".png", ".webp", ".gif", ".avif", ".svg"].iter().any(|e| path.ends_with(e));
                // judged by the sub-domain only: every page of "wikimedia.org" is not a picture server
                let labels: Vec<_> = name.split('.').collect();
                let named = labels[..labels.len().saturating_sub(2)].iter().any(|l| ["img", "image", "cdn", "static", "media", "photo", "thumb", "pic"].iter().any(|w| l.contains(w)));
                if after_source || picture || named {
                    *counts.entry(name).or_default() += 1;
                }
            }
        }
        // `src=` and friends end the token before the quoted address
        let lower = token.to_ascii_lowercase();
        after_source = ["src=", "srcset=", "poster=", "data-original=", "data-lazy="].iter().any(|a| lower.ends_with(a)) || (after_source && (lower.ends_with('w') || lower.ends_with('x') || lower.ends_with(',')));
    }
    counts.remove(page);
    let mut rest: Vec<_> = counts.into_iter().filter(|(name, _)| !name.ends_with("w3.org") && !name.ends_with("schema.org")).collect();
    rest.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rest.truncate(30);
    rest.insert(0, (page.to_string(), 0));
    rest.retain(|(name, _)| parse_target(name).is_ok() && name.parse::<IpAddr>().map_or(true, |ip| reserved(Prefix::host(ip)).is_none()));
    rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_picture_servers() {
        let html = r#"<html xmlns="http://www.w3.org/1999/xhtml"><a href="https://other.com/page">x</a>
            <a href="https://docs.wikimedia.org/page">y</a>
            <img src="https://i.pics.net/a" srcset="//cdn.site.com/b.png 1x, //cdn.site.com/c.png 2x">
            <div style="background:url(https://bg.example.org/x.webp?w=2)"></div>
            <script>var a={"u":"https:\/\/files.host.io\/d.jpg"}</script><img src='https://site.com/local.png'>"#;
        let found = image_hosts(html, "site.com");
        let names: Vec<_> = found.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(names, ["site.com", "cdn.site.com", "bg.example.org", "files.host.io", "i.pics.net"]);
        assert_eq!(found[1].1, 2);
    }

    #[test]
    fn reads_links_and_results() {
        assert_eq!(link("example.com/a.png").unwrap(), ("https://example.com/a.png".into(), "example.com".into(), 443));
        assert_eq!(link("http://u@Example.com:8080/x").unwrap().2, 8080);
        assert!(link("file://example.com/x").is_err() && link("https://127.0.0.1/").is_err() && link("-K evil").is_err());
        assert_eq!(read_page("<p>hi</p>\nWAYPOINT-REPORT 301 https://a.com/b"), Some(("<p>hi</p>", 301, Some("https://a.com/b"))));
        assert_eq!(read_page("body\nWAYPOINT-REPORT 200 "), Some(("body", 200, None)));
        assert_eq!((read_speed("200 12500000"), read_speed("403 99"), read_speed("000 0")), (Some(100.0), None, None));
        let ok = read_result("403 0.045123");
        assert_eq!((ok.status, ok.ms, ok.works()), (Some(403), Some(45), false));
        assert!(read_result("000 0.000000").problem.is_some());
    }
}
