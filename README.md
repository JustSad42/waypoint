# Waypoint

Choose which sites and addresses use your Tailscale exit node on Windows.

![Home: all traffic via the exit node except the list, with rules, routes, exit node response and data used](docs/screenshots/home.png)

| | |
|---|---|
| ![Rules that skip the exit node](docs/screenshots/rules.png) | ![Programs that skip the exit node](docs/screenshots/programs.png) |
| **Rules:** paste a link, domain, wildcard or address. | **Programs:** choose which apps use your normal connection. |
| ![Settings and profiles](docs/screenshots/settings.png) |  |
| **Settings:** tray, notifications, profiles and backup. |  |

<sub>The exit node, rules and figures in these pictures are made up.</sub>

## Two modes

- **All via the exit node, except…** Listed sites and addresses use your normal connection.
- **All direct, except…** Only listed sites and addresses use the exit node.

Each mode keeps its own list, and each **profile** has its own mode and lists (programs included). An exit node must be selected in
Tailscale; Waypoint offers to select one.

## Use

- **Add** links, domains, `*.wildcards`, IPv4 or IPv6 addresses and ranges. **1 hour** adds them temporarily.
- **Images missing on a site?** Paste the page into *Find a page's picture servers*, or copy an image's address and add it.
- **Test** shows both ways side by side: speed and what the site answers. It changes nothing.
- **League of Legends** covers Riot's game network (AS6507), always or only while the client runs. Login, store and
  patch downloads use other companies' servers and are not covered. Riot's servers ignore tests from outside:
  compare the in-game ping (Ctrl+F) with the rule on and off.
- **Ready-made rules** for Steam, Battle.net and Roblox cover each company's own network.
- **Programs** (off by default): chosen programs, and the ones they start, use your normal connection. This loads
  [Mullvad's signed split tunnel driver](third-party/split-tunnel/NOTICE.txt); switching it off removes the driver.
- **Activity** lists open connections by program and recently looked-up sites, each with one-click rules.
- **Why isn't this working?** checks the usual causes and offers fixes. **Download speed test** compares both ways.
- Home shows the exit node's response time and the data used through each connection.
- **Pause** for 15 minutes or an hour from the window or the tray.
- **Profiles** switch from the sidebar, the tray, or Ctrl+Alt+W.
- **Undo** (Ctrl+Z), export and import cover rules and profiles.
- Notifications tell you when the exit node stops answering or a rule stops working.
- Closing the window leaves routing on. The tray icon can be hidden; open Waypoint again from the Start menu.
- Keyboard: Tab moves, Space or Enter presses, Ctrl+1 to 6 switch pages.

## Limits

- Per-program routing applies in "All via the exit node" mode. Switching it on or changing the list drops those
  programs' connections. Their name lookups still go through Tailscale. Some may fail to talk to other software on
  this PC over UDP, or to receive local broadcasts (driver limitations). It can't run beside Mullvad VPN.
- While it is on, any program that deliberately connects from the normal adapter's address is let through too.
- Data figures are estimates; open connections list TCP only (not most game or call traffic).
- IPv6 is supported but has not been tried on a connection that has IPv6. Without it, listed names are answered
  with IPv4 addresses only.
- A plain domain rule covers the name and its `www.` form; use `*.example.com` for all subdomains.
- Wildcards need "Answer lookups for listed names". A browser set to its own secure DNS provider skips this.
- In "All direct" mode, unlisted names are still looked up through Tailscale's DNS.
- Waypoint adds a top-priority Windows firewall exception for what goes direct, because Tailscale blocks it otherwise.
  Your own Windows Firewall **outbound block** rules do not apply to those destinations (in "All direct" mode: to any).
- If the background process is force-killed or crashes it is started again. Destinations that went direct may be
  unreachable for up to 30 seconds. Chosen programs keep working.
- Needs administrator rights, to change routes, firewall exceptions and name rules.

## How it works

For each destination Waypoint adds a more specific route (removed on quit, expiring 30 seconds after the process dies)
and a firewall exception that Windows drops automatically when the process ends. For listed names it also adds a
Windows name rule pointing at a small resolver inside Waypoint (with Tailscale's DNS as fallback), so addresses are
routed before the program that asked receives them. Tailscale's settings are not changed, except when you press the
button that selects an exit node.

## Build

`cargo test` then `cargo build --release`. Installer: `.\driver-fetch.ps1`, then
`iscc /DAppVersion=0.3.0 installer\setup.iss`.
Releases: bump the version in `Cargo.toml`, push a matching `v*` tag.
