# Waypoint

Choose which sites and addresses use your Tailscale exit node on Windows.

## Two modes

- **All via the exit node, except…** Listed sites and addresses use your normal connection.
- **All direct, except…** Only listed sites and addresses use the exit node.

Each mode keeps its own list, and each **profile** has its own mode and lists. An exit node must be selected in
Tailscale; Waypoint offers to select one.

## Use

- **Add** links, domains, `*.wildcards`, IPv4 or IPv6 addresses and ranges. **1 hour** adds them temporarily.
- **Images missing on a site?** Paste the page into *Find a page's picture servers*, or copy an image's address and add it.
- **Test** shows both ways side by side: speed and what the site answers. It changes nothing.
- **League of Legends** covers Riot's game network (AS6507), always or only while the client runs. Login, store and
  patch downloads use other companies' servers and are not covered. Riot's servers ignore tests from outside:
  compare the in-game ping (Ctrl+F) with the rule on and off.
- **Pause** for 15 minutes or an hour from the window or the tray.
- **Profiles** switch from the sidebar, the tray, or Ctrl+Alt+W.
- **Undo** (Ctrl+Z), export and import cover rules and profiles.
- Notifications tell you when the exit node stops answering or a rule stops working.
- Closing the window leaves routing on. The tray icon can be hidden; open Waypoint again from the Start menu.
- Keyboard: Tab moves, Space or Enter presses, Ctrl+1 to 4 switch pages.

## Limits

- Rules are by destination. Per-program rules are not possible without a network driver.
- IPv6 is supported but has not been tried on a connection that has IPv6. Without it, listed names are answered
  with IPv4 addresses only.
- A plain domain rule covers the name and its `www.` form; use `*.example.com` for all subdomains.
- Wildcards need "Answer lookups for listed names". A browser set to its own secure DNS provider skips this.
- In "All direct" mode, unlisted names are still looked up through Tailscale's DNS.
- Waypoint adds a top-priority Windows firewall exception for what goes direct, because Tailscale blocks it otherwise.
  Your own Windows Firewall **outbound block** rules do not apply to those destinations (in "All direct" mode: to any).
- If the background process is force-killed, the destinations that went direct are unreachable for up to 30 seconds,
  until its routes expire.
- Needs administrator rights, to change routes, firewall exceptions and name rules.

## How it works

For each destination Waypoint adds a more specific route (removed on quit, expiring 30 seconds after the process dies)
and a firewall exception that Windows drops automatically when the process ends. For listed names it also adds a
Windows name rule pointing at a small resolver inside Waypoint (with Tailscale's DNS as fallback), so addresses are
routed before the program that asked receives them. Tailscale's settings are not changed, except when you press the
button that selects an exit node.

## Build

`cargo test` then `cargo build --release`. Installer: `iscc /DAppVersion=0.2.0 installer\setup.iss`.
Releases: bump the version in `Cargo.toml`, push a matching `v*` tag.
