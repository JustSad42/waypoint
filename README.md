# Waypoint

Choose which sites and addresses use your Tailscale exit node on Windows.

## Two modes

- **All via the exit node, except…** Listed sites and addresses use your normal connection.
- **All direct, except…** Only listed sites and addresses use the exit node.

Each mode keeps its own list. An exit node must be selected in Tailscale; Waypoint offers to select one.

## Use

- Paste links, domains, IPv4 addresses or ranges (`1.2.3.0/24`) and press **Add**.
- **Images missing on a site?** Right-click one, copy the image address and add it too: images often come from another server.
- **League of Legends** switches Riot's game network (AS6507) in one click. Login, store and patch downloads use other
  companies' servers and are not covered.
- **Check a route** shows which way an address goes right now, and why.
- Closing the window leaves routing on. The tray icon can be hidden; open Waypoint again from the Start menu.
- Keyboard: Tab moves, Space or Enter presses, Ctrl+1, 2, 3 switch pages.

## Limits

- Rules are by destination. Per-program rules are not possible without a network driver.
- IPv4 only.
- A domain rule covers the name and its `www.` form, not other subdomains. Add each one.
- Name lookups still go through Tailscale's DNS, so a big site may pick a server near the exit node.
- Waypoint adds a top-priority Windows firewall exception for what goes direct, because Tailscale blocks it otherwise.
  Your own Windows Firewall **outbound block** rules do not apply to those destinations (in "All direct" mode: to any).
- If the background process is force-killed, the destinations that went direct are unreachable for up to 30 seconds,
  until its routes expire.
- Needs administrator rights, to change routes and firewall exceptions.

## How it works

For each destination Waypoint adds a more specific route (removed on quit, expiring 30 seconds after the process dies) and a
firewall exception that Windows drops automatically when the process ends. Tailscale's settings are not changed,
except when you press the button that selects an exit node.

## Build

`cargo test` then `cargo build --release`. Installer: `iscc /DAppVersion=0.1.0 installer\setup.iss`.
Releases: bump the version in `Cargo.toml`, push a matching `v*` tag.
