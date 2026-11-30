# Waypoint

Windows split tunnelling for a Tailscale exit node. Rust, GPUI via `gpui-kit`, no driver.

- One exe, two processes: `--agent` (tray + engine, small, always running) and the window (exits when closed).
  They talk through `%LOCALAPPDATA%\Waypoint\config.json` / `status.json` and named events `Quit`, `Reload`.
- Pure, tested: `rules.rs` (parsing, planning, settings), `dns.rs` (messages, forwarder). Windows: `engine.rs`
  (applies a plan), `net.rs` routes, `wfp.rs` firewall, `probe.rs` both-ways tests and page scan, `agent.rs` tray.
- Window: `ui/mod.rs` state and actions, `ui/pages.rs` layout, `ui/widgets.rs` parts and the embedded icon list
  (the kit ships only a few icons: add new ones to `used_icons!`; a test checks).
- Per-program routing: `split.rs` drives Mullvad's driver (v1.3.0.0 layouts; the file's SHA-256 is pinned there and in
  `driver-fetch.ps1`, update both together). Its permit must sit in its own sublayer: in the driver's, the driver's
  callout permit is judged first and Tailscale's block wins. Never add a receive/accept permit.
- `diagnose.rs` and `activity.rs` keep their judging pure and tested. A watcher process restarts the agent unless it
  exited with code 0.
- Routes have a 30 s lifetime renewed every tick; never make them permanent (a dead process would cut traffic).
- Name rules (NRPT) outlive a killed process; their second server (Tailscale's DNS) keeps names resolving. Keep it.
- `wfp.rs` sublayer weight must stay `u16::MAX`: 1 and 2048 were tried on the PC and Tailscale's block still won.
- The processes are elevated: `curl` keeps `-q` first; nothing from the network reaches a script unfiltered.
- Riot's network answers no ping, trace or TCP from outside: there is no League latency test to build.
- Test on the PC with `WAYPOINT_DIR` set (separate settings, signals, task and name-rule labels). The user runs the
  installed app: never stop processes outside the test folder, and ask before pausing it or testing "All direct".
- Build: `/root/repos/pc.sh waypoint cargo test`.
