# Waypoint

Windows split tunnelling for a Tailscale exit node. Rust, GPUI via `gpui-kit`, no driver.

- One exe, two processes: `--agent` (tray + engine, small, always running) and the window (exits when closed).
  They talk through `%LOCALAPPDATA%\Waypoint\config.json` / `status.json` and named events `Quit`, `Reload`.
- `rules.rs` is pure (parsing, planning, tests). `engine.rs` applies a plan; `net.rs` routes; `wfp.rs` firewall.
- Routes have a 30 s lifetime renewed every tick; never make them permanent (a dead process would cut traffic).
- `wfp.rs` sublayer weight must stay `u16::MAX`: 1 and 2048 were tried on the PC and Tailscale's block still won.
- Test on the PC with `WAYPOINT_DIR` set (separate settings, signals and mutexes) and only one harmless address.
  "All direct" mode reroutes the whole PC: ask first.
- Build: `/root/repos/pc.sh waypoint cargo test`.
