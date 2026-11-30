#![windows_subsystem = "windows"]

mod activity;
mod agent;
mod diagnose;
mod dns;
mod engine;
mod net;
mod probe;
mod rules;
mod split;
mod system;
mod ui;
mod wfp;

/// Asks the background process to stop and waits for its routes to be removed.
fn quit_agent() {
    system::signal("Quit");
    for _ in 0..200 {
        if !system::is_claimed(system::AGENT) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !system::is_admin() {
        // Changing routes and firewall permits needs administrator rights.
        return system::elevate(&args);
    }
    match args.first().map(String::as_str) {
        Some("--agent") => agent::run(),
        Some("--watch") => agent::watch(args.get(1).and_then(|p| p.parse().ok()).unwrap_or(0)),
        Some("--quit") => quit_agent(),
        Some("--setup") => drop(system::set_autostart(true)),
        Some("--remove") => {
            quit_agent();
            let _ = system::set_autostart(false);
            // in case a copy was killed and left its lookup rules behind
            let _ = system::set_name_rules(&Default::default());
            split::remove();
        }
        _ => {
            if !system::is_claimed(system::AGENT) {
                let _ = system::start_self("--agent");
            }
            if system::claim(system::WINDOW) {
                ui::run();
            } else {
                system::focus_window();
            }
        }
    }
}
