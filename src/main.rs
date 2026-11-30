#![windows_subsystem = "windows"]

mod agent;
mod engine;
mod net;
mod rules;
mod system;
mod ui;
mod wfp;

/// Asks the background process to stop and waits for its routes to be removed.
fn quit_agent() {
    system::signal("Quit");
    for _ in 0..100 {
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
        Some("--quit") => quit_agent(),
        Some("--setup") => drop(system::set_autostart(true)),
        Some("--remove") => {
            quit_agent();
            let _ = system::set_autostart(false);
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
