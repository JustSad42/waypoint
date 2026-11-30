//! The small background process: tray icon on this thread, the routing engine on another.
use crate::engine::{Engine, Status};
use crate::rules::{save_json, Config, Mode};
use crate::system;
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Threading::{GetCurrentThreadId, WaitForMultipleObjects};
use windows_sys::Win32::UI::WindowsAndMessaging::{DispatchMessageW, GetMessageW, PeekMessageW, PostThreadMessageW, TranslateMessage, MSG, PM_NOREMOVE, WM_APP};

/// How often to look for network changes. One routing table read: too cheap to need change callbacks.
const TICK_MS: u32 = 10_000;
const CHANGED: u32 = WM_APP;
const STOPPED: u32 = WM_APP + 1;

fn config_path() -> std::path::PathBuf {
    system::data_dir().join("config.json")
}

/// Tells the tray thread the engine ended, however it ended (a crash included).
struct Ended(u32);

impl Drop for Ended {
    fn drop(&mut self) {
        unsafe { PostThreadMessageW(self.0, STOPPED, 0, 0) };
    }
}

fn engine_loop(main_thread: u32, stopping: Arc<AtomicBool>) {
    let _ended = Ended(main_thread); // declared first, so it runs after the engine has cleaned up
    let mut engine = Engine::new();
    let events = [system::event("Quit"), system::event("Reload")];
    let status_file = system::data_dir().join("status.json");
    let mut last = None;
    while !stopping.load(Ordering::Relaxed) {
        let status = match Config::load(&config_path()) {
            Ok(config) => engine.apply(&config),
            Err(e) => {
                engine.clear();
                Status { error: Some(e), ..Default::default() }
            }
        };
        if last.as_ref() != Some(&status) {
            let _ = save_json(&status_file, &status);
            last = Some(status);
        }
        unsafe { PostThreadMessageW(main_thread, CHANGED, 0, 0) };
        if unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, TICK_MS) } == WAIT_OBJECT_0 {
            break;
        }
    }
    drop(engine); // removes every route before the process ends
    let _ = std::fs::remove_file(status_file);
}

struct Tray {
    icon: TrayIcon,
    on: CheckMenuItem,
    via_exit: CheckMenuItem,
    direct: CheckMenuItem,
    shown: Cell<bool>,
}

impl Tray {
    fn new() -> Result<Tray, Box<dyn std::error::Error>> {
        let on = CheckMenuItem::with_id("on", "Waypoint on", true, true, None);
        let via_exit = CheckMenuItem::with_id("via", "Exit node, except my list", true, true, None);
        let direct = CheckMenuItem::with_id("direct", "Direct, except my list", true, false, None);
        let menu = Menu::new();
        menu.append_items(&[
            &MenuItem::with_id("open", "Open Waypoint", true, None),
            &PredefinedMenuItem::separator(),
            &on,
            &via_exit,
            &direct,
            &PredefinedMenuItem::separator(),
            &MenuItem::with_id("quit", "Quit", true, None),
        ])?;
        let image = tray_icon::Icon::from_resource(1, None)?;
        let icon = TrayIconBuilder::new().with_menu(Box::new(menu)).with_menu_on_left_click(false).with_tooltip("Waypoint").with_icon(image).build()?;
        Ok(Tray { icon, on, via_exit, direct, shown: Cell::new(true) })
    }

    fn refresh(&self) {
        let Ok(c) = Config::load(&config_path()) else { return };
        self.on.set_checked(c.on);
        self.via_exit.set_checked(c.mode == Mode::ViaExit);
        self.direct.set_checked(c.mode == Mode::Direct);
        if self.shown.replace(c.tray) != c.tray {
            let _ = self.icon.set_visible(c.tray);
        }
    }
}

fn change(edit: impl FnOnce(&mut Config)) {
    if let Ok(mut c) = Config::load(&config_path()) {
        edit(&mut c);
        if save_json(&config_path(), &c).is_ok() {
            system::signal("Reload");
        }
    }
}

pub fn run() {
    if !system::claim(system::AGENT) {
        return;
    }
    let _ = std::fs::create_dir_all(system::data_dir());
    let mut message: MSG = unsafe { std::mem::zeroed() };
    // Creates this thread's message queue before the engine thread can post to it.
    unsafe { PeekMessageW(&mut message, std::ptr::null_mut(), 0, 0, PM_NOREMOVE) };
    let main_thread = unsafe { GetCurrentThreadId() };

    MenuEvent::set_event_handler(Some(Arc::new(|e: MenuEvent| match e.id.0.as_str() {
        "open" => drop(system::start_self("--window")),
        "on" => change(|c| c.on = !c.on),
        "via" => change(|c| c.mode = Mode::ViaExit),
        "direct" => change(|c| c.mode = Mode::Direct),
        "quit" => system::signal("Quit"),
        _ => {}
    })));
    TrayIconEvent::set_event_handler(Some(|e| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
            drop(system::start_self("--window"));
        }
    }));
    let mut tray = Tray::new().ok();

    let stopping = Arc::new(AtomicBool::new(false));
    let flag = stopping.clone();
    let engine = std::thread::spawn(move || engine_loop(main_thread, flag));

    while unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) } > 0 {
        match message.message {
            CHANGED => {
                // At logon the taskbar may not be ready yet: try again.
                if tray.is_none() {
                    tray = Tray::new().ok();
                }
                if let Some(tray) = &tray {
                    tray.refresh();
                }
            }
            STOPPED => break,
            _ => unsafe {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            },
        }
    }
    stopping.store(true, Ordering::Relaxed);
    system::signal("Quit");
    let _ = engine.join();
}
