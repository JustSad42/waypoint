//! The small background process: a hidden window holding the tray icon on this thread, the engine on another.
use crate::rules::{save_json, Config, Mode};
use crate::{engine, system};
use std::sync::Mutex;
use std::time::Duration;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WAIT_TIMEOUT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::WaitForMultipleObjects;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CALLBACK: u32 = WM_APP + 10;
const LOOKED: u32 = WM_APP + 11;
const STOPPED: u32 = WM_APP + 12;
const HOTKEY: i32 = 1;
const HIDE_AGAIN: usize = 1;

/// Messages from the engine thread waiting to be shown.
static NEWS: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[derive(Default)]
struct Tray {
    window: usize,
    icon_shown: bool,
    hotkey: bool,
    hotkey_failed: bool,
    /// A hidden icon is up for a moment to carry a notification.
    carrying: bool,
}

thread_local! {
    static TRAY: std::cell::RefCell<Tray> = Default::default();
}

fn config_path() -> std::path::PathBuf {
    system::data_dir().join("config.json")
}

fn config() -> Config {
    Config::load(&config_path()).unwrap_or_default()
}

fn change(edit: impl FnOnce(&mut Config)) {
    if let Ok(mut c) = Config::load(&config_path()) {
        edit(&mut c);
        if save_json(&config_path(), &c).is_ok() {
            system::signal("Reload");
        }
    }
}

fn copy<const N: usize>(into: &mut [u16; N], text: &str) {
    let wide: Vec<u16> = text.encode_utf16().take(N - 1).collect();
    into.fill(0);
    into[..wide.len()].copy_from_slice(&wide);
}

fn icon_data(window: usize) -> NOTIFYICONDATAW {
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = window as HWND;
    data.uID = 1;
    data
}

impl Tray {
    fn show_icon(&mut self, show: bool) {
        if show == self.icon_shown {
            return;
        }
        let mut data = icon_data(self.window);
        unsafe {
            if show {
                data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
                data.uCallbackMessage = CALLBACK;
                let size = GetSystemMetrics(SM_CXSMICON);
                data.hIcon = LoadImageW(GetModuleHandleW(std::ptr::null()), 1 as *const u16, IMAGE_ICON, size, size, 0);
                copy(&mut data.szTip, "Waypoint");
                // Fails while the taskbar isn't ready; the next look tries again.
                self.icon_shown = Shell_NotifyIconW(NIM_ADD, &data) != 0;
            } else {
                Shell_NotifyIconW(NIM_DELETE, &data);
                self.icon_shown = false;
            }
        }
    }

    /// A notification. With the icon hidden it appears just long enough to carry it.
    fn notify(&mut self, text: &str) {
        self.show_icon(true);
        let mut data = icon_data(self.window);
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = NIIF_INFO;
        copy(&mut data.szInfoTitle, "Waypoint");
        copy(&mut data.szInfo, text);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &data);
            if !config().tray {
                self.carrying = true;
                SetTimer(self.window as HWND, HIDE_AGAIN, 9000, None);
            }
        }
    }

    /// Matches the icon and the hotkey to the settings.
    fn refresh(&mut self) {
        let c = config();
        // While a notification is being carried the timer removes the icon.
        if c.tray {
            self.show_icon(true);
        } else if !self.carrying {
            self.show_icon(false);
        }
        if c.hotkey != self.hotkey {
            self.hotkey = c.hotkey;
            if c.hotkey {
                let ok = unsafe { RegisterHotKey(self.window as HWND, HOTKEY, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, u32::from(b'W')) } != 0;
                if !ok && !self.hotkey_failed {
                    self.hotkey_failed = true;
                    self.notify("Ctrl+Alt+W is taken by another program, so it won't switch profiles.");
                }
            } else {
                unsafe { UnregisterHotKey(self.window as HWND, HOTKEY) };
            }
        }
    }
}

/// Runs `f` on the tray state unless a call further down the stack is already using it.
fn tray(f: impl FnOnce(&mut Tray)) {
    TRAY.with(|t| {
        if let Ok(mut t) = t.try_borrow_mut() {
            f(&mut t);
        }
    });
}

fn menu(window: HWND) {
    let c = config();
    let now = engine::now();
    unsafe {
        let menu = CreatePopupMenu();
        let item = |menu, id: usize, text: &str, checked: bool| {
            let flags = MF_STRING | if checked { MF_CHECKED } else { 0 };
            AppendMenuW(menu, flags, id, system::wide(text).as_ptr());
        };
        let line = |menu| AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        item(menu, 1, "Open Waypoint", false);
        line(menu);
        item(menu, 2, "Waypoint on", c.on);
        if c.paused(now) {
            item(menu, 5, &format!("Resume (paused for {} min)", (c.paused_until - now).div_ceil(60)), false);
        } else {
            item(menu, 3, "Pause for 15 minutes", false);
            item(menu, 4, "Pause for 1 hour", false);
        }
        line(menu);
        item(menu, 6, "Exit node, except my list", c.profile().mode == Mode::ViaExit);
        item(menu, 7, "Direct, except my list", c.profile().mode == Mode::Direct);
        if c.profiles.len() > 1 {
            let profiles = CreatePopupMenu();
            for (i, p) in c.profiles.iter().enumerate() {
                // "&" would otherwise underline the next letter
                item(profiles, 100 + i, &p.name.replace('&', "&&"), i == c.active);
            }
            AppendMenuW(menu, MF_POPUP, profiles as usize, system::wide("Profile").as_ptr());
        }
        line(menu);
        item(menu, 8, "Quit", false);
        let mut at = POINT { x: 0, y: 0 };
        GetCursorPos(&mut at);
        SetForegroundWindow(window); // or the menu won't close on a click elsewhere
        let chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, at.x, at.y, 0, window, std::ptr::null());
        PostMessageW(window, WM_NULL, 0, 0);
        DestroyMenu(menu);
        match chosen as usize {
            1 => drop(system::start_self("--window")),
            2 => change(|c| (c.on, c.paused_until) = (!c.on, 0)),
            3 => change(|c| c.paused_until = engine::now() + 15 * 60),
            4 => change(|c| c.paused_until = engine::now() + 3600),
            5 => change(|c| c.paused_until = 0),
            6 => change(|c| c.profile_mut().mode = Mode::ViaExit),
            7 => change(|c| c.profile_mut().mode = Mode::Direct),
            8 => system::signal("Quit"),
            n if n >= 100 => change(|c| c.active = (n - 100).min(c.profiles.len() - 1)),
            _ => {}
        }
    }
}

#[allow(unsafe_op_in_unsafe_fn)]
unsafe extern "system" fn handle(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    static TASKBAR: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| unsafe { RegisterWindowMessageW(system::wide("TaskbarCreated").as_ptr()) });
    match message {
        CALLBACK => match lparam as u32 {
            WM_LBUTTONUP => drop(system::start_self("--window")),
            WM_RBUTTONUP => menu(window),
            _ => {}
        },
        LOOKED => {
            let news = std::mem::take(&mut *NEWS.lock().unwrap_or_else(|e| e.into_inner()));
            tray(|t| {
                t.refresh();
                if !news.is_empty() {
                    t.notify(&news.join("\n"));
                }
            });
        }
        WM_HOTKEY if wparam as i32 == HOTKEY => {
            let mut switched = None;
            change(|c| {
                if c.profiles.len() > 1 {
                    c.active = (c.active + 1) % c.profiles.len();
                    switched = Some(format!("Profile: {}", c.profile().name));
                }
            });
            tray(|t| t.notify(switched.as_deref().unwrap_or("Add a second profile to switch between them.")));
        }
        WM_TIMER if wparam == HIDE_AGAIN => {
            KillTimer(window, HIDE_AGAIN);
            tray(|t| {
                t.carrying = false;
                t.refresh();
            });
        }
        STOPPED => {
            tray(|t| t.show_icon(false));
            PostQuitMessage(0);
        }
        // Explorer restarted: its icons are gone.
        m if m == *TASKBAR => tray(|t| {
            t.icon_shown = false;
            t.refresh();
        }),
        WM_CREATE => {
            // This process is elevated; without this the shell's messages would be dropped.
            for m in [CALLBACK, *TASKBAR] {
                ChangeWindowMessageFilterEx(window, m, MSGFLT_ALLOW, std::ptr::null_mut());
            }
        }
        _ => {}
    }
    DefWindowProcW(window, message, wparam, lparam)
}

fn create_window() -> HWND {
    unsafe {
        let class = system::wide("WaypointTray");
        let mut info: WNDCLASSW = std::mem::zeroed();
        info.lpfnWndProc = Some(handle);
        info.hInstance = GetModuleHandleW(std::ptr::null());
        info.lpszClassName = class.as_ptr();
        RegisterClassW(&info);
        let title = system::wide("Waypoint tray");
        CreateWindowExW(0, class.as_ptr(), title.as_ptr(), 0, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), info.hInstance, std::ptr::null())
    }
}

/// Tells the tray thread the engine ended, however it ended (a crash included).
struct Ended(usize);

impl Drop for Ended {
    fn drop(&mut self) {
        unsafe { PostMessageW(self.0 as HWND, STOPPED, 0, 0) };
    }
}

/// Waits for the background process and starts it again if it ends any way but being asked to.
/// Costs nothing while it waits.
pub fn watch(mut pid: u32) {
    if !system::claim(system::WATCH) {
        return;
    }
    let mut restarts: Vec<std::time::Instant> = vec![];
    while system::wait_for_crash(pid) {
        restarts.retain(|t| t.elapsed() < Duration::from_secs(600));
        if restarts.len() >= 3 {
            break; // something is badly wrong: stop trying
        }
        restarts.push(std::time::Instant::now());
        std::thread::sleep(Duration::from_secs(2));
        match system::start_self("--agent") {
            Ok(started) => pid = started,
            Err(_) => break,
        }
    }
}

pub fn run() {
    if !system::claim(system::AGENT) {
        return;
    }
    if !system::is_claimed(system::WATCH) {
        let _ = system::start(&["--watch", &std::process::id().to_string()]);
    }
    let _ = std::fs::create_dir_all(system::data_dir());
    let window = create_window() as usize;
    tray(|t| {
        t.window = window;
        t.refresh();
    });
    let events = [system::event("Quit") as usize, system::event("Reload") as usize];
    let worker = std::thread::spawn(move || {
        let _ended = Ended(window); // declared first, so it runs after the engine has cleaned up
        engine::run(
            |tick: Duration| {
                let events = events.map(|e| e as windows_sys::Win32::Foundation::HANDLE);
                let woke = unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, tick.as_millis() as u32) };
                woke == WAIT_TIMEOUT || woke == 1 // 0 is "Quit"
            },
            |news| {
                NEWS.lock().unwrap_or_else(|e| e.into_inner()).extend(news);
                unsafe { PostMessageW(window as HWND, LOOKED, 0, 0) };
            },
        );
    });
    let mut message: MSG = unsafe { std::mem::zeroed() };
    while unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    system::signal("Quit");
    if worker.join().is_err() {
        std::process::exit(1); // the engine crashed: have the watcher start again
    }
}
