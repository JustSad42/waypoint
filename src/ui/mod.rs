//! The window. It edits the settings file, reads status and runs tests; it exits completely when closed.
mod pages;
mod widgets;

use crate::engine::{self, Status};
use crate::probe::{self, Comparison};
use crate::rules::{parse_target, save_json, Config, Mode, Profile, Rule, Target};
use crate::system;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{Theme, ThemeConfig, ThemeMode, TitleBar};
use gpui_kit::*;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

actions!(waypoint, [ShowHome, ShowRules, ShowTest, ShowSettings, Undo]);

const REPO: &str = "JustSad42/waypoint";
const UNDO_STEPS: usize = 30;

fn updater() -> app_update::App {
    let folder = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())).unwrap_or_default();
    app_update::App {
        repo: REPO,
        id: "Waypoint",
        version: env!("CARGO_PKG_VERSION"),
        state_file: system::data_dir().join("update_state.json"),
        uninstaller: folder.join("unins000.exe"),
    }
}

fn config_path() -> std::path::PathBuf {
    system::data_dir().join("config.json")
}

#[derive(Clone, Copy, PartialEq)]
pub enum Page {
    Home,
    Rules,
    Test,
    Settings,
}

/// Something slow the user asked for.
pub enum Job<T> {
    Idle,
    Running,
    Done(Result<T, String>),
}

pub struct Toast {
    pub text: String,
    pub bad: bool,
    pub undo: bool,
    id: u64,
}

impl Toast {
    pub fn id(&self) -> usize {
        self.id as usize
    }
}

pub struct App {
    pub config: Config,
    pub broken: Option<String>,
    pub status: Status,
    pub running: bool,
    pub exit: Option<system::ExitNode>,
    pub autostart: bool,
    pub page: Page,
    pub add: Entity<InputState>,
    pub test: Entity<InputState>,
    pub scan: Entity<InputState>,
    pub profile_name: Entity<InputState>,
    /// What typing in the add box would add: a description, or why not.
    pub preview: Vec<Result<String, String>>,
    pub rule_tests: HashMap<String, Job<Vec<Comparison>>>,
    pub tested: Job<Vec<Comparison>>,
    /// What `tested` was asked about.
    pub tested_input: String,
    pub scanned: Job<Vec<(String, usize)>>,
    pub toast: Option<Toast>,
    history: Vec<(Vec<Profile>, usize)>,
    toasts: u64,
    pub update: Option<String>,
    pub update_text: String,
    /// The minute last drawn, so countdowns move.
    minute: u64,
    focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

/// What one typed word will become.
fn describe(word: &str) -> Result<String, String> {
    Ok(match parse_target(word)? {
        Target::Net(p) if p.len == crate::rules::width(p.addr) => format!("Address {p}"),
        Target::Net(p) => format!("Address range {p}"),
        Target::Domain { name, wildcard: true } => format!("{name} and all its subdomains"),
        Target::Domain { name, .. } => format!("Website {name}"),
        Target::League => "League of Legends".into(),
    })
}

impl App {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut input = |placeholder: &'static str, cx: &mut Context<Self>| cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
        let add = input("Paste links, domains, *.wildcards or IP addresses", cx);
        let test = input("A website, image link or IP address", cx);
        let scan = input("Link of the page with missing pictures", cx);
        let profile_name = input("Name, such as Gaming", cx);
        let enter = |event: &InputEvent| matches!(event, InputEvent::PressEnter { .. });
        let subscriptions = vec![
            cx.subscribe_in(&add, window, move |this, state, event, window, cx| {
                if enter(event) {
                    this.add_typed(0, window, cx);
                } else if matches!(event, InputEvent::Change) {
                    this.preview = crate::rules::words(&state.read(cx).value()).take(8).map(describe).collect();
                    cx.notify();
                }
            }),
            cx.subscribe_in(&test, window, move |this, _, event, _, cx| {
                if enter(event) {
                    this.run_test(cx);
                }
            }),
            cx.subscribe_in(&scan, window, move |this, _, event, _, cx| {
                if enter(event) {
                    this.run_scan(cx);
                }
            }),
            cx.subscribe_in(&profile_name, window, move |this, _, event, window, cx| {
                if enter(event) {
                    this.create_profile(window, cx);
                }
            }),
        ];
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        let mut app = App {
            config: Config::default(),
            broken: None,
            status: Status::default(),
            running: true,
            exit: None,
            autostart: false,
            page: Page::Home,
            add,
            test,
            scan,
            profile_name,
            preview: vec![],
            rule_tests: HashMap::new(),
            tested: Job::Idle,
            tested_input: String::new(),
            scanned: Job::Idle,
            toast: None,
            history: vec![],
            toasts: 0,
            update: None,
            update_text: String::new(),
            minute: 0,
            focus,
            _subscriptions: subscriptions,
        };
        app.refresh();
        app.load_slow(cx);
        app.check_update(false, cx);
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let alive = this.update(cx, |this, cx| {
                let selected = this.status.exit_active;
                if this.refresh() {
                    cx.notify();
                    if selected != this.status.exit_active {
                        this.load_slow(cx);
                    }
                }
            });
            if alive.is_err() {
                break;
            }
        })
        .detach();
        app
    }

    /// Rereads what the tray or the background process may have changed. True when something did.
    fn refresh(&mut self) -> bool {
        let (config, broken) = match Config::load(&config_path()) {
            Ok(c) => (c, None),
            Err(e) => (Config::default(), Some(e)),
        };
        let status = std::fs::read(system::data_dir().join("status.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let running = system::is_claimed(system::AGENT);
        let timed = config.paused_until > 0 || config.profile().list().iter().any(|r| r.until > 0);
        let minute = if timed { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() / 60) } else { 0 };
        let changed = config != self.config || broken != self.broken || status != self.status || running != self.running || minute != self.minute;
        (self.config, self.broken, self.status, self.running, self.minute) = (config, broken, status, running, minute);
        changed
    }

    /// Runs `work` off the window thread, then hands its result back.
    fn in_background<T: Send + 'static>(cx: &mut Context<Self>, work: impl FnOnce() -> T + Send + 'static, done: impl FnOnce(&mut Self, T, &mut Context<Self>) + 'static) {
        cx.spawn(async move |this, cx| {
            let result = cx.background_executor().spawn(async move { work() }).await;
            let _ = this.update(cx, |this, cx| {
                done(this, result, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn load_slow(&mut self, cx: &mut Context<Self>) {
        Self::in_background(cx, || (system::exit_node(), system::autostart_enabled()), |this, (exit, autostart), _| {
            this.exit = exit;
            this.autostart = autostart;
        });
    }

    pub fn exit_name(&self) -> String {
        self.exit.as_ref().map_or_else(|| "the exit node".into(), |e| e.name.clone())
    }

    pub fn say(&mut self, text: impl Into<String>, bad: bool, undo: bool, cx: &mut Context<Self>) {
        self.toasts += 1;
        let id = self.toasts;
        self.toast = Some(Toast { text: text.into(), bad, undo, id });
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(if bad { 12 } else { 7 })).await;
            let _ = this.update(cx, |this, cx| {
                if this.toast.as_ref().is_some_and(|t| t.id == id) {
                    this.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Saves an edit of the settings. False when it couldn't be saved.
    pub fn change(&mut self, cx: &mut Context<Self>, edit: impl FnOnce(&mut Config)) -> bool {
        self.refresh();
        if let Some(why) = self.broken.clone() {
            self.say(why, true, false, cx);
            return false;
        }
        let before = (self.config.profiles.clone(), self.config.active);
        let mut config = self.config.clone();
        edit(&mut config);
        if let Err(e) = save_json(&config_path(), &config) {
            self.say(format!("Couldn't save: {e}"), true, false, cx);
            return false;
        }
        if config.profiles != before.0 {
            self.history.push(before);
            if self.history.len() > UNDO_STEPS {
                self.history.remove(0);
            }
        }
        self.config = config;
        system::signal("Reload");
        cx.notify();
        true
    }

    pub fn can_undo(&self) -> bool {
        !self.history.is_empty()
    }

    /// Puts the rules and profiles back the way they were before the last change to them.
    pub fn undo(&mut self, cx: &mut Context<Self>) {
        self.refresh();
        if self.broken.is_some() {
            return;
        }
        let Some((profiles, active)) = self.history.pop() else { return self.say("Nothing to undo.", false, false, cx) };
        let mut config = self.config.clone();
        (config.profiles, config.active) = (profiles, active);
        match save_json(&config_path(), &config) {
            Ok(()) => {
                self.config = config;
                system::signal("Reload");
                self.say("Undone.", false, false, cx);
            }
            Err(e) => self.say(format!("Couldn't save: {e}"), true, false, cx),
        }
    }

    /// Adds what is in the add box; `minutes` above 0 makes the rules temporary.
    pub fn add_typed(&mut self, minutes: u64, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.add.read(cx).value().to_string();
        if self.add_text(&text, minutes, cx) {
            self.add.update(cx, |state, cx| state.set_value("", window, cx));
            self.preview.clear();
        }
    }

    /// True when everything in `text` was added.
    pub fn add_text(&mut self, text: &str, minutes: u64, cx: &mut Context<Self>) -> bool {
        let until = if minutes > 0 { engine::now() + minutes * 60 } else { 0 };
        let mut outcome = (0, vec![]);
        if !self.change(cx, |c| outcome = c.add(text, until)) {
            return false;
        }
        let (added, errors) = outcome;
        if let Some(first) = errors.first() {
            self.say(first.clone(), true, added > 0, cx);
        } else if added > 0 {
            let how = if minutes > 0 { format!(" for {minutes} minutes") } else { String::new() };
            self.say(format!("Added{how}. Reload the page or restart the program that had trouble."), false, true, cx);
        }
        errors.is_empty() && added > 0
    }

    pub fn set_rule(&mut self, target: &str, cx: &mut Context<Self>, edit: impl FnOnce(&mut Rule)) {
        self.change(cx, |c| {
            let list = c.profile_mut().list_mut();
            let i = list.iter().position(|r| r.target == target).unwrap_or_else(|| {
                list.insert(0, Rule::new(target, false));
                0
            });
            edit(&mut list[i]);
        });
    }

    pub fn remove_rule(&mut self, target: &str, cx: &mut Context<Self>) {
        if self.change(cx, |c| c.profile_mut().list_mut().retain(|r| r.target != target)) {
            self.rule_tests.remove(target);
            self.say(format!("Removed {target}."), false, true, cx);
        }
    }

    pub fn test_rule(&mut self, target: String, cx: &mut Context<Self>) {
        self.rule_tests.insert(target.clone(), Job::Running);
        cx.notify();
        let ask = target.clone();
        Self::in_background(
            cx,
            move || probe::compare(&ask).map(|c| vec![c]),
            move |this, result, _| {
                this.rule_tests.insert(target, Job::Done(result));
            },
        );
    }

    pub fn run_test(&mut self, cx: &mut Context<Self>) {
        let input = self.test.read(cx).value().trim().to_string();
        if input.is_empty() || matches!(self.tested, Job::Running) {
            return;
        }
        self.tested = Job::Running;
        self.tested_input = input.clone();
        cx.notify();
        Self::in_background(cx, move || probe::compare(&input).map(|c| vec![c]), |this, result, _| this.tested = Job::Done(result));
    }

    pub fn run_scan(&mut self, cx: &mut Context<Self>) {
        let input = self.scan.read(cx).value().trim().to_string();
        if input.is_empty() || matches!(self.scanned, Job::Running) {
            return;
        }
        self.scanned = Job::Running;
        cx.notify();
        Self::in_background(cx, move || probe::scan(&input), |this, result, _| this.scanned = Job::Done(result));
    }

    pub fn create_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.profile_name.read(cx).value().to_string();
        let mut result = Ok(());
        if !self.change(cx, |c| result = c.add_profile(&name)) {
            return;
        }
        match result {
            Ok(()) => {
                self.profile_name.update(cx, |state, cx| state.set_value("", window, cx));
                self.say("Profile created and switched on.", false, true, cx);
            }
            Err(e) => self.say(e, true, false, cx),
        }
    }

    pub fn set_mode(&mut self, mode: Mode, cx: &mut Context<Self>) {
        self.change(cx, |c| c.profile_mut().mode = mode);
        self.rule_tests.clear();
    }

    pub fn export(&mut self, cx: &mut Context<Self>) {
        let folder = std::env::var_os("USERPROFILE").map(std::path::PathBuf::from).unwrap_or_default();
        let answer = cx.prompt_for_new_path(&folder, Some("waypoint-rules.json"));
        let config = self.config.clone();
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(path))) = answer.await else { return };
            let result = save_json(&path, &config);
            let _ = this.update(cx, |this, cx| match result {
                Ok(()) => this.say("Rules exported.", false, false, cx),
                Err(e) => this.say(format!("Couldn't export: {e}"), true, false, cx),
            });
        })
        .detach();
    }

    pub fn import(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions { files: true, directories: false, multiple: false, prompt: Some("Import".into()) });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = answer.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            let small = path.metadata().is_ok_and(|m| m.len() <= 1_000_000);
            let text = if small { std::fs::read_to_string(path).map_err(|e| format!("Couldn't read the file: {e}")) } else { Err("That file is too large to be a Waypoint export.".into()) };
            let _ = this.update(cx, |this, cx| {
                let mut result = Err(String::new());
                match text {
                    Ok(text) => {
                        // Tried on a copy first, so a bad file changes nothing and adds no undo step.
                        if let Err(e) = this.config.clone().import(&text) {
                            return this.say(e, true, false, cx);
                        }
                        if !this.change(cx, |c| result = c.import(&text)) {
                            return;
                        }
                    }
                    Err(e) => return this.say(e, true, false, cx),
                }
                match result {
                    Ok(0) => this.say("Rules imported.", false, true, cx),
                    Ok(n) => this.say(format!("Rules imported. {n} invalid ones were left out."), false, true, cx),
                    Err(e) => this.say(e, true, false, cx),
                }
            });
        })
        .detach();
    }

    pub fn check_update(&mut self, force: bool, cx: &mut Context<Self>) {
        Self::in_background(cx, move || updater().check(force), move |this, v, _| {
            this.update = (v["available"] == true && v["can_install"] == true).then(|| v["latest"].as_str().unwrap_or_default().to_string());
            this.update_text = match (&this.update, v["error"].as_str()) {
                (Some(latest), _) => format!("Version {latest} is ready."),
                (None, Some(e)) if force => e.to_string(),
                (None, None) if force && v["available"] == true => "A newer version is on GitHub.".into(),
                (None, None) if force => "You have the newest version.".into(),
                _ => String::new(),
            };
        });
    }

    pub fn install_update(&mut self, cx: &mut Context<Self>) {
        self.update_text = "Downloading…".into();
        cx.notify();
        Self::in_background(cx, || updater().install(&|_| {}), |this, result, _| {
            this.update_text = result.map_or_else(|e| e, |v| format!("Installing {v}…"));
        });
    }

    pub fn set_autostart(&mut self, on: bool, cx: &mut Context<Self>) {
        self.autostart = on;
        cx.notify();
        Self::in_background(cx, move || system::set_autostart(on), |this, result, cx| {
            if let Err(e) = result {
                this.say(e, true, false, cx);
            }
            this.load_slow(cx);
        });
    }

    pub fn start_agent(&mut self, cx: &mut Context<Self>) {
        if let Err(e) = system::start_self("--agent") {
            self.say(e.to_string(), true, false, cx);
        }
    }

    pub fn use_exit_node(&mut self, address: String, cx: &mut Context<Self>) {
        Self::in_background(cx, move || system::use_exit_node(&address), |this, result, cx| {
            if let Err(e) = result {
                this.say(e, true, false, cx);
            }
            system::signal("Reload");
            this.load_slow(cx);
        });
    }

    pub fn show(&mut self, page: Page, cx: &mut Context<Self>) {
        self.page = page;
        cx.notify();
    }
}

impl Render for App {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.root(cx)
            .track_focus(&self.focus)
            .key_context("Waypoint")
            .on_action(cx.listener(|this, _: &ShowHome, _, cx| this.show(Page::Home, cx)))
            .on_action(cx.listener(|this, _: &ShowRules, _, cx| this.show(Page::Rules, cx)))
            .on_action(cx.listener(|this, _: &ShowTest, _, cx| this.show(Page::Test, cx)))
            .on_action(cx.listener(|this, _: &ShowSettings, _, cx| this.show(Page::Settings, cx)))
            .on_action(cx.listener(|this, _: &Undo, _, cx| this.undo(cx)))
    }
}

pub fn run() {
    gpui_kit::application().with_assets(widgets::Icons).run(|cx| {
        gpui_kit::init(cx);
        Theme::change(ThemeMode::Dark, None, cx);
        let theme: ThemeConfig = serde_json::from_str(include_str!("../../assets/theme.json")).expect("bundled theme");
        Theme::update(cx, |t| t.apply_config(&Rc::new(theme)));
        cx.set_reduce_motion(!system::animations_wanted());
        cx.bind_keys([
            KeyBinding::new("ctrl-1", ShowHome, None),
            KeyBinding::new("ctrl-2", ShowRules, None),
            KeyBinding::new("ctrl-3", ShowTest, None),
            KeyBinding::new("ctrl-4", ShowSettings, None),
            KeyBinding::new("ctrl-z", Undo, Some("Waypoint")),
        ]);
        let mut options = TitleBar::window_options();
        if let Some(titlebar) = &mut options.titlebar {
            titlebar.title = Some("Waypoint".into()); // also how a second launch finds this window
        }
        options.window_bounds = Some(WindowBounds::centered(None, size(px(1040.), px(760.)), cx));
        options.window_min_size = Some(size(px(800.), px(560.)));
        gpui_kit::open_window(options, cx, |window, cx| cx.new(|cx| App::new(window, cx))).expect("open the window");
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::{describe, ThemeConfig};

    #[test]
    fn bundled_theme_parses() {
        serde_json::from_str::<ThemeConfig>(include_str!("../../assets/theme.json")).unwrap();
    }

    #[test]
    fn previews_say_what_will_happen() {
        assert_eq!(describe("*.a.com").unwrap(), "a.com and all its subdomains");
        assert_eq!(describe("1.2.3.0/24").unwrap(), "Address range 1.2.3.0/24");
        assert!(describe("nonsense").is_err());
    }
}
