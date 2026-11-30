//! The window. It only edits the settings file and reads status; it exits completely when closed.
use crate::engine::{self, Status};
use crate::rules::{self, parse_target, save_json, Config, Mode, Target, LEAGUE};
use crate::{net, system};
use gpui_kit::component::{
    button::{Button, ButtonVariants},
    h_flex,
    input::{Input, InputEvent, InputState},
    switch::Switch,
    tab::{Tab, TabBar},
    v_flex, ActiveTheme, Sizable, Theme, ThemeConfig, ThemeMode, TitleBar,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::time::Duration;

actions!(waypoint, [ShowRules, ShowCheck, ShowSettings]);

const REPO: &str = "JustSad42/waypoint";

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

struct App {
    config: Config,
    broken: Option<String>,
    status: Status,
    running: bool,
    exit: Option<system::ExitNode>,
    autostart: bool,
    tab: usize,
    add: Entity<InputState>,
    check: Entity<InputState>,
    message: Option<String>,
    checked: Vec<String>,
    update: Option<String>,
    update_text: String,
    focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

/// Where each address of `input` goes right now, according to Windows itself.
fn check_route(input: &str, config: &Config, exit_name: &str) -> Vec<String> {
    let (host, ips): (Option<String>, Vec<Ipv4Addr>) = match parse_target(input) {
        Ok(Target::Net(p)) => (None, vec![p.ip()]),
        Ok(Target::Domain(d)) => match engine::resolve(&d) {
            Ok(ips) => (Some(d), ips),
            Err(e) => return vec![e],
        },
        Ok(Target::League) => return vec!["Enter a link, domain or IP address.".into()],
        Err(e) => return vec![e],
    };
    let riot = engine::riot_saved();
    ips.into_iter()
        .take(8)
        .map(|ip| {
            let way = match net::adapter_for(ip) {
                Ok(luid) if net::is_tailscale(luid) => format!("through {exit_name}"),
                Ok(luid) => format!("direct ({})", net::adapter_name(luid)),
                Err(e) => format!("nowhere: {e}"),
            };
            let rule = config.list().iter().filter(|r| r.on).find(|r| match parse_target(&r.target) {
                Ok(Target::Net(p)) => p.contains(ip.into()),
                Ok(Target::Domain(d)) => host.as_deref().is_some_and(|h| h.trim_start_matches("www.") == d.trim_start_matches("www.")),
                Ok(Target::League) => riot.iter().any(|p| p.contains(ip.into())),
                Err(_) => false,
            });
            let why = match rule {
                Some(r) if r.target == LEAGUE => "League of Legends rule".to_string(),
                Some(r) => format!("rule \"{}\"", r.target),
                None => "no rule, so the mode decides".to_string(),
            };
            format!("{ip} goes {way}  ·  {why}")
        })
        .collect()
}

impl App {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let add = cx.new(|cx| InputState::new(window, cx).placeholder("Paste links, domains or IP addresses"));
        let check = cx.new(|cx| InputState::new(window, cx).placeholder("example.com or 1.2.3.4"));
        let subscriptions = vec![
            cx.subscribe_in(&add, window, |this, _, event, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.add_rules(window, cx);
                }
            }),
            cx.subscribe_in(&check, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.run_check(cx);
                }
            }),
        ];
        add.update(cx, |state, cx| state.focus(window, cx));
        let mut app = App {
            config: Config::default(),
            broken: None,
            status: Status::default(),
            running: true,
            exit: None,
            autostart: false,
            tab: 0,
            add,
            check,
            message: None,
            checked: vec![],
            update: None,
            update_text: String::new(),
            focus: cx.focus_handle(),
            _subscriptions: subscriptions,
        };
        app.refresh();
        app.load_slow(cx);
        app.check_update(false, cx);
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_secs(2)).await;
            let alive = this.update(cx, |this, cx| {
                if this.refresh() {
                    cx.notify();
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
        let (config, broken) = match Config::load(&system::data_dir().join("config.json")) {
            Ok(c) => (c, None),
            Err(e) => (Config::default(), Some(e)),
        };
        let status = std::fs::read(system::data_dir().join("status.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let running = system::is_claimed(system::AGENT);
        let changed = config != self.config || broken != self.broken || status != self.status || running != self.running;
        (self.config, self.broken, self.status, self.running) = (config, broken, status, running);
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

    fn change(&mut self, cx: &mut Context<Self>, edit: impl FnOnce(&mut Config)) {
        self.refresh();
        if self.broken.is_none() {
            edit(&mut self.config);
            match save_json(&system::data_dir().join("config.json"), &self.config) {
                Ok(()) => system::signal("Reload"),
                Err(e) => self.message = Some(format!("Couldn't save: {e}")),
            }
        }
        cx.notify();
    }

    fn add_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.add.read(cx).value().to_string();
        let mut outcome = (0, vec![]);
        self.change(cx, |c| outcome = c.add(&text));
        let (added, errors) = outcome;
        if errors.is_empty() && added > 0 {
            self.add.update(cx, |state, cx| state.set_value("", window, cx));
            self.message = Some("Added. Reload the page or restart the program that had trouble.".into());
        } else if !errors.is_empty() {
            self.message = Some(errors.join(" "));
        }
    }

    fn run_check(&mut self, cx: &mut Context<Self>) {
        let (input, config, name) = (self.check.read(cx).value().to_string(), self.config.clone(), self.exit_name());
        self.checked = vec!["Checking…".into()];
        cx.notify();
        Self::in_background(cx, move || check_route(&input, &config, &name), |this, rows, _| this.checked = rows);
    }

    fn check_update(&mut self, force: bool, cx: &mut Context<Self>) {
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

    fn exit_name(&self) -> String {
        self.exit.as_ref().map_or_else(|| "the exit node".into(), |e| e.name.clone())
    }

    /// One sentence saying what is happening, and whether it is good.
    fn headline(&self, cx: &App_) -> (Hsla, String) {
        let t = cx.theme();
        let name = self.exit_name();
        let count = self.config.list().iter().filter(|r| r.on).count();
        let things = if count == 1 { "1 rule".to_string() } else { format!("{count} rules") };
        if let Some(e) = &self.broken {
            (t.danger, e.clone())
        } else if !self.running {
            (t.danger, "Waypoint's background process isn't running.".into())
        } else if !self.config.on {
            (t.muted_foreground, "Waypoint is off. Tailscale behaves as usual.".into())
        } else if let Some(e) = &self.status.error {
            (t.danger, format!("Something went wrong: {e}"))
        } else if !self.status.exit_active {
            (t.warning, "No exit node is selected in Tailscale, so everything connects directly.".into())
        } else {
            let text = match self.config.mode {
                Mode::ViaExit if count == 0 => format!("Everything goes through {name}."),
                Mode::ViaExit => format!("Everything goes through {name}, except {things}."),
                Mode::Direct if count == 0 => "Everything connects directly.".into(),
                Mode::Direct => format!("Everything connects directly, except {things} through {name}."),
            };
            (t.success, text)
        }
    }
}

/// GPUI's application context, renamed because this module's view is called `App`.
type App_ = gpui_kit::App;

fn card(cx: &App_) -> Div {
    v_flex().gap_3().p_4().rounded(cx.theme().radius_lg).bg(cx.theme().muted).border_1().border_color(cx.theme().border)
}

fn muted(text: impl Into<SharedString>, cx: &App_) -> Div {
    div().text_sm().text_color(cx.theme().muted_foreground).child(text.into())
}

impl App {
    fn status_card(&self, cx: &mut Context<Self>) -> Div {
        let (color, text) = self.headline(cx);
        let offer = self.exit.clone().filter(|_| self.running && self.config.on && !self.status.exit_active);
        card(cx)
            .child(
                h_flex()
                    .gap_3()
                    .child(div().size_3().flex_shrink_0().rounded_full().bg(color))
                    .child(div().flex_1().text_lg().child(text))
                    .child(Switch::new("on").large().accessibility_label("Waypoint on").checked(self.config.on).on_change(cx.listener(|this, on: &bool, _, cx| {
                        let on = *on;
                        this.change(cx, |c| c.on = on);
                    }))),
            )
            .when(!self.running, |d| {
                d.child(Button::new("start").primary().large().label("Start it").on_click(cx.listener(|this, _, _, cx| {
                    if let Err(e) = system::start_self("--agent") {
                        this.message = Some(e.to_string());
                    }
                    cx.notify();
                })))
            })
            .when_some(offer, |d, node| {
                d.child(Button::new("use-exit").primary().large().label(format!("Use {} as exit node", node.name)).on_click(cx.listener(move |_, _, _, cx| {
                    let address = node.address.clone();
                    Self::in_background(cx, move || system::use_exit_node(&address), |this, result, cx| {
                        this.message = result.err();
                        system::signal("Reload");
                        this.load_slow(cx);
                    });
                })))
            })
    }

    fn mode_picker(&self, cx: &mut Context<Self>) -> Div {
        let name = self.exit_name();
        let choice = |id: &'static str, mode: Mode, label: String, cx: &mut Context<Self>| {
            let selected = self.config.mode == mode;
            Button::new(id)
                .large()
                .flex_1()
                .label(label)
                .toggled(selected)
                .map(|b| if selected { b.primary() } else { b.outline() })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.message = None;
                    this.change(cx, |c| c.mode = mode);
                }))
        };
        h_flex()
            .gap_2()
            .child(choice("mode-exit", Mode::ViaExit, format!("All via {name}, except…"), cx))
            .child(choice("mode-direct", Mode::Direct, "All direct, except…".into(), cx))
    }

    fn rule_row(&self, index: usize, target: String, on: bool, cx: &mut Context<Self>) -> Div {
        let league = target == LEAGUE;
        let title = if league { "League of Legends".to_string() } else { target.clone() };
        let state = self.status.rules.get(&target);
        let (detail, bad) = match state {
            _ if !on => (if league { "Game servers (Riot's network)".to_string() } else { "Off".into() }, false),
            Some(s) if s.error.is_some() => (s.error.clone().unwrap_or_default(), true),
            Some(s) => (format!("{} address range{}", s.addresses, if s.addresses == 1 { "" } else { "s" }), false),
            None if self.config.on => ("Looking up…".into(), false),
            None => ("Waypoint is off".into(), false),
        };
        let toggle = target.clone();
        h_flex()
            .gap_3()
            .py_2()
            .child(Switch::new(("rule", index)).large().accessibility_label(format!("Rule {title}")).checked(on).on_change(cx.listener(move |this, value: &bool, _, cx| {
                let (value, target) = (*value, toggle.clone());
                this.change(cx, |c| match c.list_mut().iter_mut().find(|r| r.target == target) {
                    Some(r) => r.on = value,
                    None => c.list_mut().insert(0, rules::Rule { target, on: value }),
                });
            })))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(div().truncate().child(title.clone()))
                    .child(muted(detail, cx).when(bad, |d| d.text_color(cx.theme().warning))),
            )
            .when(!league, |d| {
                d.child(Button::new(("remove", index)).ghost().label("Remove").accessibility_label(format!("Remove {title}")).on_click(cx.listener(move |this, _, _, cx| {
                    let target = target.clone();
                    this.change(cx, |c| c.list_mut().retain(|r| r.target != target));
                })))
            })
    }

    fn rules_tab(&self, cx: &mut Context<Self>) -> Div {
        let name = self.exit_name();
        let (title, hint) = match self.config.mode {
            Mode::ViaExit => ("Site not working? Send it directly".to_string(), "Images missing? Right-click one, copy its address and paste it here too.".to_string()),
            Mode::Direct => (format!("Send these through {name}"), "Only what you list here uses the exit node.".to_string()),
        };
        let league = self.config.list().iter().find(|r| r.target == LEAGUE).is_some_and(|r| r.on);
        let others: Vec<_> = self.config.list().iter().filter(|r| r.target != LEAGUE).cloned().collect();
        let empty = others.is_empty();
        let rows: Vec<_> = others.into_iter().enumerate().map(|(i, r)| self.rule_row(i + 1, r.target, r.on, cx)).collect();
        v_flex()
            .gap_3()
            .child(
                card(cx)
                    .child(div().text_lg().child(title))
                    .child(muted(hint, cx))
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(&self.add).large()))
                            .child(Button::new("add").primary().large().label("Add").on_click(cx.listener(|this, _, window, cx| this.add_rules(window, cx)))),
                    )
                    .when_some(self.message.clone(), |d, m| d.child(div().text_sm().child(m))),
            )
            .child(
                card(cx)
                    .gap_1()
                    .child(self.rule_row(0, LEAGUE.into(), league, cx))
                    .children(rows)
                    .when(empty, |d| d.child(muted("Your own rules will appear here.", cx))),
            )
    }

    fn check_tab(&self, cx: &mut Context<Self>) -> Div {
        card(cx)
            .child(div().text_lg().child("Which way does it go?"))
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(Input::new(&self.check).large()))
                    .child(Button::new("check").primary().large().label("Check").on_click(cx.listener(|this, _, _, cx| this.run_check(cx)))),
            )
            .children(self.checked.iter().map(|row| div().text_sm().child(row.clone())))
    }

    fn settings_tab(&self, cx: &mut Context<Self>) -> Div {
        let version = format!("Version {}", env!("CARGO_PKG_VERSION"));
        card(cx)
            .child(Switch::new("autostart").large().label("Start with Windows").checked(self.autostart).on_change(cx.listener(|this, on: &bool, _, cx| {
                let on = *on;
                this.autostart = on;
                cx.notify();
                Self::in_background(cx, move || system::set_autostart(on), |this, result, cx| {
                    this.message = result.err();
                    this.update_text = this.message.clone().unwrap_or_default();
                    this.load_slow(cx);
                });
            })))
            .child(Switch::new("tray").large().label("Show the tray icon").checked(self.config.tray).on_change(cx.listener(|this, on: &bool, _, cx| {
                let on = *on;
                this.change(cx, |c| c.tray = on);
            })))
            .child(muted("With the icon hidden, Waypoint keeps working. Open it again from the Start menu.", cx))
            .child(
                h_flex()
                    .gap_3()
                    .child(div().flex_1().child(version))
                    .map(|row| match self.update.clone() {
                        Some(latest) => row.child(Button::new("install").primary().label(format!("Update to {latest}")).on_click(cx.listener(|this, _, _, cx| {
                            this.update_text = "Downloading…".into();
                            cx.notify();
                            Self::in_background(cx, || updater().install(&|_| {}), |this, result, _| {
                                this.update_text = result.map_or_else(|e| e, |v| format!("Installing {v}…"));
                            });
                        }))),
                        None => row.child(Button::new("update").outline().label("Check for updates").on_click(cx.listener(|this, _, _, cx| this.check_update(true, cx)))),
                    }),
            )
            .when(!self.update_text.is_empty(), |d| d.child(muted(self.update_text.clone(), cx)))
            .child(Button::new("quit").outline().label("Quit Waypoint (removes its routes)").on_click(|_, _, cx| {
                system::signal("Quit");
                cx.quit();
            }))
            .child(muted("Keyboard: Tab moves, Space or Enter presses, Ctrl+1, 2, 3 switch pages.", cx))
    }
}

impl Render for App {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let page = match self.tab {
            0 => self.rules_tab(cx),
            1 => self.check_tab(cx),
            _ => self.settings_tab(cx),
        };
        v_flex()
            .size_full()
            .key_context("Waypoint")
            .track_focus(&self.focus)
            .on_action(cx.listener(|this, _: &ShowRules, _, cx| this.show(0, cx)))
            .on_action(cx.listener(|this, _: &ShowCheck, _, cx| this.show(1, cx)))
            .on_action(cx.listener(|this, _: &ShowSettings, _, cx| this.show(2, cx)))
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(TitleBar::new().child("Waypoint"))
            .child(
                div().id("body").flex_1().min_h_0().overflow_y_scroll().child(
                    v_flex()
                        .gap_4()
                        .p_5()
                        .child(self.status_card(cx))
                        .child(self.mode_picker(cx))
                        .child(
                            TabBar::new("pages")
                                .segmented()
                                .selected_index(self.tab)
                                .on_click(cx.listener(|this, index: &usize, _, cx| this.show(*index, cx)))
                                .children(["Rules", "Check a route", "Settings"].map(|l| Tab::new().label(l))),
                        )
                        .child(page),
                ),
            )
    }
}

impl App {
    fn show(&mut self, tab: usize, cx: &mut Context<Self>) {
        self.tab = tab;
        cx.notify();
    }
}

pub fn run() {
    gpui_kit::application().with_assets(gpui_kit::assets::Assets).run(|cx| {
        gpui_kit::init(cx);
        Theme::change(ThemeMode::Dark, None, cx);
        let theme: ThemeConfig = serde_json::from_str(include_str!("../assets/theme.json")).expect("bundled theme");
        Theme::update(cx, |t| t.apply_config(&Rc::new(theme)));
        cx.bind_keys([
            KeyBinding::new("ctrl-1", ShowRules, None),
            KeyBinding::new("ctrl-2", ShowCheck, None),
            KeyBinding::new("ctrl-3", ShowSettings, None),
        ]);
        let mut options = TitleBar::window_options();
        if let Some(titlebar) = &mut options.titlebar {
            titlebar.title = Some("Waypoint".into()); // also how a second launch finds this window
        }
        options.window_bounds = Some(WindowBounds::centered(None, size(px(720.), px(780.)), cx));
        options.window_min_size = Some(size(px(560.), px(520.)));
        gpui_kit::open_window(options, cx, |window, cx| cx.new(|cx| App::new(window, cx))).expect("open the window");
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn bundled_theme_parses() {
        serde_json::from_str::<gpui_kit::component::ThemeConfig>(include_str!("../assets/theme.json")).unwrap();
    }
}
