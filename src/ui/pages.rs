//! The sidebar and the four pages.
use super::widgets::*;
use super::{App, Job, Page};
use crate::probe::Comparison;
use crate::rules::{self, parse_target, Mode, Rule, Target, LEAGUE, PRESETS};
use crate::{engine, system};
use gpui_kit::assets::IconName as Ico;
use gpui_kit::component::{
    button::{Button, ButtonRounded, ButtonVariants},
    h_flex,
    input::Input,
    spinner::Spinner,
    switch::Switch,
    v_flex, ActiveTheme, Disableable, Selectable, Sizable, TitleBar,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::{App as Cx, *};

const PAGES: [(Page, &str, &str, Ico); 6] = [
    (Page::Home, "nav-home", "Home", Ico::House),
    (Page::Rules, "nav-rules", "Rules", Ico::Route),
    (Page::Programs, "nav-programs", "Programs", Ico::AppWindow),
    (Page::Activity, "nav-activity", "Activity", Ico::Activity),
    (Page::Test, "nav-test", "Test", Ico::Gauge),
    (Page::Settings, "nav-settings", "Settings", Ico::Settings),
];

pub(super) fn minutes_left(until: u64) -> u64 {
    until.saturating_sub(engine::now()).div_ceil(60)
}

impl App {
    pub(super) fn root(&mut self, cx: &mut Context<Self>) -> Div {
        let (page, id) = match self.page {
            Page::Home => (self.home(cx), "page-home"),
            Page::Rules => (self.rules(cx), "page-rules"),
            Page::Programs => (self.programs(cx), "page-programs"),
            Page::Activity => (self.activity(cx), "page-activity"),
            Page::Test => (self.testing(cx), "page-test"),
            Page::Settings => (self.settings(cx), "page-settings"),
        };
        let t = cx.theme();
        v_flex()
            .size_full()
            .bg(t.background)
            .text_color(t.foreground)
            .child(TitleBar::new().child(h_flex().gap_2().child(icon(Ico::Waypoints).size_4().text_color(t.primary)).child("Waypoint")))
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .items_stretch()
                    .child(self.sidebar(cx))
                    .child(
                        div()
                            .relative()
                            .flex_1()
                            .min_w_0()
                            .child(div().id("body").size_full().overflow_y_scroll().child(div().flex().justify_center().child(div().w_full().max_w(px(780.)).p_6().child(appear(id, page)))))
                            .children(self.toast_bar(cx)),
                    ),
            )
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let (accent, border) = (t.primary, t.border);
        let (color, state) = self.state_line(cx);
        let nav = PAGES.map(|(page, id, label, glyph)| {
            let here = self.page == page;
            Button::new(id)
                .large()
                .w_full()
                .selected(here)
                .map(|b| if here { b.text_color(accent).bg(accent.opacity(0.14)) } else { b.ghost() })
                .child(h_flex().w_full().gap_3().child(icon(glyph).size_5()).child(label))
                .accessibility_label(label)
                .on_click(cx.listener(move |this, _, _, cx| this.show(page, cx)))
        });
        let profiles: Vec<_> = self
            .config
            .profiles
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let here = i == self.config.active;
                Button::new(("side-profile", i))
                    .w_full()
                    .selected(here)
                    .map(|b| if here { b.outline().text_color(accent) } else { b.ghost() })
                    .child(h_flex().w_full().gap_3().child(icon(if here { Ico::Check } else { Ico::Layers }).size_4()).child(div().min_w_0().truncate().line_height(relative(1.5)).child(p.name.clone())))
                    .accessibility_label(format!("Switch to profile {}", p.name))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.change(cx, |c| c.active = i);
                        this.rule_tests.clear();
                    }))
            })
            .collect();
        v_flex()
            .w(px(216.))
            .flex_shrink_0()
            .p_3()
            .gap_1()
            .border_r_1()
            .border_color(border)
            .children(nav)
            .child(div().id("side-profiles").flex_1().min_h_0().overflow_y_scroll().child(v_flex().gap_1().pt_4().child(muted("Profile", cx).px_2()).children(profiles)))
            .child(h_flex().gap_2().px_2().py_2().child(div().size_2().flex_shrink_0().rounded_full().bg(color)).child(muted(state, cx)))
    }

    /// A word or two on what is going on.
    fn state_line(&self, cx: &Cx) -> (Hsla, &'static str) {
        let t = cx.theme();
        if self.broken.is_some() || !self.running || self.status.error.is_some() {
            (t.danger, "Needs attention")
        } else if !self.config.on {
            (t.muted_foreground, "Off")
        } else if self.config.paused(engine::now()) {
            (t.warning, "Paused")
        } else if !self.status.exit_active {
            (t.warning, "No exit node")
        } else if self.status.exit_online == Some(false) {
            (t.danger, "Exit node offline")
        } else {
            (t.success, "Routing")
        }
    }

    fn toast_bar(&self, cx: &mut Context<Self>) -> Option<impl IntoElement> {
        let toast = self.toast.as_ref()?;
        let t = cx.theme();
        let color = if toast.bad { t.warning } else { t.success };
        let bar = h_flex()
            .gap_3()
            .px_4()
            .py_3()
            .max_w(px(640.))
            .rounded(px(14.))
            .bg(t.secondary)
            .border_1()
            .border_color(color.opacity(0.6))
            .shadow_lg()
            .child(icon(if toast.bad { Ico::TriangleAlert } else { Ico::CircleCheck }).size_5().text_color(color))
            .child(div().flex_1().min_w_0().text_sm().child(toast.text.clone()))
            .when(toast.undo && self.can_undo(), |d| {
                d.child(Button::new("toast-undo").small().outline().icon(icon(Ico::Undo2)).label("Undo").on_click(cx.listener(|this, _, _, cx| this.undo(cx))))
            })
            .child(Button::new("toast-close").small().ghost().icon(icon(Ico::X)).accessibility_label("Close message").on_click(cx.listener(|this, _, _, cx| {
                this.toast = None;
                cx.notify();
            })));
        Some(div().absolute().bottom_4().left_0().right_0().flex().justify_center().px_4().child(appear(("toast", toast.id()), div().child(bar))))
    }

    // ---- Home

    fn headline(&self) -> (String, String) {
        let name = self.exit_name();
        let count = self.config.profile().list().iter().filter(|r| r.active(engine::now(), self.status.game)).count();
        let things = if count == 1 { "1 rule".to_string() } else { format!("{count} rules") };
        if !self.running {
            ("Not running".into(), "Waypoint's background process isn't running.".into())
        } else if !self.config.on {
            ("Off".into(), "Tailscale behaves as usual.".into())
        } else if self.config.paused(engine::now()) {
            ("Paused".into(), format!("Back in {} min. Until then Tailscale behaves as usual.", minutes_left(self.config.paused_until)))
        } else if !self.status.exit_active {
            ("No exit node".into(), "Nothing is selected in Tailscale, so everything connects directly.".into())
        } else {
            match self.config.profile().mode {
                Mode::ViaExit if count == 0 => (format!("All via {name}"), "No exceptions are on.".into()),
                Mode::ViaExit => (format!("All via {name}"), format!("{things} connect directly instead.")),
                Mode::Direct if count == 0 => ("All direct".into(), format!("Nothing goes through {name}.")),
                Mode::Direct => ("All direct".into(), format!("{things} go through {name}.")),
            }
        }
    }

    fn home(&self, cx: &mut Context<Self>) -> Div {
        let (title, detail) = self.headline();
        let t = cx.theme();
        let (accent, base, danger, warning) = (t.primary, t.muted, t.danger, t.warning);
        let now = engine::now();
        let live = self.running && self.config.running(now);
        let glow = if live { accent } else { t.muted_foreground };

        let power = Button::new("power")
            .rounded(ButtonRounded::Size(px(48.)))
            .size(px(96.))
            .flex_shrink_0()
            .map(|b| if self.config.on { b.primary() } else { b.outline() })
            .child(icon(Ico::Power).size(px(40.)))
            .accessibility_label(if self.config.on { "Turn Waypoint off" } else { "Turn Waypoint on" })
            .on_click(cx.listener(|this, _, _, cx| {
                this.change(cx, |c| (c.on, c.paused_until) = (!c.on, 0));
            }));
        let pause = |id: &'static str, label: &'static str, minutes: u64, cx: &mut Context<Self>| {
            Button::new(id).small().outline().icon(icon(Ico::Pause)).label(label).on_click(cx.listener(move |this, _, _, cx| {
                this.change(cx, |c| c.paused_until = engine::now() + minutes * 60);
            }))
        };
        let pauses = h_flex().gap_2().flex_wrap().map(|row| {
            if !self.config.on {
                row
            } else if self.config.paused(now) {
                row.child(Button::new("resume").small().primary().icon(icon(Ico::Play)).label("Resume").on_click(cx.listener(|this, _, _, cx| {
                    this.change(cx, |c| c.paused_until = 0);
                })))
            } else {
                row.child(pause("pause15", "Pause 15 min", 15, cx)).child(pause("pause60", "Pause 1 hour", 60, cx))
            }
        });
        let hero = h_flex()
            .gap_5()
            .p_6()
            .rounded(px(20.))
            .border_1()
            .border_color(glow.opacity(0.45))
            .bg(linear_gradient(135., linear_color_stop(glow.opacity(0.20), 0.), linear_color_stop(base, 0.75)))
            .child(power)
            .child(v_flex().flex_1().min_w_0().gap_2().child(div().text_2xl().font_weight(FontWeight::BOLD).child(title)).child(muted(detail, cx)).child(pauses));

        let name = self.exit_name();
        let mode = |id: &'static str, mode: Mode, glyph: Ico, title: String, sub: &'static str, color: Hsla, cx: &mut Context<Self>| {
            let here = self.config.profile().mode == mode;
            Button::new(id)
                .outline()
                .selected(here)
                .toggled(here)
                .flex_1()
                .h(px(92.))
                .rounded(ButtonRounded::Size(px(16.)))
                .when(here, |b| b.border_color(color).bg(color.opacity(0.12)))
                .accessibility_label(format!("{title}. {sub}"))
                .child(
                    h_flex()
                        .w_full()
                        .gap_3()
                        .child(tile(glyph, color))
                        .child(v_flex().flex_1().min_w_0().items_start().child(div().font_weight(FontWeight::SEMIBOLD).truncate().child(title)).child(muted(sub, cx)))
                        .when(here, |d| d.child(icon(Ico::CircleCheck).size_5().text_color(color))),
                )
                .on_click(cx.listener(move |this, _, _, cx| this.set_mode(mode, cx)))
        };
        let modes = h_flex()
            .gap_3()
            .child(mode("mode-exit", Mode::ViaExit, Ico::ShieldCheck, format!("All via {name}"), "except my list", violet(), cx))
            .child(mode("mode-direct", Mode::Direct, Ico::Zap, "All direct".into(), "except my list", accent, cx));

        let stat = |id: &'static str, glyph: Ico, label: &'static str, value: String, color: Hsla, cx: &Cx| {
            hover_card(id, cx).flex_1().min_w_0().gap_2().child(tile(glyph, color)).child(muted(label, cx)).child(div().font_weight(FontWeight::SEMIBOLD).truncate().child(value))
        };
        let on_rules = self.config.profile().list().iter().filter(|r| r.active(now, self.status.game)).count() + self.status.apps_routed;
        let (node, node_color) = match (self.status.exit_active, self.status.exit_online) {
            (false, _) => ("Not selected".to_string(), warning),
            (true, Some(false)) => ("Not answering".into(), danger),
            (true, Some(true)) => ("Online".into(), violet()),
            (true, None) => ("Selected".into(), violet()),
        };
        let stats = h_flex()
            .gap_3()
            .items_stretch()
            .child(stat("stat-rules", Ico::Route, "Rules on", on_rules.to_string(), accent, cx))
            .child(stat("stat-routes", Ico::Split, "Routes added", self.status.routes.to_string(), accent, cx))
            .child(stat("stat-exit", Ico::Server, "Exit node", node, node_color, cx))
            .child(stat("stat-game", Ico::Gamepad2, "League", if self.status.game { "Running".into() } else { "Not running".into() }, if self.status.game { accent } else { cx.theme().muted_foreground }, cx));

        // Anything that wants the user's attention, with the button that fixes it when there is one.
        let mut alerts: Vec<(Hsla, String, Option<Button>)> = vec![];
        if let Some(e) = &self.broken {
            alerts.push((danger, e.clone(), None));
        }
        if !self.running {
            let start = Button::new("start").primary().label("Start it").on_click(cx.listener(|this, _, _, cx| this.start_agent(cx)));
            alerts.push((danger, "The background process isn't running.".into(), Some(start)));
        }
        if let Some(node) = self.exit.clone().filter(|_| self.running && self.config.on && !self.status.exit_active) {
            let address = node.address.clone();
            let button = Button::new("use-exit").primary().label(format!("Use {}", node.name)).on_click(cx.listener(move |this, _, _, cx| this.use_exit_node(address.clone(), cx)));
            alerts.push((warning, "Tailscale has no exit node selected.".into(), Some(button)));
        }
        if self.status.exit_online == Some(false) {
            alerts.push((danger, "The exit node isn't answering. Pause Waypoint or pick another exit node in Tailscale.".into(), None));
        }
        alerts.extend(self.status.error.iter().chain(&self.status.dns_error).chain(&self.status.apps_error).map(|e| (danger, e.clone(), None)));
        if self.status.exit_slow {
            alerts.push((warning, "The exit node is much slower than usual right now.".into(), None));
        }
        alerts.extend(self.status.warnings.iter().map(|w| (warning, w.clone(), None)));
        let alerts: Vec<_> = alerts
            .into_iter()
            .map(|(color, text, button)| {
                h_flex()
                    .gap_3()
                    .p_3()
                    .rounded(px(14.))
                    .bg(color.opacity(0.10))
                    .border_1()
                    .border_color(color.opacity(0.45))
                    .child(icon(Ico::TriangleAlert).size_5().text_color(color))
                    .child(div().flex_1().min_w_0().text_sm().child(text))
                    .children(button)
            })
            .collect();

        v_flex().gap_4().child(hero).children(alerts).child(modes).child(stats).child(h_flex().gap_3().items_stretch().child(self.latency_card(cx)).child(self.usage_card(cx)))
    }

    // ---- Rules

    fn rules(&self, cx: &mut Context<Self>) -> Div {
        let name = self.exit_name();
        let direct = self.config.profile().mode == Mode::ViaExit;
        let (title, sub) = if direct {
            ("Send directly".to_string(), format!("These skip {name} and use your normal connection."))
        } else {
            (format!("Send through {name}"), "Everything else uses your normal connection.".to_string())
        };
        let color = if direct { cx.theme().primary } else { violet() };
        let (ok, bad) = (color, cx.theme().warning);
        let chips = self.preview.iter().map(|p| match p {
            Ok(text) => badge(text.clone(), ok),
            Err(text) => badge(text.clone(), bad),
        });
        let add = card(cx)
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.add).large()))
                    .child(Button::new("add").primary().large().icon(icon(Ico::Plus)).label("Add").on_click(cx.listener(|this, _, window, cx| this.add_typed(0, window, cx))))
                    .child(Button::new("add-hour").outline().large().icon(icon(Ico::Timer)).label("1 hour").accessibility_label("Add for 1 hour").on_click(cx.listener(|this, _, window, cx| this.add_typed(60, window, cx)))),
            )
            .map(|d| {
                if self.preview.is_empty() {
                    d.child(muted("Images missing on a site? Right-click one, copy its address and paste it here.", cx))
                } else {
                    d.child(h_flex().gap_2().flex_wrap().children(chips))
                }
            });

        let league = self.config.profile().list().iter().find(|r| r.target == LEAGUE).cloned().unwrap_or_else(|| Rule::new(LEAGUE, false));
        let others: Vec<_> = self.config.profile().list().iter().filter(|r| r.target != LEAGUE).cloned().collect();
        let empty = others.is_empty();
        let presets: Vec<_> = PRESETS
            .iter()
            .enumerate()
            .filter(|(_, p)| p.id != LEAGUE && !others.iter().any(|r| r.target == p.id))
            .map(|(i, p)| {
                Button::new(("preset", i)).small().outline().icon(icon(Ico::Plus)).label(p.name).accessibility_label(format!("Add {}: {}", p.name, p.covers)).tooltip(p.covers).on_click(cx.listener(move |this, _, _, cx| {
                    this.add_text(p.id, 0, cx);
                }))
            })
            .collect();
        let mut rows = vec![self.rule_row(0, league, cx)];
        rows.extend(others.into_iter().enumerate().map(|(i, r)| self.rule_row(i + 1, r, cx)));

        v_flex()
            .gap_4()
            .child(heading(title, sub, cx))
            .child(add)
            .when(!presets.is_empty(), |d| d.child(h_flex().gap_2().flex_wrap().child(muted("Ready-made:", cx)).children(presets)))
            .children(rows)
            .when(empty, |d| d.child(h_flex().justify_center().py_3().child(muted("Websites and addresses you add appear here.", cx))))
            .child(self.finder(cx))
    }

    fn rule_row(&self, i: usize, rule: Rule, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = cx.theme();
        let (accent, grey, warning, border) = (t.primary, t.muted_foreground, t.warning, t.border);
        let color = if self.config.profile().mode == Mode::ViaExit { accent } else { violet() };
        let target = rule.target.clone();
        let league = target == LEAGUE;
        let preset = rules::preset(&target);
        let parsed = parse_target(&target);
        let (glyph, title) = match &parsed {
            Ok(Target::Preset(p)) => (Ico::Gamepad2, p.name.to_string()),
            Ok(Target::Domain { wildcard: true, .. }) => (Ico::Layers, target.clone()),
            Ok(Target::Domain { .. }) => (Ico::Globe, target.clone()),
            _ => (Ico::Network, target.clone()),
        };
        let state = self.status.rules.get(&target);
        let way = if self.config.profile().mode == Mode::ViaExit { "Direct".to_string() } else { format!("Via {}", self.exit_name()) };
        let (label, tone) = match state {
            _ if !rule.on => ("Off".to_string(), grey),
            _ if rule.until > 0 => (format!("{way} · {} min left", minutes_left(rule.until)), color),
            _ if !self.running || !self.config.running(engine::now()) => ("Waiting".into(), grey),
            Some(s) if s.error.is_some() => ("Problem".into(), warning),
            Some(s) if s.waiting => ("Waits for the game".into(), grey),
            Some(_) if !self.status.exit_active => ("No exit node".into(), grey),
            Some(s) if s.addresses > 0 => (way, color),
            _ => ("Looking up".into(), grey),
        };
        let detail = match state {
            Some(s) if rule.on && s.error.is_some() => s.error.clone().unwrap_or_default(),
            Some(s) if rule.on && s.addresses > 0 => format!("{} address range{}", s.addresses, if s.addresses == 1 { "" } else { "s" }),
            _ if league => "Game servers (Riot's network). Ctrl+F in a game shows your ping.".into(),
            _ if preset.is_some() => preset.map_or("", |p| p.covers).into(),
            _ => match parsed {
                Ok(Target::Domain { wildcard: true, .. }) => "Every subdomain".into(),
                Ok(Target::Domain { .. }) => "Website".into(),
                _ => "Address".into(),
            },
        };
        let toggle = target.clone();
        let switch = Switch::new(("rule-on", i)).large().accessibility_label(format!("Rule {title}")).checked(rule.on).on_change(cx.listener(move |this, on: &bool, _, cx| {
            let on = *on;
            this.set_rule(&toggle, cx, |r| (r.on, r.until) = (on, 0));
        }));
        let (test, timer, remove) = (target.clone(), target.clone(), target.clone());
        let busy = matches!(self.rule_tests.get(&target), Some(Job::Running));
        let buttons = h_flex()
            .gap_1()
            .when(preset.is_none(), |row| {
                row.child(Button::new(("rule-test", i)).small().ghost().icon(icon(Ico::Gauge)).label("Test").accessibility_label(format!("Test {title}")).disabled(busy).on_click(cx.listener(move |this, _, _, cx| this.test_rule(test.clone(), cx))))
            })
            .when(!league, |row| {
                row.child(Button::new(("rule-hour", i)).small().ghost().icon(icon(Ico::Timer)).accessibility_label(format!("Turn {title} on for 1 hour")).tooltip("On for 1 hour").on_click(cx.listener(move |this, _, _, cx| {
                    let until = engine::now() + 3600;
                    this.set_rule(&timer, cx, |r| (r.on, r.until) = (true, until));
                })))
                .child(Button::new(("rule-remove", i)).small().ghost().icon(icon(Ico::Trash)).accessibility_label(format!("Remove {title}")).tooltip("Remove").on_click(cx.listener(move |this, _, _, cx| this.remove_rule(&remove, cx))))
            });
        let main = h_flex()
            .gap_3()
            .child(tile(glyph, if rule.on { color } else { grey }))
            .child(v_flex().flex_1().min_w_0().child(h_flex().gap_2().child(div().min_w_0().truncate().font_weight(FontWeight::SEMIBOLD).child(title.clone())).child(badge(label, tone))).child(muted(detail, cx).truncate()))
            .child(buttons)
            .child(switch);
        let result = self.rule_tests.get(&target).map(|job| self.job_view(job, ("rule-result", i), None, cx));
        let auto = rule.auto;
        hover_card(("rule", i), cx)
            .child(main)
            .when(league && rule.on, |d| {
                d.child(div().pt_2().border_t_1().border_color(border).child(line(
                    "Only while League is running",
                    "Switches on when the League client opens, off when it closes.",
                    Switch::new("league-auto").accessibility_label("Only while League is running").checked(auto).on_change(cx.listener(|this, on: &bool, _, cx| {
                        let on = *on;
                        this.set_rule(LEAGUE, cx, |r| r.auto = on);
                    })),
                    cx,
                )))
            })
            .children(result)
    }

    /// A running, failed or finished test. `offer` adds a button that acts on a clear result.
    fn job_view(&self, job: &Job<Vec<Comparison>>, id: (&'static str, usize), offer: Option<&str>, cx: &mut Context<Self>) -> Div {
        let border = cx.theme().border;
        let name = self.exit_name();
        let body = v_flex().gap_3().pt_3().border_t_1().border_color(border);
        match job {
            Job::Idle => div(),
            Job::Running => body.child(h_flex().gap_3().child(Spinner::new()).child(muted("Trying both ways…", cx))),
            Job::Done(Err(e)) => body.child(div().text_sm().text_color(cx.theme().warning).child(e.clone())),
            Job::Done(Ok(results)) => {
                let rows: Vec<_> = results.iter().map(|c| comparison(c, &name, cx)).collect();
                let verdicts: Vec<_> = results.iter().map(|c| verdict(c, &name)).collect();
                // Offer a rule only when the result says the other way is better than what the mode does.
                let wants = self.config.profile().mode == Mode::ViaExit;
                let offer = offer.filter(|_| results.len() == 1 && winner(&results[0]) == Some(wants)).map(str::to_string);
                let button = offer.map(|input| {
                    let label = if wants { "Always send it directly".to_string() } else { format!("Always send it through {name}") };
                    Button::new("offer").primary().icon(icon(Ico::Plus)).label(label).on_click(cx.listener(move |this, _, _, cx| {
                        this.add_text(&input, 0, cx);
                    }))
                });
                div().child(appear(id, body.children(rows).children(verdicts.into_iter().map(|v| div().text_sm().font_weight(FontWeight::SEMIBOLD).child(v))).children(button)))
            }
        }
    }

    fn finder(&self, cx: &mut Context<Self>) -> Div {
        let busy = matches!(self.scanned, Job::Running);
        let base = card(cx)
            .child(h_flex().gap_3().child(tile(Ico::Images, violet())).child(v_flex().child(section("Find a page's picture servers")).child(muted("Pictures often come from a different server than the page.", cx))))
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.scan).large()))
                    .child(Button::new("scan").primary().large().icon(icon(Ico::ScanSearch)).label("Find").disabled(busy).on_click(cx.listener(|this, _, _, cx| this.run_scan(cx)))),
            );
        match &self.scanned {
            Job::Idle => base,
            Job::Running => base.child(h_flex().gap_3().child(Spinner::new()).child(muted("Reading the page…", cx))),
            Job::Done(Err(e)) => base.child(div().text_sm().text_color(cx.theme().warning).child(e.clone())),
            Job::Done(Ok(found)) => {
                let list = self.config.profile().list();
                let missing: Vec<_> = found.iter().filter(|(host, _)| !list.iter().any(|r| r.on && r.target == *host)).map(|f| f.0.clone()).collect();
                let all = missing.join(" ");
                let rows: Vec<_> = found
                    .iter()
                    .enumerate()
                    .map(|(i, (host, count))| {
                        let added = !missing.contains(host);
                        let add = host.clone();
                        let what = if *count == 0 { "The page itself".to_string() } else { format!("{count} link{}", if *count == 1 { "" } else { "s" }) };
                        h_flex()
                            .gap_3()
                            .child(v_flex().flex_1().min_w_0().child(div().truncate().child(host.clone())).child(muted(what, cx)))
                            .child(
                                Button::new(("found", i))
                                    .small()
                                    .outline()
                                    .icon(icon(if added { Ico::Check } else { Ico::Plus }))
                                    .label(if added { "Added" } else { "Add" })
                                    .accessibility_label(format!("Add {host}"))
                                    .disabled(added)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.add_text(&add, 0, cx);
                                    })),
                            )
                    })
                    .collect();
                base.children(rows).when(!missing.is_empty(), |d| {
                    d.child(Button::new("found-all").primary().label(format!("Add all {}", missing.len())).on_click(cx.listener(move |this, _, _, cx| {
                        this.add_text(&all, 0, cx);
                    })))
                })
            }
        }
    }

    // ---- Test

    fn testing(&self, cx: &mut Context<Self>) -> Div {
        let busy = matches!(self.tested, Job::Running);
        let offer = Some(self.tested_input.as_str());
        let result = self.job_view(&self.tested, ("test-result", 0), offer, cx);
        // Which way ordinary traffic to it goes right now, from Windows' own routing table.
        let now = match (&self.tested, parse_target(&self.tested_input)) {
            (Job::Done(Ok(_)), Ok(Target::Net(p))) => crate::net::adapter_for(p.addr).ok().map(|luid| {
                if crate::net::is_tailscale(luid) { format!("Right now it goes through {}.", self.exit_name()) } else { "Right now it goes directly.".to_string() }
            }),
            _ => None,
        };
        v_flex()
            .gap_4()
            .child(heading("Test both ways", "See which connection works, and which is faster. Nothing is changed.", cx))
            .child(
                card(cx)
                    .child(
                        h_flex()
                            .gap_2()
                            .child(div().flex_1().min_w_0().child(Input::new(&self.test).large()))
                            .child(Button::new("compare").primary().large().icon(icon(Ico::Gauge)).label("Test").disabled(busy).on_click(cx.listener(|this, _, _, cx| this.run_test(cx)))),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .flex_wrap()
                            .child(Button::new("why").outline().icon(icon(Ico::Stethoscope)).label("Why isn't this working?").disabled(matches!(self.diagnosis, Job::Running)).on_click(cx.listener(|this, _, _, cx| this.run_diagnosis(cx))))
                            .child(Button::new("speed").outline().icon(icon(Ico::Download)).label("Download speed test").accessibility_label("Download speed test, uses up to 50 megabytes").tooltip("Uses up to 50 MB").disabled(matches!(self.speed, Job::Running)).on_click(cx.listener(|this, _, _, cx| this.run_speed(cx)))),
                    )
                    .child(result)
                    .children(now.map(|n| muted(n, cx))),
            )
            .children(self.diagnosis_card(cx))
            .children(self.speed_card(cx))
            .child(muted("League's game servers ignore tests from outside. In a game, press Ctrl+F to see your ping, with the League rule on and then off.", cx))
    }

    // ---- Settings

    fn settings(&self, cx: &mut Context<Self>) -> Div {
        let flag = |id: &'static str, label: &'static str, detail: &'static str, on: bool, set: fn(&mut crate::rules::Config, bool), cx: &mut Context<Self>| {
            let control = Switch::new(id).large().accessibility_label(label).checked(on).on_change(cx.listener(move |this, on: &bool, _, cx| {
                let on = *on;
                this.change(cx, |c| set(c, on));
            }));
            line(label, detail, control, cx)
        };
        let autostart = line(
            "Start with Windows",
            "",
            Switch::new("autostart").large().accessibility_label("Start with Windows").checked(self.autostart).on_change(cx.listener(|this, on: &bool, _, cx| this.set_autostart(*on, cx))),
            cx,
        );
        let general = card(cx)
            .child(section("General"))
            .child(autostart)
            .child(flag("tray", "Show the tray icon", "Hidden, Waypoint keeps working. Open it from the Start menu.", self.config.tray, |c, v| c.tray = v, cx))
            .child(flag("notify", "Notifications", "When the exit node goes offline or a rule stops working.", self.config.notify, |c, v| c.notify = v, cx))
            .child(flag("hotkey", "Ctrl+Alt+W switches profile", "Works from any program.", self.config.hotkey, |c, v| c.hotkey = v, cx))
            .child(flag("dns", "Answer lookups for listed names", "Needed for *.wildcards. Direct sites then pick servers near you.", self.config.dns, |c, v| c.dns = v, cx));

        let many = self.config.profiles.len() > 1;
        let profiles: Vec<_> = self
            .config
            .profiles
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let here = i == self.config.active;
                let rules = p.list().iter().filter(|r| r.on).count();
                let mode = if p.mode == Mode::ViaExit { "All via the exit node" } else { "All direct" };
                let controls = h_flex()
                    .gap_2()
                    .child(Button::new(("profile-use", i)).small().outline().label(if here { "In use" } else { "Use" }).disabled(here).accessibility_label(format!("Use profile {}", p.name)).on_click(cx.listener(move |this, _, _, cx| {
                        this.change(cx, |c| c.active = i);
                        this.rule_tests.clear();
                    })))
                    .when(many, |row| {
                        row.child(Button::new(("profile-delete", i)).small().ghost().icon(icon(Ico::Trash)).accessibility_label(format!("Delete profile {}", p.name)).tooltip("Delete").on_click(cx.listener(move |this, _, _, cx| {
                            if this.change(cx, |c| c.remove_profile(i)) {
                                this.say("Profile deleted.", false, true, cx);
                            }
                        })))
                    });
                line(p.name.clone(), format!("{mode}, {rules} on"), controls, cx)
            })
            .collect();
        let profiles = card(cx)
            .child(section("Profiles"))
            .children(profiles)
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.profile_name)))
                    .child(Button::new("profile-new").outline().icon(icon(Ico::Plus)).label("Copy current as new").on_click(cx.listener(|this, _, window, cx| this.create_profile(window, cx)))),
            );

        let backup = card(cx).child(section("Backup and undo")).child(
            h_flex()
                .gap_2()
                .flex_wrap()
                .child(Button::new("export").outline().icon(icon(Ico::Download)).label("Export rules").on_click(cx.listener(|this, _, _, cx| this.export(cx))))
                .child(Button::new("import").outline().icon(icon(Ico::Upload)).label("Import rules").on_click(cx.listener(|this, _, _, cx| this.import(cx))))
                .child(Button::new("undo").outline().icon(icon(Ico::Undo2)).label("Undo (Ctrl+Z)").disabled(!self.can_undo()).on_click(cx.listener(|this, _, _, cx| this.undo(cx)))),
        );

        let update = match &self.update {
            Some(latest) => Button::new("install").primary().label(format!("Update to {latest}")).on_click(cx.listener(|this, _, _, cx| this.install_update(cx))),
            None => Button::new("update").outline().label("Check for updates").on_click(cx.listener(|this, _, _, cx| this.check_update(true, cx))),
        };
        let about = card(cx)
            .child(section("About"))
            .child(line(format!("Version {}", env!("CARGO_PKG_VERSION")), self.update_text.clone(), update, cx))
            .child(muted("Keyboard: Tab moves, Space or Enter presses, Ctrl+1 to 6 switch pages, Ctrl+Z undoes.", cx))
            .child(Button::new("quit").outline().icon(icon(Ico::PowerOff)).label("Quit Waypoint (removes its routes)").on_click(|_, _, cx| {
                system::signal("Quit");
                cx.quit();
            }));

        v_flex().gap_4().child(heading("Settings", "", cx)).child(general).child(profiles).child(backup).child(about)
    }
}
