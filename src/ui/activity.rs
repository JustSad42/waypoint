//! The Activity page, and the cards about data, response times, speed and diagnosis.
use super::widgets::*;
use super::{App, Job};
use crate::activity::{self, bytes_text, Way};
use crate::diagnose::{Fix, Level};
use gpui_kit::assets::IconName as Ico;
use gpui_kit::component::{
    button::{Button, ButtonVariants},
    h_flex,
    input::Input,
    spinner::Spinner,
    v_flex, ActiveTheme, Disableable, Sizable,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

const PROGRAMS: usize = 15;
const PEERS: usize = 4;
const NAMES: usize = 25;

impl App {
    pub(super) fn latency_card(&self, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let (grey, warning, danger) = (t.muted_foreground, t.warning, t.danger);
        let recent: Vec<_> = self.latency.samples.iter().rev().take(60).rev().copied().collect();
        let top = recent.iter().flatten().copied().max().unwrap_or(1).max(1) as f32;
        let usual = self.latency.usual();
        let bars = recent.iter().map(|s| {
            let (height, color) = match s {
                Some(ms) => ((*ms as f32 / top).clamp(0.06, 1.0), if usual.is_some_and(|u| *ms > (u * 2).max(u + 60)) { warning } else { violet() }),
                None => (1.0, danger.opacity(0.5)),
            };
            // narrow even while there are only a few
            div().flex_1().max_w(px(8.)).h(relative(height)).rounded(px(2.)).bg(color)
        });
        let now = match recent.last() {
            Some(Some(ms)) => format!("{ms} ms now · usually {} ms", usual.unwrap_or(*ms)),
            Some(None) => "No answer to the last ping".into(),
            None => "Waiting for the first ping".into(),
        };
        card(cx)
            .flex_1()
            .min_w_0()
            .child(section("Exit node response"))
            .child(h_flex().h(px(64.)).items_end().justify_end().gap(px(2.)).children(bars))
            .child(div().text_sm().text_color(grey).child(now))
    }

    pub(super) fn usage_card(&self, cx: &mut Context<Self>) -> Div {
        let day = activity::today();
        let (today, month) = (self.usage.total(&day), self.usage.total(day.get(..7).unwrap_or(&day)));
        let accent = cx.theme().primary;
        let row = |label: &'static str, (direct, exit): (u64, u64), cx: &gpui_kit::App| {
            let all = (direct + exit).max(1) as f32;
            v_flex()
                .gap_1()
                .child(muted(label, cx))
                .child(h_flex().h(px(8.)).rounded_full().overflow_hidden().bg(cx.theme().background).child(div().h_full().w(relative(direct as f32 / all)).bg(accent)).child(div().h_full().w(relative(exit as f32 / all)).bg(violet())))
                .child(h_flex().justify_between().text_sm().child(div().text_color(accent).child(format!("Direct {}", bytes_text(direct)))).child(div().text_color(violet()).child(format!("Exit {}", bytes_text(exit)))))
        };
        card(cx).flex_1().min_w_0().child(section("Data used (about)")).child(row("Today", today, cx)).child(row("This month", month, cx))
    }

    pub(super) fn activity(&self, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let (accent, grey, border) = (t.primary, t.muted_foreground, t.border);
        let names = match &self.names {
            Job::Done(Ok(list)) => list.as_slice(),
            _ => &[],
        };
        let name_of = |ip| names.iter().find(|(_, ips)| ips.contains(&ip)).map(|n| n.0.clone());
        let exit = self.exit_name();
        let mode_direct = self.config.profile().mode == crate::rules::Mode::Direct;

        let mut programs = vec![];
        for (i, program) in self.connections.iter().take(PROGRAMS).enumerate() {
            let direct = program.peers.iter().filter(|p| p.2 == Way::Direct).count();
            let through = program.peers.len() - direct;
            let peers: Vec<_> = program
                .peers
                .iter()
                .take(PEERS)
                .enumerate()
                .map(|(j, &(ip, port, way))| {
                    let name = name_of(ip);
                    let what = name.clone().unwrap_or_else(|| ip.to_string());
                    // Offer the other way only: the list sends things there.
                    let other = (way == Way::Exit) != mode_direct;
                    h_flex()
                        .gap_2()
                        .child(badge(if way == Way::Direct { "Direct".to_string() } else { exit.clone() }, if way == Way::Direct { accent } else { violet() }))
                        .child(div().flex_1().min_w_0().truncate().text_sm().child(format!("{what}:{port}")))
                        .when(other, |row| {
                            let add = name.unwrap_or_else(|| ip.to_string());
                            let label = if mode_direct { "Add to list" } else { "Send direct" };
                            row.child(Button::new(("peer", i * 100 + j)).xsmall().ghost().label(label).accessibility_label(format!("{label}: {add}")).on_click(cx.listener(move |this, _, _, cx| {
                                this.add_text(&add, 0, cx);
                            })))
                        })
                })
                .collect();
            let path = program.path.clone();
            let listed = self.config.profile().apps.iter().any(|a| a.on && a.path.eq_ignore_ascii_case(&path));
            let skip = (!mode_direct && !path.is_empty()).then(|| {
                Button::new(("skip", i)).small().outline().label(if listed { "Skips exit node" } else { "Skip exit node" }).accessibility_label(format!("Send {} directly", program.name)).disabled(listed).on_click(cx.listener(move |this, _, _, cx| {
                    this.add_program(&path, cx);
                }))
            });
            let more = program.peers.len().saturating_sub(PEERS);
            programs.push(
                hover_card(("program", i), cx)
                    .gap_2()
                    .child(
                        h_flex()
                            .gap_3()
                            .child(v_flex().flex_1().min_w_0().child(div().font_weight(FontWeight::SEMIBOLD).truncate().child(program.name.clone())).child(muted(format!("{direct} direct, {through} through {exit}"), cx)))
                            .children(skip),
                    )
                    .children(peers)
                    .when(more > 0, |d| d.child(muted(format!("and {more} more"), cx))),
            );
        }

        let filter = self.name_filter.read(cx).value().to_ascii_lowercase();
        let recent = card(cx).child(
            h_flex()
                .gap_2()
                .child(v_flex().flex_1().child(section("Recently looked-up sites")).child(muted("A site failed? Find it here and add it.", cx)))
                .child(Button::new("names-reload").small().ghost().icon(icon(Ico::RefreshCw)).label("Refresh").on_click(cx.listener(|this, _, _, cx| this.load_names(cx)))),
        );
        let recent = match &self.names {
            Job::Idle => recent,
            Job::Running => recent.child(h_flex().gap_3().child(Spinner::new()).child(muted("Asking Windows…", cx))),
            Job::Done(Err(e)) => recent.child(div().text_sm().text_color(cx.theme().warning).child(e.clone())),
            Job::Done(Ok(list)) => {
                let matching: Vec<_> = list.iter().filter(|n| n.0.contains(&filter)).collect();
                let rows: Vec<_> = matching
                    .iter()
                    .take(NAMES)
                    .enumerate()
                    .map(|(i, (name, _))| {
                        let added = self.config.profile().list().iter().any(|r| r.on && r.target == *name);
                        let add = name.clone();
                        h_flex()
                            .gap_3()
                            .py_1()
                            .border_t_1()
                            .border_color(border)
                            .child(div().flex_1().min_w_0().truncate().text_sm().child(name.clone()))
                            .child(Button::new(("name", i)).xsmall().ghost().icon(icon(if added { Ico::Check } else { Ico::Plus })).label(if added { "Added" } else { "Add" }).accessibility_label(format!("Add {name}")).disabled(added).on_click(cx.listener(move |this, _, _, cx| {
                                this.add_text(&add, 0, cx);
                            })))
                    })
                    .collect();
                let more = matching.len().saturating_sub(NAMES);
                recent.child(Input::new(&self.name_filter)).children(rows).when(more > 0, |d| d.child(muted(format!("{more} more: type to narrow them down."), cx)))
            }
        };

        v_flex()
            .gap_4()
            .child(heading("Activity", "What is connected right now, and which way.", cx))
            .child(recent)
            .child(section("Open connections"))
            .child(div().text_sm().text_color(grey).child("Games and calls often use UDP, whose destinations Windows doesn't list."))
            .when(programs.is_empty(), |d| d.child(muted("Looking…", cx)))
            .children(programs)
    }

    pub(super) fn diagnosis_card(&self, cx: &mut Context<Self>) -> Option<Div> {
        let base = card(cx).child(section("Why isn't this working?"));
        let t = cx.theme();
        let (good, warn, bad) = (t.success, t.warning, t.danger);
        match &self.diagnosis {
            Job::Idle => None,
            Job::Running => Some(base.child(h_flex().gap_3().child(Spinner::new()).child(muted("Checking…", cx)))),
            Job::Done(Err(e)) => Some(base.child(muted(e.clone(), cx))),
            Job::Done(Ok(findings)) => {
                let rows: Vec<_> = findings
                    .iter()
                    .enumerate()
                    .map(|(i, f)| {
                        let (glyph, color) = match f.level {
                            Level::Good => (Ico::CircleCheck, good),
                            Level::Warn => (Ico::Info, warn),
                            Level::Bad => (Ico::CircleX, bad),
                        };
                        let button = f.fix.clone().map(|fix| {
                            let label = match &fix {
                                Fix::Start => "Start it",
                                Fix::TurnOn => "Turn on",
                                Fix::UseExit => "Use exit node",
                                Fix::Add(_) => "Add the rule",
                            };
                            Button::new(("fix", i)).small().primary().label(label).on_click(cx.listener(move |this, _, _, cx| this.fix(fix.clone(), cx)))
                        });
                        h_flex().gap_3().child(icon(glyph).size_5().text_color(color)).child(div().flex_1().min_w_0().text_sm().child(f.text.clone())).children(button)
                    })
                    .collect();
                Some(base.children(rows))
            }
        }
    }

    pub(super) fn speed_card(&self, cx: &mut Context<Self>) -> Option<Div> {
        let base = card(cx).child(section("Download speed"));
        let accent = cx.theme().primary;
        match &self.speed {
            Job::Idle => None,
            Job::Running => Some(base.child(h_flex().gap_3().child(Spinner::new()).child(muted("Downloading both ways, up to half a minute…", cx)))),
            Job::Done(Err(e)) => Some(base.child(muted(e.clone(), cx))),
            Job::Done(Ok((direct, exit))) => {
                let best = direct.unwrap_or(0.0).max(exit.unwrap_or(0.0)).max(1.0);
                let lane = |name: String, speed: Option<f64>, color: Hsla, cx: &gpui_kit::App| {
                    h_flex()
                        .gap_3()
                        .child(div().w(px(130.)).flex_shrink_0().text_sm().truncate().child(name))
                        .child(div().flex_1().h(px(10.)).rounded_full().bg(cx.theme().background).child(div().h_full().w(relative((speed.unwrap_or(0.0) / best) as f32)).rounded_full().bg(color)))
                        .child(div().w(px(130.)).flex_shrink_0().text_sm().text_color(color).child(speed.map_or_else(|| "Failed".to_string(), |s| format!("{s:.1} Mbit/s"))))
                };
                Some(base.child(lane("Direct".into(), *direct, accent, cx)).child(lane(format!("Via {}", self.exit_name()), *exit, violet(), cx)).child(muted("Measured against Cloudflare's test server.", cx)))
            }
        }
    }
}
