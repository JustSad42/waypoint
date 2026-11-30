//! The Programs page: programs that skip the exit node, through the optional driver.
use super::widgets::*;
use super::App;
use crate::rules::Mode;
use gpui_kit::assets::IconName as Ico;
use gpui_kit::component::{
    button::{Button, ButtonVariants},
    h_flex,
    switch::Switch,
    v_flex, ActiveTheme, Sizable,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

impl App {
    pub(super) fn programs(&self, cx: &mut Context<Self>) -> Div {
        let t = cx.theme();
        let (accent, grey, warning, danger, success) = (t.primary, t.muted_foreground, t.warning, t.danger, t.success);
        let name = self.exit_name();
        let on = self.config.apps_on;
        let direct_mode = self.config.profile().mode == Mode::Direct;
        let apps = &self.config.profile().apps;
        let chosen = apps.iter().filter(|a| a.on).count();

        let (state, tone) = if !on {
            ("Off. No driver is loaded.".to_string(), grey)
        } else if let Some(e) = &self.status.apps_error {
            (e.clone(), danger)
        } else if direct_mode {
            ("Not needed in \"All direct\": programs already connect directly.".into(), grey)
        } else if chosen == 0 {
            ("On. The driver loads once a program is chosen.".into(), grey)
        } else if !self.config.running(crate::engine::now()) || !self.status.exit_active {
            ("Waiting. The driver is unloaded while Waypoint is paused or no exit node is selected.".into(), warning)
        } else if self.status.apps_routed > 0 {
            (format!("Working: {} program{} skip {name}.", self.status.apps_routed, if self.status.apps_routed == 1 { "" } else { "s" }), success)
        } else {
            ("Starting…".into(), grey)
        };
        let master = card(cx)
            .child(
                h_flex()
                    .gap_3()
                    .child(tile(Ico::AppWindow, if on { accent } else { grey }))
                    .child(v_flex().flex_1().min_w_0().child(section("Per-program routing")).child(div().text_sm().text_color(tone).child(state)))
                    .child(Switch::new("apps-on").large().accessibility_label("Per-program routing").checked(on).on_change(cx.listener(|this, value: &bool, _, cx| {
                        let value = *value;
                        this.change(cx, |c| c.apps_on = value);
                    }))),
            )
            .child(muted("Loads Mullvad's signed split tunnel driver. If a game, anti-cheat or ExitLag misbehaves, switch this off: the driver is removed at once.", cx))
            .child(muted("Switching on, or changing the list, drops the connections of the programs concerned, so don't do it mid-game. Their name lookups still go through Tailscale.", cx));

        let rows: Vec<_> = apps
            .iter()
            .enumerate()
            .map(|(i, app)| {
                let title = app.name().to_string();
                let found = std::path::Path::new(&app.path).is_file();
                let (path, remove) = (app.path.clone(), app.path.clone());
                hover_card(("app", i), cx).child(
                    h_flex()
                        .gap_3()
                        .child(tile(Ico::AppWindow, if app.on && on { accent } else { grey }))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(h_flex().gap_2().child(div().min_w_0().truncate().font_weight(FontWeight::SEMIBOLD).child(title.clone())).when(!found, |d| d.child(badge("Not found", warning))))
                                .child(muted(app.path.clone(), cx).truncate()),
                        )
                        .child(Button::new(("app-remove", i)).small().ghost().icon(icon(Ico::Trash)).accessibility_label(format!("Remove {title}")).tooltip("Remove").on_click(cx.listener(move |this, _, _, cx| {
                            if this.change(cx, |c| c.profile_mut().apps.retain(|a| a.path != remove)) {
                                this.say("Program removed.", false, true, cx);
                            }
                        })))
                        .child(Switch::new(("app-on", i)).large().accessibility_label(format!("Send {title} directly")).checked(app.on).on_change(cx.listener(move |this, value: &bool, _, cx| {
                            let value = *value;
                            let path = path.clone();
                            this.change(cx, |c| {
                                if let Some(a) = c.profile_mut().apps.iter_mut().find(|a| a.path == path) {
                                    a.on = value;
                                }
                            });
                        }))),
                )
            })
            .collect();

        v_flex()
            .gap_4()
            .child(heading("Programs", format!("These programs, and the ones they start, skip {name}."), cx))
            .child(master)
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .child(Button::new("choose-app").primary().icon(icon(Ico::FolderOpen)).label("Choose program…").on_click(cx.listener(|this, _, _, cx| this.choose_program(cx))))
                    .child(Button::new("add-league").outline().icon(icon(Ico::Gamepad2)).label("Add League of Legends").on_click(cx.listener(|this, _, _, cx| this.add_league_programs(cx)))),
            )
            .when(rows.is_empty(), |d| d.child(h_flex().justify_center().py_3().child(muted("Programs you add appear here. You can also add them from the Activity page.", cx))))
            .children(rows)
    }
}
