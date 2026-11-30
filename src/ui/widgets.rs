//! Small building blocks shared by the pages.
use crate::probe::Comparison;
use gpui_kit::assets::IconName as Ico;
use gpui_kit::component::{h_flex, v_flex, ActiveTheme, Icon};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use std::time::Duration;

/// Embeds exactly the icons used here (a test checks none is missing): the kit's default set lacks most.
macro_rules! used_icons {
    ($($name:ident),* $(,)?) => {
        gpui_kit::assets::icon_assets!(Extra, [$($name),*]);
        #[cfg(test)]
        const LISTED: &[&str] = &[$(stringify!($name)),*];
    };
}
used_icons![
    Activity, AppWindow, Check, CircleCheck, CircleX, Download, FolderOpen, Gamepad2, Gauge, Globe, House, Images, Info, Layers, Network, Pause, Play, Plus,
    Power, PowerOff, RefreshCw, Route, ScanSearch, Server, Settings, ShieldCheck, Split, Stethoscope, Timer, Trash, TriangleAlert, Undo2, Upload,
    Waypoints, X, Zap,
];

/// Our icons, then the ones the kit's own controls draw.
pub struct Icons;

impl AssetSource for Icons {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>> {
        match Extra.load(path)? {
            Some(found) => Ok(Some(found)),
            None => gpui_kit::assets::Assets.load(path),
        }
    }
    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut all = gpui_kit::assets::Assets.list(path)?;
        all.extend(Extra.list(path)?);
        Ok(all)
    }
}

/// Through-the-exit-node colour; the theme's accent stands for "direct".
pub fn violet() -> Hsla {
    rgb(0xa78bfa).into()
}

pub fn icon(name: Ico) -> Icon {
    Icon::new(name)
}

/// An icon in a soft coloured square.
pub fn tile(name: Ico, color: Hsla) -> Div {
    div().flex().items_center().justify_center().flex_shrink_0().size(px(40.)).rounded(px(12.)).bg(color.opacity(0.14)).child(icon(name).size_5().text_color(color))
}

pub fn card(cx: &App) -> Div {
    v_flex().gap_3().p_4().rounded(px(16.)).bg(cx.theme().muted).border_1().border_color(cx.theme().border)
}

/// A card that lights up under the pointer.
pub fn hover_card(id: impl Into<ElementId>, cx: &App) -> Stateful<Div> {
    let glow = cx.theme().primary.opacity(0.55);
    card(cx).id(id).hover(move |s| s.border_color(glow))
}

pub fn muted(text: impl Into<SharedString>, cx: &App) -> Div {
    div().text_sm().text_color(cx.theme().muted_foreground).child(text.into())
}

pub fn heading(text: impl Into<SharedString>, sub: impl Into<SharedString>, cx: &App) -> Div {
    v_flex().gap_1().child(div().text_2xl().font_weight(FontWeight::SEMIBOLD).child(text.into())).child(muted(sub, cx))
}

pub fn section(text: impl Into<SharedString>) -> Div {
    div().text_lg().font_weight(FontWeight::SEMIBOLD).child(text.into())
}

pub fn badge(text: impl Into<SharedString>, color: Hsla) -> Div {
    div().flex_shrink_0().px_2().py(px(2.)).rounded_full().bg(color.opacity(0.16)).text_color(color).text_xs().font_weight(FontWeight::SEMIBOLD).child(text.into())
}

/// Fades and lifts its content in once, whenever `id` is new. Windows' "no animations" setting skips it.
pub fn appear(id: impl Into<ElementId>, content: Div) -> impl IntoElement {
    let ease = |t: f32| 1.0 - (1.0 - t).powi(3);
    content.with_animation(id, Animation::new(Duration::from_millis(220)).with_easing(ease), |el, t| el.opacity(t).pt(px((1.0 - t) * 10.0)))
}

/// Direct against exit node: one bar each, shorter is faster.
pub fn comparison(c: &Comparison, exit_name: &str, cx: &App) -> Div {
    let slowest = c.direct.ms.into_iter().chain(c.exit.ms).max().unwrap_or(1).max(1) as f32;
    let lane = |name: String, m: &crate::probe::Measure, color: Hsla| {
        let color = if m.works() { color } else { cx.theme().danger };
        let text = match (m.ms, m.status, &m.problem) {
            (_, Some(s), _) if s >= 400 => format!("Refused ({s})"),
            (Some(ms), Some(s), _) => format!("{ms} ms · answered {s}"),
            (Some(ms), None, _) => format!("{ms} ms"),
            (_, _, problem) => problem.clone().unwrap_or_else(|| "No answer".into()),
        };
        let share = m.ms.map_or(0.0, |ms| (ms as f32 / slowest).clamp(0.04, 1.0));
        h_flex()
            .gap_3()
            .child(div().w(px(130.)).flex_shrink_0().text_sm().truncate().child(name))
            .child(div().flex_1().h(px(10.)).rounded_full().bg(cx.theme().background).child(div().h_full().w(relative(share)).rounded_full().bg(color)))
            .child(div().w(px(170.)).flex_shrink_0().text_sm().text_color(color).child(text))
    };
    v_flex()
        .gap_2()
        .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).child(c.label.clone()))
        .child(lane("Direct".into(), &c.direct, cx.theme().primary))
        .child(lane(format!("Via {exit_name}"), &c.exit, violet()))
}

/// Which way wins: Some(true) direct, Some(false) the exit node, None neither.
pub fn winner(c: &Comparison) -> Option<bool> {
    match (c.direct.works(), c.exit.works()) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        (true, true) => {
            let (d, e) = (c.direct.ms?, c.exit.ms?);
            (d.abs_diff(e) > 5).then_some(d < e)
        }
        (false, false) => None,
    }
}

pub fn verdict(c: &Comparison, exit_name: &str) -> String {
    let gap = c.direct.ms.zip(c.exit.ms).map_or(0, |(d, e)| d.abs_diff(e));
    match (c.direct.works(), c.exit.works(), winner(c)) {
        (true, false, _) => "Only the direct connection works.".into(),
        (false, true, _) => format!("It only works through {exit_name}."),
        (false, false, _) => "Neither way got a good answer.".into(),
        (_, _, Some(true)) => format!("Direct is {gap} ms faster."),
        (_, _, Some(false)) => format!("Through {exit_name} is {gap} ms faster."),
        (_, _, None) => "Both ways are about the same.".into(),
    }
}

pub fn line(label: impl Into<SharedString>, detail: impl Into<SharedString>, control: impl IntoElement, cx: &App) -> Div {
    let detail: SharedString = detail.into();
    h_flex()
        .gap_4()
        .child(v_flex().flex_1().min_w_0().child(label.into()).when(!detail.is_empty(), |d| d.child(muted(detail, cx))))
        .child(control)
}

#[cfg(test)]
mod tests {
    // not `super::*`: GPUI exports its own `test` attribute
    use super::{verdict, winner, Comparison};
    use crate::probe::Measure;

    #[test]
    fn every_icon_used_is_embedded() {
        for source in [include_str!("pages.rs"), include_str!("widgets.rs"), include_str!("mod.rs"), include_str!("programs.rs"), include_str!("activity.rs")] {
            for after in source.split("Ico::").skip(1) {
                let name: String = after.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
                assert!(name.is_empty() || super::LISTED.contains(&name.as_str()), "{name} isn't embedded");
            }
        }
    }

    #[test]
    fn verdicts() {
        let m = |ms, status| Measure { ms, status, problem: None };
        let c = |direct, exit| Comparison { label: String::new(), direct, exit };
        assert_eq!(winner(&c(m(Some(40), Some(200)), m(Some(10), Some(403)))), Some(true));
        assert_eq!(winner(&c(m(Some(100), None), m(Some(60), None))), Some(false));
        assert_eq!(winner(&c(m(Some(62), None), m(Some(60), None))), None);
        assert_eq!(winner(&c(m(None, None), m(None, None))), None);
        assert_eq!(verdict(&c(m(Some(40), None), m(Some(90), None)), "x"), "Direct is 50 ms faster.");
    }
}
