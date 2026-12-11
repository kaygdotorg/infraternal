//! The account's look, read from the canvas document so a native app shows the same
//! theme, background and accent as the web (D352, A1 on #726).
//!
//! The look lives in the account's canvas document (`look` in
//! `apps/tracer/src/canvas/model/schema.ts`). The Console's connection subscribes to
//! `canvas.layout`; the server answers with a `canvas.layout.snapshot` that carries the
//! whole document, and then a `canvas.layout.operation` for every edit. A `look.set`
//! operation carries the whole new look, so the app never has to replay layout edits.
//!
//! Reading the look is best effort and never ends the connection. A snapshot or a
//! `look.set` speaks for the signed-in account: when it carries no look this version
//! can read, the app goes back to the D390 defaults rather than keep the last account's
//! look. Every other event (layout edits, errors, anything over 64 KiB) says nothing
//! about the look. Every string is length-checked and every number clamped here, so
//! Swift can use the record as it is.

use serde::Deserialize;

/// The longest id, font name or colour kept. Real ones are far shorter.
const MAX_TEXT: usize = 64;
/// The most stops a custom gradient may have, as the web's editor allows.
const MAX_STOPS: usize = 4;
/// The largest canvas event read, the server's own frame cap for the canvas topic; the
/// document itself is capped lower (48 KiB). Anything larger is ignored unparsed.
const MAX_EVENT: usize = 64 * 1024;
/// The UI size range, in percent of the standard size.
const UI_SIZE: std::ops::RangeInclusive<u32> = 50..=150;

/// What the app draws from the account's look.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct AccountLook {
    /// Whether the person ever picked a theme (D390). When false, each device follows
    /// its own light or dark setting and `colors` is only what the saving device showed.
    pub theme_chosen: bool,
    /// The selected theme's colour scheme id, such as `ink` or `paper`.
    pub colors: String,
    /// The background id: `solid`, `solid-<role>`, `solid-custom`, a gradient id, or
    /// `custom` for the person's own gradient.
    pub background: String,
    /// The person's own solid colour, for `solid-custom`.
    pub custom_solid: String,
    /// The person's own gradient stops, for `custom`; two to four colours.
    pub custom_stops: Vec<String>,
    /// The person's own gradient angle in degrees, CSS style (0 points up).
    pub custom_angle: f64,
    /// An accent colour that overrides the theme's, or empty to follow the theme.
    pub accent: String,
    /// The interface font id, or empty for the product default.
    pub interface_font: String,
    /// The headings font id, or empty for the product default.
    pub headings_font: String,
    /// The numbers font id, for numeric values, or empty for the product default.
    pub numbers_font: String,
    /// The terminal font id of the selected theme.
    pub terminal_font: String,
    /// The selected theme's UI size, 50 to 150 percent.
    pub ui_size: u32,
}

/// The parts of a canvas event that can carry a look.
#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    document: Option<Document>,
    intent: Option<Intent>,
}

/// The snapshot's document; everything but the look is ignored.
#[derive(Deserialize)]
struct Document {
    look: Option<Look>,
}

/// One operation's intent; only `look.set` matters here.
#[derive(Deserialize)]
struct Intent {
    #[serde(rename = "type")]
    kind: String,
    look: Option<Look>,
}

/// `DocLook`, version 1.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Look {
    v: u32,
    selected: String,
    #[serde(default)]
    theme_chosen: bool,
    shell_appearance: Option<Shell>,
    themes: Vec<Theme>,
}

/// `ShellAppearance`.
#[derive(Deserialize)]
struct Shell {
    #[serde(default)]
    interface: String,
    #[serde(default)]
    headings: String,
    #[serde(default)]
    numbers: String,
    #[serde(default)]
    accent: String,
}

/// `DocTheme`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Theme {
    id: String,
    font: String,
    colors: String,
    ui_size: f64,
    background: String,
    #[serde(default)]
    custom_solid: String,
    custom: Option<Custom>,
}

/// The person's own gradient.
#[derive(Deserialize)]
struct Custom {
    stops: Vec<String>,
    angle: f64,
}

/// What a canvas event says about the account's look.
#[derive(Debug, PartialEq)]
#[expect(
    clippy::large_enum_variant,
    reason = "returned once per event and moved straight into the update; a box only adds an allocation"
)]
pub(crate) enum Heard {
    /// Nothing: a layout edit, an error event, an oversized or unreadable event.
    Nothing,
    /// The account's look, or `None` when it has none this version can read, so the app
    /// shows the D390 defaults: a document that never saved one, a look of another
    /// version, or one whose selected theme is missing or has an over-long field.
    Look(Option<AccountLook>),
}

/// Reads what a canvas event says about the account's look.
pub(crate) fn from_event(json: &[u8]) -> Heard {
    if json.len() > MAX_EVENT {
        return Heard::Nothing;
    }
    let Ok(event) = serde_json::from_slice::<Event>(json) else {
        return Heard::Nothing;
    };
    let look = match (event.kind.as_str(), event.document, event.intent) {
        ("canvas.layout.snapshot", Some(document), _) => document.look,
        ("canvas.layout.operation", _, Some(intent)) if intent.kind == "look.set" => intent.look,
        _ => return Heard::Nothing,
    };
    Heard::Look(look.and_then(read))
}

/// The record the app draws from a saved look, or `None` when this version can't read it.
fn read(look: Look) -> Option<AccountLook> {
    if look.v != 1 {
        return None;
    }
    let theme = look
        .themes
        .into_iter()
        .find(|theme| theme.id == look.selected)?;
    let shell = look.shell_appearance.unwrap_or(Shell {
        interface: String::new(),
        headings: String::new(),
        numbers: String::new(),
        accent: String::new(),
    });
    let (custom_stops, custom_angle) = match theme.custom {
        Some(custom)
            if (2..=MAX_STOPS).contains(&custom.stops.len()) && custom.angle.is_finite() =>
        {
            (custom.stops, custom.angle.rem_euclid(360.0))
        }
        _ => (Vec::new(), 0.0),
    };
    let texts = [
        &theme.colors,
        &theme.background,
        &theme.custom_solid,
        &theme.font,
        &shell.interface,
        &shell.headings,
        &shell.numbers,
        &shell.accent,
    ];
    if texts.iter().any(|text| text.len() > MAX_TEXT)
        || custom_stops.iter().any(|stop| stop.len() > MAX_TEXT)
    {
        return None;
    }
    let ui_size = if theme.ui_size.is_finite() {
        let size = theme
            .ui_size
            .round()
            .clamp(f64::from(*UI_SIZE.start()), f64::from(*UI_SIZE.end()));
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "the clamp keeps the value inside 50..=150 before the cast, so nothing is lost"
        )]
        let size = size as u32;
        size
    } else {
        100
    };
    Some(AccountLook {
        theme_chosen: look.theme_chosen,
        colors: theme.colors,
        background: theme.background,
        custom_solid: theme.custom_solid,
        custom_stops,
        custom_angle,
        accent: shell.accent,
        interface_font: shell.interface,
        headings_font: shell.headings,
        numbers_font: shell.numbers,
        terminal_font: theme.font,
        ui_size,
    })
}

#[cfg(test)]
mod tests {
    //! The look is read from both event kinds and anything else is ignored.
    #![expect(clippy::unwrap_used, reason = "a test fails loudly on a missing field")]

    use super::*;

    /// The look an event carried; fails the test when it carried none.
    fn chosen(heard: Heard) -> AccountLook {
        match heard {
            Heard::Look(Some(look)) => look,
            other => panic!("expected a look, got {other:?}"),
        }
    }

    /// A saved look with two themes, the second selected.
    fn look() -> serde_json::Value {
        serde_json::json!({
            "v": 1, "selected": "mine", "uiSizeBase": 1, "themeChosen": true,
            "basics": {"colors": "ink", "font": "maple", "uiSize": 100},
            "shellAppearance": {"interface": "geist-sans", "headings": "victor-mono", "numbers": "departure-mono", "accent": "#ff8800"},
            "themes": [
                {"id": "tinted", "name": "Tinted", "tint": 75, "blur": 25, "grain": 0, "font": "maple", "colors": "ink",
                 "uiSize": 100, "background": "aurora", "customSolid": "#3b4252", "custom": {"stops": ["#7a9cff", "#cba6f7"], "angle": 135}},
                {"id": "mine", "name": "Mine", "tint": 75, "blur": 25, "grain": 0, "font": "iosevka", "colors": "nord",
                 "uiSize": 112.4, "background": "custom", "customSolid": "#112233", "custom": {"stops": ["#000000", "#ffffff", "#ff0000"], "angle": -90}}
            ]
        })
    }

    /// A snapshot's document carries the selected theme, the shell overrides and the gradient.
    #[test]
    fn reads_the_selected_theme_from_a_snapshot() {
        let event = serde_json::json!({"type": "canvas.layout.snapshot", "revision": 4, "initialized": true,
            "document": {"format": 1, "version": 1, "revision": 4, "views": [], "look": look()}});
        let read = chosen(from_event(event.to_string().as_bytes()));
        assert!(read.theme_chosen);
        assert_eq!(read.colors, "nord");
        assert_eq!(read.background, "custom");
        assert_eq!(read.custom_stops, ["#000000", "#ffffff", "#ff0000"]);
        assert!((read.custom_angle - 270.0).abs() < f64::EPSILON);
        assert_eq!(read.accent, "#ff8800");
        assert_eq!(read.interface_font, "geist-sans");
        assert_eq!(read.headings_font, "victor-mono");
        assert_eq!(read.numbers_font, "departure-mono");
        assert_eq!(read.terminal_font, "iosevka");
        assert_eq!(read.ui_size, 112);
    }

    /// A `look.set` operation carries the whole new look; other operations carry none.
    #[test]
    fn reads_look_set_and_ignores_other_operations() {
        let set = serde_json::json!({"type": "canvas.layout.operation", "revision": 5, "op_id": "a",
            "intent": {"type": "look.set", "look": look()}, "noop": false});
        assert_eq!(
            chosen(from_event(set.to_string().as_bytes())).colors,
            "nord"
        );
        let other = serde_json::json!({"type": "canvas.layout.operation", "revision": 6, "op_id": "b",
            "intent": {"type": "view.add"}, "noop": false});
        assert_eq!(from_event(other.to_string().as_bytes()), Heard::Nothing);
    }

    /// Errors, unreadable and oversized events say nothing; a snapshot without a look
    /// the app can read means the defaults, so the last account's look never lingers.
    #[test]
    fn ignores_what_it_cannot_read() {
        assert_eq!(
            from_event(br#"{"type":"error","error":"invalid canvas operation"}"#),
            Heard::Nothing
        );
        assert_eq!(from_event(b"not json"), Heard::Nothing);
        let bare = serde_json::json!({"type": "canvas.layout.snapshot", "document": {"views": []}});
        assert_eq!(from_event(bare.to_string().as_bytes()), Heard::Look(None));
        let mut huge =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": look()}});
        huge["document"]["pad"] = "x".repeat(MAX_EVENT).into();
        assert_eq!(from_event(huge.to_string().as_bytes()), Heard::Nothing);
        let mut newer = look();
        newer["v"] = 2.into();
        let event =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": newer}});
        assert_eq!(from_event(event.to_string().as_bytes()), Heard::Look(None));
        let mut long = look();
        long["themes"][1]["colors"] = "x".repeat(MAX_TEXT + 1).into();
        let event =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": long}});
        assert_eq!(from_event(event.to_string().as_bytes()), Heard::Look(None));
        let mut missing = look();
        missing["selected"] = "gone".into();
        let event =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": missing}});
        assert_eq!(from_event(event.to_string().as_bytes()), Heard::Look(None));
    }

    /// An older look without the shell overrides or a valid gradient still reads.
    #[test]
    fn older_looks_fall_back_to_defaults() {
        let mut old = look();
        old.as_object_mut().unwrap().remove("shellAppearance");
        old.as_object_mut().unwrap().remove("themeChosen");
        old["themes"][1]["custom"]["stops"] = serde_json::json!(["#000000"]);
        let event =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": old}});
        let read = chosen(from_event(event.to_string().as_bytes()));
        assert!(!read.theme_chosen);
        assert_eq!(read.accent, "");
        assert_eq!(read.numbers_font, "");
        assert_eq!(read.custom_stops, Vec::<String>::new());
    }

    /// The UI size is rounded and clamped, and a gradient with too many stops is dropped
    /// rather than drawn.
    #[test]
    fn clamps_the_size_and_drops_long_gradients() {
        for (size, expected) in [(10.0, 50), (400.0, 150), (99.6, 100)] {
            let mut sized = look();
            sized["themes"][1]["uiSize"] = size.into();
            let event =
                serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": sized}});
            let read = chosen(from_event(event.to_string().as_bytes()));
            assert_eq!(read.ui_size, expected);
        }
        let mut long = look();
        long["themes"][1]["custom"]["stops"] =
            serde_json::json!(["#000000", "#111111", "#222222", "#333333", "#444444"]);
        let event =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": long}});
        let read = chosen(from_event(event.to_string().as_bytes()));
        assert_eq!(read.custom_stops, Vec::<String>::new());
    }
}
