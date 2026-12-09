//! The account's look, read from the canvas document so a native app shows the same
//! theme, background and accent as the web (D352, A1 on #726).
//!
//! The look lives in the account's canvas document (`look` in
//! `apps/tracer/src/canvas/model/schema.ts`). The Console's connection subscribes to
//! `canvas.layout`; the server answers with a `canvas.layout.snapshot` that carries the
//! whole document, and then a `canvas.layout.operation` for every edit. A `look.set`
//! operation carries the whole new look, so the app never has to replay layout edits.
//!
//! Reading the look is best effort: a document without one, a look this version cannot
//! read, or an error event leaves the app on its defaults (D390) and never ends the
//! connection. Every string is length-checked and every number clamped here, so Swift
//! can use the record as it is.

use serde::Deserialize;

/// The longest id, font name or colour kept. Real ones are far shorter.
const MAX_TEXT: usize = 64;
/// The most stops a custom gradient may have, as the web's editor allows.
const MAX_STOPS: usize = 4;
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

/// The look a canvas event carries, if any.
///
/// Returns `None` for events without one: layout operations, error events, a document
/// that never saved a look, a look of another version, or one whose selected theme is
/// missing or has an over-long field.
pub(crate) fn from_event(json: &[u8]) -> Option<AccountLook> {
    let event: Event = serde_json::from_slice(json).ok()?;
    let look = match event.kind.as_str() {
        "canvas.layout.snapshot" => event.document?.look?,
        "canvas.layout.operation" => {
            let intent = event.intent?;
            if intent.kind != "look.set" {
                return None;
            }
            intent.look?
        }
        _ => return None,
    };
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
        // The clamp keeps the value inside 50..=150 before the cast, so nothing is lost.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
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
        terminal_font: theme.font,
        ui_size,
    })
}

#[cfg(test)]
mod tests {
    //! The look is read from both event kinds and anything else is ignored.
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A saved look with two themes, the second selected.
    fn look() -> serde_json::Value {
        serde_json::json!({
            "v": 1, "selected": "mine", "uiSizeBase": 1, "themeChosen": true,
            "basics": {"colors": "ink", "font": "maple", "uiSize": 100},
            "shellAppearance": {"interface": "geist-sans", "headings": "victor-mono", "numbers": "", "accent": "#ff8800"},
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
        let read = from_event(event.to_string().as_bytes()).unwrap();
        assert!(read.theme_chosen);
        assert_eq!(read.colors, "nord");
        assert_eq!(read.background, "custom");
        assert_eq!(read.custom_stops, ["#000000", "#ffffff", "#ff0000"]);
        assert!((read.custom_angle - 270.0).abs() < f64::EPSILON);
        assert_eq!(read.accent, "#ff8800");
        assert_eq!(read.interface_font, "geist-sans");
        assert_eq!(read.terminal_font, "iosevka");
        assert_eq!(read.ui_size, 112);
    }

    /// A `look.set` operation carries the whole new look; other operations carry none.
    #[test]
    fn reads_look_set_and_ignores_other_operations() {
        let set = serde_json::json!({"type": "canvas.layout.operation", "revision": 5, "op_id": "a",
            "intent": {"type": "look.set", "look": look()}, "noop": false});
        assert_eq!(
            from_event(set.to_string().as_bytes()).unwrap().colors,
            "nord"
        );
        let other = serde_json::json!({"type": "canvas.layout.operation", "revision": 6, "op_id": "b",
            "intent": {"type": "view.add"}, "noop": false});
        assert!(from_event(other.to_string().as_bytes()).is_none());
    }

    /// Errors, documents without a look, other versions and bad fields are all ignored.
    #[test]
    fn ignores_what_it_cannot_read() {
        assert!(from_event(br#"{"type":"error","error":"invalid canvas operation"}"#).is_none());
        assert!(from_event(b"not json").is_none());
        let bare = serde_json::json!({"type": "canvas.layout.snapshot", "document": {"views": []}});
        assert!(from_event(bare.to_string().as_bytes()).is_none());
        let mut newer = look();
        newer["v"] = 2.into();
        let event =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": newer}});
        assert!(from_event(event.to_string().as_bytes()).is_none());
        let mut long = look();
        long["themes"][1]["colors"] = "x".repeat(MAX_TEXT + 1).into();
        let event =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": long}});
        assert!(from_event(event.to_string().as_bytes()).is_none());
        let mut missing = look();
        missing["selected"] = "gone".into();
        let event =
            serde_json::json!({"type": "canvas.layout.snapshot", "document": {"look": missing}});
        assert!(from_event(event.to_string().as_bytes()).is_none());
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
        let read = from_event(event.to_string().as_bytes()).unwrap();
        assert!(!read.theme_chosen);
        assert_eq!(read.accent, "");
        assert_eq!(read.custom_stops, Vec::<String>::new());
    }
}
