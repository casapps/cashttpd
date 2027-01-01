//! NO_COLOR support and the TUI/CLI ANSI-mapped color palette (AI.md
//! PART 7 "NO_COLOR Support" / "Color Enablement Precedence" /
//! "Color Palette (TUI/CLI/GUI)"). This is a single native-terminal binary
//! (TUI + CLI only, no GUI, no served web frontend), so there is no web CSS
//! token palette here — see AI.md PART 7 "Color Palette" for that rule.

use std::io::IsTerminal;
use std::sync::OnceLock;

/// The resolved `--color` flag, recorded once at startup by
/// `crate::ui::cli` so every later `color_enabled(None)` call site honors it
/// without having to thread the flag through the whole call graph. `None`
/// means `--color auto` (or no flag at all), which falls through to the
/// `NO_COLOR`/TTY detection below.
static CLI_FORCE_COLOR: OnceLock<Option<bool>> = OnceLock::new();
static CONFIG_OUTPUT: OnceLock<crate::config::UiPreferences> = OnceLock::new();

/// Records the resolved `--color` choice for the rest of the process. Only
/// the first call takes effect — the flag is parsed once, at startup, and a
/// later caller must not be able to flip color mid-run.
pub fn set_cli_color(choice: Option<bool>) {
    let _ = CLI_FORCE_COLOR.set(choice);
}

/// Maps `--color`'s `auto` or shared truthy/falsey values to a forced setting.
/// `auto` yields `None`, i.e. detect.
pub fn parse_color_flag(value: &str) -> Option<bool> {
    crate::support::env::parse_bool(value)
}

/// ANSI 16-color indices (0-15) for TUI/CLI semantic roles.
/// `ratatui::style::Color::Indexed()` and the `ESC[38;5;{n}m` escape both
/// accept these indices directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalPalette {
    pub foreground: String,
    pub muted: String,
    pub primary: String,
    pub success: String,
    pub warning: String,
    pub error: String,
    pub info: String,
    pub border: String,
}

pub fn terminal_palette_dark() -> TerminalPalette {
    TerminalPalette {
        foreground: "15".into(),
        muted: "7".into(),
        primary: "13".into(),
        success: "10".into(),
        warning: "11".into(),
        error: "9".into(),
        info: "12".into(),
        border: "13".into(),
    }
}

pub fn terminal_palette_light() -> TerminalPalette {
    TerminalPalette {
        foreground: "0".into(),
        muted: "8".into(),
        primary: "4".into(),
        success: "2".into(),
        warning: "3".into(),
        error: "1".into(),
        info: "4".into(),
        border: "4".into(),
    }
}

/// Return true if color output should be used. CLI and TUI output MUST
/// gate on this — never a separate ad hoc `NO_COLOR` check.
///
/// Precedence: non-empty `NO_COLOR` > CLI flag > `TERM=dumb` > config file >
/// TTY auto-detection.
pub fn color_enabled(force_color: Option<bool>) -> bool {
    let forced = force_color.or_else(|| CLI_FORCE_COLOR.get().copied().flatten());
    resolve_color(
        std::env::var("NO_COLOR")
            .map(|value| !value.is_empty())
            .unwrap_or(false),
        std::env::var("TERM").is_ok_and(|value| value == "dumb"),
        forced,
        config_output().color,
        std::io::stdout().is_terminal(),
    )
}

fn resolve_color(
    no_color: bool,
    term_dumb: bool,
    force_color: Option<bool>,
    configured: Option<bool>,
    stdout_is_tty: bool,
) -> bool {
    if no_color || force_color == Some(false) {
        return false;
    }
    if term_dumb {
        return force_color == Some(true);
    }
    if let Some(forced) = force_color {
        return forced;
    }
    if let Some(configured) = configured {
        return configured;
    }
    stdout_is_tty
}

/// Returns whether emoji output is allowed by config and terminal policy.
pub fn emoji_enabled() -> bool {
    if CLI_FORCE_COLOR.get().copied().flatten() == Some(false)
        || std::env::var("NO_COLOR")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
        || std::env::var("TERM").map(|v| v == "dumb").unwrap_or(false)
        || !std::io::stdout().is_terminal()
    {
        return false;
    }
    config_output().emoji.unwrap_or(true)
}

fn config_output() -> crate::config::UiPreferences {
    *CONFIG_OUTPUT.get_or_init(|| {
        crate::config::load_ui_preferences(&crate::config::CliOverrides::default()).unwrap_or(
            crate::config::UiPreferences {
                theme: crate::config::ThemePreference::Dark,
                color: None,
                emoji: None,
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_flag_wins() {
        assert!(resolve_color(false, false, Some(true), Some(false), false));
        assert!(!resolve_color(false, false, Some(false), Some(true), true));
    }

    #[test]
    fn color_flag_values_map_to_forced_settings() {
        assert_eq!(parse_color_flag("yes"), Some(true));
        assert_eq!(parse_color_flag("YES"), Some(true));
        assert_eq!(parse_color_flag("no"), Some(false));
        assert_eq!(parse_color_flag("auto"), None);
    }

    #[test]
    fn dark_and_light_palettes_differ() {
        assert_ne!(
            terminal_palette_dark().primary,
            terminal_palette_light().primary
        );
    }

    #[test]
    fn no_color_and_dumb_terminal_precedence_match_specification() {
        assert!(!resolve_color(true, false, Some(true), Some(true), true));
        assert!(resolve_color(false, true, Some(true), Some(false), false));
        assert!(!resolve_color(false, true, None, Some(true), true));
        assert!(resolve_color(false, false, None, Some(true), false));
        assert!(!resolve_color(false, false, None, Some(false), true));
        assert!(resolve_color(false, false, None, None, true));
        assert!(!resolve_color(false, false, None, None, false));
    }
}
