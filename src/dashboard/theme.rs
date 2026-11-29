//! Catppuccin Mocha palette and chrome styles for the SYNTRIX dashboard.

use ratatui::style::{Color, Style, Stylize};

pub const BASE: Color = Color::Rgb(30, 30, 46); // #1e1e2e
pub const MANTLE: Color = Color::Rgb(24, 24, 37); // #181825
pub const TEXT: Color = Color::Rgb(205, 214, 244); // #cdd6f4
pub const SUBTEXT0: Color = Color::Rgb(166, 173, 200); // #a6adc8
pub const OVERLAY0: Color = Color::Rgb(108, 112, 134); // #6c7086
pub const SURFACE0: Color = Color::Rgb(49, 50, 68); // #313244
pub const SURFACE1: Color = Color::Rgb(69, 71, 90); // #45475a
pub const BLUE: Color = Color::Rgb(137, 180, 250); // #89b4fa
pub const MAUVE: Color = Color::Rgb(203, 166, 247); // #cba6f7
pub const GREEN: Color = Color::Rgb(166, 227, 161); // #a6e3a1
pub const RED: Color = Color::Rgb(243, 139, 168); // #f38ba8
pub const PEACH: Color = Color::Rgb(250, 179, 135); // #fab387
pub const YELLOW: Color = Color::Rgb(249, 226, 175); // #f9e2af
pub const TEAL: Color = Color::Rgb(148, 226, 213); // #94e2d5

/// Full-frame background style; widgets painted on top patch through it.
pub fn background() -> Style {
    Style::default().bg(BASE)
}

/// Rounded pane border: highlighted while the pane has focus.
pub fn border(focused: bool) -> Style {
    Style::default().fg(if focused { BLUE } else { SURFACE1 })
}

/// Pane title: mauve while focused, dim otherwise.
pub fn pane_title(focused: bool) -> Style {
    Style::default()
        .fg(if focused { MAUVE } else { OVERLAY0 })
        .bold()
}
