//! Making text from other programs safe to show in a terminal.
//!
//! Process names, command lines and Unix socket paths are chosen by whoever started the process,
//! which may be another user, and can hold any character. A control character such as `ESC`
//! would reach the terminal as a command: it could recolour or clear the screen, move the
//! cursor, hide text, or rewrite the window title. Bidirectional overrides (U+202E and friends)
//! can make a name read as something else. So every such character is shown as a visible escape
//! instead (`\n`, `\x1b`, `\u{202e}`), here, where the text is read, so no display path can miss
//! one. Ordinary text, including any language's letters, passes through unchanged.

use std::borrow::Cow;
use std::fmt::Write;

/// `true` for characters a terminal would act on, or that reorder the text around them.
fn needs_escape(ch: char) -> bool {
    ch.is_control()
        || matches!(ch, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `text` with every control or text-direction character written out as an escape.
pub fn printable(text: &str) -> Cow<'_, str> {
    if !text.chars().any(needs_escape) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if needs_escape(c) && (c as u32) < 0x100 => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if needs_escape(c) => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// `true` when `name` looks like a DNS host name: letters, digits, `-`, `_` and dots only.
/// A reverse lookup's answer comes from whoever controls that address's DNS, so anything else is
/// dropped rather than shown.
pub fn is_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_terminal_commands_and_direction_overrides() {
        assert!(matches!(
            printable("firefox-bin"),
            Cow::Borrowed("firefox-bin")
        ));
        assert_eq!(printable("ünïcødé 名前"), "ünïcødé 名前");
        assert_eq!(printable("ev\u{1b}[31mil"), "ev\\x1b[31mil");
        assert_eq!(printable("a\nb\tc\rd"), "a\\nb\\tc\\rd");
        assert_eq!(printable("del\u{7f}"), "del\\x7f");
        assert_eq!(printable("c1\u{9b}31m"), "c1\\x9b31m");
        assert_eq!(printable("txt.\u{202e}exe"), "txt.\\u{202e}exe");
    }

    #[test]
    fn accepts_only_real_host_names() {
        assert!(is_host_name("lb-140-82-112-25.github.com"));
        assert!(is_host_name("_dmarc.example"));
        assert!(!is_host_name(""));
        assert!(!is_host_name("evil\u{1b}[2J.example"));
        assert!(!is_host_name("spaced name.example"));
        assert!(!is_host_name(&"a".repeat(254)));
    }
}
