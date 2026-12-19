//! Cell formatting shared by the one-shot list commands.

/// An untrusted cell as printable ASCII: Rust `char::escape_default`, plus a
/// leading formula operator, after any ASCII spaces, as a Unicode escape.
pub fn escape(text: &str) -> String {
    let start = text.len() - text.trim_start_matches(' ').len();
    let mut cell = String::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        if at == start && matches!(c, '=' | '+' | '-' | '@') {
            cell.extend(c.escape_unicode());
        } else {
            cell.extend(c.escape_default());
        }
    }
    cell
}
