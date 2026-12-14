//! Resolves numeric user IDs to user names from `/etc/passwd`.
//!
//! Only local accounts are covered: users from LDAP, SSSD, or other NSS sources are not in
//! `/etc/passwd`, and callers fall back to showing the bare UID for them.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Parses `/etc/passwd`-format text (`name:password:uid:gid:...`) into a UID-to-name map.
///
/// Blank, comment, and malformed lines are skipped. If two names share a UID, the first wins,
/// matching how `getpwuid` resolves it.
fn parse_passwd(text: &str) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let (Some(name), Some(_password), Some(uid)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if let Ok(uid) = uid.parse::<u32>() {
            names.entry(uid).or_insert_with(|| name.to_string());
        }
    }
    names
}

/// Loads the UID-to-name map from `path`, or an empty map if the file cannot be read.
pub fn load_user_names(path: &Path) -> HashMap<u32, String> {
    fs::read_to_string(path)
        .map(|text| parse_passwd(&text))
        .unwrap_or_default()
}

/// Formats a UID for display as `name (uid)`, or just the number when the name is unknown.
pub fn format_user(names: &HashMap<u32, String>, uid: u32) -> String {
    match names.get(&uid) {
        Some(name) => format!("{name} ({uid})"),
        None => uid.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd_and_skips_junk_lines() {
        let text = "\
# comment
root:x:0:0:root:/root:/bin/bash

alice:x:1000:1000::/home/alice:/bin/bash
broken-line
toor:x:0:0:duplicate root:/root:/bin/sh
";
        let names = parse_passwd(text);
        assert_eq!(names.get(&0).map(String::as_str), Some("root"));
        assert_eq!(names.get(&1000).map(String::as_str), Some("alice"));
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn formats_known_and_unknown_uids() {
        let names = parse_passwd("root:x:0:0::/root:/bin/sh\n");
        assert_eq!(format_user(&names, 0), "root (0)");
        assert_eq!(format_user(&names, 4242), "4242");
    }
}
