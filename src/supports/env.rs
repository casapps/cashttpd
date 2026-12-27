//! Environment and user-input value parsing (AI.md PART 7).

pub(crate) const TRUTHY: &[&str] = &[
    "1",
    "y",
    "t",
    "yes",
    "true",
    "on",
    "ok",
    "okay",
    "enable",
    "enabled",
    "yep",
    "yup",
    "yeah",
    "ja",
    "aye",
    "si",
    "oui",
    "da",
    "hai",
    "affirmative",
    "accept",
    "allow",
    "grant",
    "agree",
    "approve",
    "confirm",
    "permit",
    "include",
    "active",
    "sure",
    "totally",
    "always",
];

pub(crate) const FALSEY: &[&str] = &[
    "0", "n", "f", "no", "false", "off", "disable", "disabled", "nope", "nah", "nay", "nee", "nix",
    "nein", "non", "niet", "iie", "lie", "negative", "reject", "block", "revoke", "deny",
    "disagree", "decline", "cancel", "forbid", "exclude", "inactive", "noway", "never", "none",
];

/// Shared boolean words for CLI completion and other value suggestions.
pub(crate) fn boolean_words() -> impl Iterator<Item = &'static str> {
    TRUTHY.iter().chain(FALSEY.iter()).copied()
}

/// Returns whether a trimmed, case-insensitive value is in the truthy list.
pub fn truthy(value: &str) -> bool {
    TRUTHY.contains(&value.trim().to_ascii_lowercase().as_str())
}

/// Returns whether a trimmed, case-insensitive value is in the falsey list.
pub fn falsey(value: &str) -> bool {
    FALSEY.contains(&value.trim().to_ascii_lowercase().as_str())
}

/// Parses the shared truthy/falsey words, preserving unknown and empty values.
pub fn parse_bool(value: &str) -> Option<bool> {
    if truthy(value) {
        Some(true)
    } else if falsey(value) {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{falsey, parse_bool, truthy};

    #[test]
    fn parses_every_truthy_word_case_insensitively_and_trimmed() {
        for word in [
            "1",
            "y",
            "t",
            "yes",
            "true",
            "on",
            "ok",
            "okay",
            "enable",
            "enabled",
            "yep",
            "yup",
            "yeah",
            "ja",
            "aye",
            "si",
            "oui",
            "da",
            "hai",
            "affirmative",
            "accept",
            "allow",
            "grant",
            "agree",
            "approve",
            "confirm",
            "permit",
            "include",
            "active",
            "sure",
            "totally",
            "always",
        ] {
            assert!(truthy(word), "{word}");
            assert_eq!(
                parse_bool(&format!("  {}  ", word.to_ascii_uppercase())),
                Some(true)
            );
        }
    }

    #[test]
    fn parses_every_falsey_word_case_insensitively_and_trimmed() {
        for word in [
            "0", "n", "f", "no", "false", "off", "disable", "disabled", "nope", "nah", "nay",
            "nee", "nix", "nein", "non", "niet", "iie", "lie", "negative", "reject", "block",
            "revoke", "deny", "disagree", "decline", "cancel", "forbid", "exclude", "inactive",
            "noway", "never", "none",
        ] {
            assert!(falsey(word), "{word}");
            assert_eq!(
                parse_bool(&format!("  {}  ", word.to_ascii_uppercase())),
                Some(false)
            );
        }
    }

    #[test]
    fn empty_and_unrecognized_values_are_not_boolean_values() {
        for value in ["", "  ", "sometimes"] {
            assert_eq!(parse_bool(value), None);
        }
    }
}
