//! Human-readable formatting helpers for user-facing surfaces (AI.md PART 7
//! "Human-Readable Values (User-Facing Output)"). GUI/TUI/CLI pretty output
//! calls these; machine surfaces (`--json`, `--plain`, log files) keep raw
//! base units and never call into this module.

use crate::common::i18n::{format_count, format_number, plural};

fn plural_count(name: &str, count: u64) -> String {
    let localized = format_count(count);
    plural(
        &format!("format.{name}"),
        count,
        &[("count", localized.as_str())],
    )
}

/// Format a duration in whole seconds as the largest fitting unit, at most
/// two units, with correct singular/plural: `1 second`, `45 seconds`,
/// `3 minutes`, `2 minutes 5 seconds`, `2 hours`, `1 hour 30 minutes`,
/// `3 days 4 hours`.
pub fn duration(total_seconds: u64) -> String {
    fn unit(n: u64, name: &str) -> String {
        plural_count(name, n)
    }

    if total_seconds < 60 {
        return unit(total_seconds, "seconds");
    }

    let minutes = total_seconds / 60;
    let seconds = total_seconds % 60;
    if minutes < 60 {
        return if seconds == 0 {
            unit(minutes, "minutes")
        } else {
            format!("{} {}", unit(minutes, "minutes"), unit(seconds, "seconds"))
        };
    }

    let hours = minutes / 60;
    let rem_minutes = minutes % 60;
    if hours < 24 {
        return if rem_minutes == 0 {
            unit(hours, "hours")
        } else {
            format!("{} {}", unit(hours, "hours"), unit(rem_minutes, "minutes"))
        };
    }

    let days = hours / 24;
    let rem_hours = hours % 24;
    if rem_hours == 0 {
        unit(days, "days")
    } else {
        format!("{} {}", unit(days, "days"), unit(rem_hours, "hours"))
    }
}

/// Format a byte count on 1024 boundaries with full unit names, at most one
/// decimal place, dropping a trailing `.0`: `1 byte`, `512 bytes`,
/// `1 kilobyte`, `2.5 megabytes`, `5 gigabytes`, `1.2 terabytes`.
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "kilobytes", "megabytes", "gigabytes", "terabytes"];

    if bytes < 1024 {
        return plural_count("bytes", bytes);
    }

    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }

    let mut rounded = (value * 10.0).round() / 10.0;
    // Rounding to one decimal can push the value back up onto the next
    // boundary (1048575 bytes divides to 1023.999 KB, which rounds to
    // 1024.0). Without this step it would render as "1024 kilobytes" instead
    // of "1 megabyte", breaking the largest-fitting-unit rule for a one-byte
    // window below every boundary.
    if rounded >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
        rounded = (value * 10.0).round() / 10.0;
    }

    let number = if (rounded - rounded.trunc()).abs() < f64::EPSILON {
        format_count(rounded.trunc() as u64)
    } else {
        format_number(rounded, 1)
    };
    let category_count = if rounded == 1.0 {
        1
    } else {
        rounded.ceil() as u64
    };
    plural(
        &format!("format.{}", UNITS[idx]),
        category_count,
        &[("count", number.as_str())],
    )
}

/// Format an integer count with the current locale's grouping separator and
/// digits.
pub fn count(n: u64) -> String {
    format_count(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_formats() {
        assert_eq!(duration(1), plural_count("seconds", 1));
        assert_eq!(duration(45), plural_count("seconds", 45));
        assert_eq!(duration(180), plural_count("minutes", 3));
        assert_eq!(
            duration(125),
            format!(
                "{} {}",
                plural_count("minutes", 2),
                plural_count("seconds", 5)
            )
        );
        assert_eq!(duration(7200), plural_count("hours", 2));
        assert_eq!(
            duration(5400),
            format!(
                "{} {}",
                plural_count("hours", 1),
                plural_count("minutes", 30)
            )
        );
        assert_eq!(duration(4 * 3600), plural_count("hours", 4));
        assert_eq!(
            duration(3 * 86400 + 4 * 3600),
            format!("{} {}", plural_count("days", 3), plural_count("hours", 4))
        );
    }

    #[test]
    fn size_formats() {
        assert_eq!(size(1), plural_count("bytes", 1));
        assert_eq!(size(512), plural_count("bytes", 512));
        assert_eq!(size(1024), plural_count("kilobytes", 1));
        let number = format_number(2.5, 1);
        assert_eq!(
            size(1024 * 1024 * 5 / 2),
            plural("format.megabytes", 3, &[("count", number.as_str())])
        );
        assert_eq!(
            size(5u64 * 1024 * 1024 * 1024),
            plural_count("gigabytes", 5)
        );
    }

    /// One byte below each boundary the division leaves a value that rounds
    /// up to exactly 1024, which must carry into the next unit rather than
    /// render as "1024 kilobytes".
    #[test]
    fn size_carries_into_the_next_unit_when_rounding_hits_the_boundary() {
        assert_eq!(size(1024 * 1024 - 1), plural_count("megabytes", 1));
        assert_eq!(size(1024 * 1024 * 1024 - 1), plural_count("gigabytes", 1));
        assert_eq!(size(1024u64.pow(4) - 1), plural_count("terabytes", 1));
        // The largest unit has nowhere to carry to, so it keeps accumulating
        // rather than inventing a petabyte row.
        assert_eq!(size(u64::MAX), plural_count("terabytes", 16_777_216));
    }

    #[test]
    fn count_formats() {
        assert_eq!(count(12847), format_count(12847));
        assert_eq!(count(999), format_count(999));
        assert_eq!(count(1000), format_count(1000));
    }
}
