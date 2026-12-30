use std::collections::BTreeSet;
use std::sync::OnceLock;

use serde_json::Value;

const CATALOGS: [&str; 6] = [
    include_str!("../../data/locales/en.json"),
    include_str!("../../data/locales/es.json"),
    include_str!("../../data/locales/fr.json"),
    include_str!("../../data/locales/de.json"),
    include_str!("../../data/locales/it.json"),
    include_str!("../../data/locales/ar.json"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Locale {
    En,
    Es,
    Fr,
    De,
    It,
    Ar,
}

impl Locale {
    pub const ALL: [Self; 6] = [Self::En, Self::Es, Self::Fr, Self::De, Self::It, Self::Ar];

    pub fn current() -> Self {
        for variable in ["LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"] {
            if let Ok(value) = std::env::var(variable)
                && let Some(locale) = Self::parse(&value)
            {
                return locale;
            }
        }
        Self::En
    }

    pub fn parse(value: &str) -> Option<Self> {
        let language = value
            .split(['_', '-', '.', '@', ':'])
            .next()?
            .to_ascii_lowercase();
        match language.as_str() {
            "en" => Some(Self::En),
            "es" => Some(Self::Es),
            "fr" => Some(Self::Fr),
            "de" => Some(Self::De),
            "it" => Some(Self::It),
            "ar" => Some(Self::Ar),
            _ => None,
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Es => "es",
            Self::Fr => "fr",
            Self::De => "de",
            Self::It => "it",
            Self::Ar => "ar",
        }
    }

    pub const fn direction(self) -> &'static str {
        if matches!(self, Self::Ar) {
            "rtl"
        } else {
            "ltr"
        }
    }

    fn index(self) -> usize {
        match self {
            Self::En => 0,
            Self::Es => 1,
            Self::Fr => 2,
            Self::De => 3,
            Self::It => 4,
            Self::Ar => 5,
        }
    }
}

fn catalog(locale: Locale) -> &'static Value {
    static VALUES: OnceLock<Vec<Value>> = OnceLock::new();
    let values = VALUES.get_or_init(|| {
        CATALOGS
            .iter()
            .map(|raw| serde_json::from_str(raw).unwrap_or(Value::Null))
            .collect()
    });
    &values[locale.index()]
}

fn at_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .try_fold(value, |current, part| current.get(part))
}

fn string_at(locale: Locale, key: &str) -> Option<&'static str> {
    at_path(catalog(locale), key)?.as_str()
}

pub fn text(key: &str) -> &'static str {
    string_at(Locale::current(), key).unwrap_or_else(|| panic!("missing localization key: {key}"))
}

pub fn message(key: &str, vars: &[(&str, &str)]) -> String {
    interpolate(text(key), vars)
}

fn interpolate(template: &str, vars: &[(&str, &str)]) -> String {
    let mut output = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        output.push_str(&rest[..start]);
        let Some(end_rel) = rest[start + 1..].find('}') else {
            output.push_str(&rest[start..]);
            return output;
        };
        let end = start + 1 + end_rel;
        let name = &rest[start + 1..end];
        let replacement = vars
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| *value)
            .unwrap_or_else(|| panic!("missing localization placeholder: {name}"));
        output.push_str(replacement);
        rest = &rest[end + 1..];
    }
    output.push_str(rest);
    output
}

pub fn plural(name: &str, count: u64, vars: &[(&str, &str)]) -> String {
    let locale = Locale::current();
    let category = plural_category(locale, count);
    let key = format!("plurals.{name}.{category}");
    let template =
        string_at(locale, &key).unwrap_or_else(|| panic!("missing localization key: {key}"));
    let count_string = count.to_string();
    let mut all_vars = vec![("count", count_string.as_str())];
    for (name, value) in vars {
        if let Some(existing) = all_vars.iter_mut().find(|(key, _)| key == name) {
            existing.1 = value;
        } else {
            all_vars.push((name, value));
        }
    }
    interpolate(template, &all_vars)
}

fn plural_category(locale: Locale, count: u64) -> &'static str {
    match locale {
        Locale::Ar => match count {
            0 => "zero",
            1 => "one",
            2 => "two",
            n if (3..=10).contains(&(n % 100)) => "few",
            n if (11..=99).contains(&(n % 100)) => "many",
            _ => "other",
        },
        Locale::Es | Locale::Fr | Locale::It if count > 0 && count % 1_000_000 == 0 => "many",
        Locale::Fr if count <= 1 => "one",
        _ if count == 1 => "one",
        _ => "other",
    }
}

pub fn format_count(value: u64) -> String {
    format_number(value as f64, 0)
}

pub fn format_number(value: f64, fraction_digits: usize) -> String {
    let locale = Locale::current();
    let format = at_path(catalog(locale), "format").unwrap_or(&Value::Null);
    let digits = format
        .get("digits")
        .and_then(Value::as_str)
        .unwrap_or("0123456789");
    let group = format
        .get("group_separator")
        .and_then(Value::as_str)
        .unwrap_or(",");
    let decimal = format
        .get("decimal_separator")
        .and_then(Value::as_str)
        .unwrap_or(".");
    let raw = format!("{value:.fraction_digits$}");
    let (whole, fraction) = raw.split_once('.').unwrap_or((&raw, ""));
    let negative = whole.starts_with('-');
    let numbers = whole.trim_start_matches('-');
    let mut grouped = String::new();
    for (index, ch) in numbers.chars().enumerate() {
        if index > 0 && (numbers.len() - index) % 3 == 0 {
            grouped.push_str(group);
        }
        grouped.push(ch);
    }
    if negative {
        grouped.insert(0, '-');
    }
    let ascii = if fraction.is_empty() {
        grouped
    } else {
        format!("{grouped}{decimal}{fraction}")
    };
    ascii
        .chars()
        .map(|ch| {
            ch.to_digit(10)
                .and_then(|d| digits.chars().nth(d as usize))
                .unwrap_or(ch)
        })
        .collect()
}

pub fn format_datetime(timestamp: i64) -> String {
    format_timestamp(timestamp, "datetime")
}

fn format_timestamp(timestamp: i64, kind: &str) -> String {
    let locale = Locale::current();
    let pattern = at_path(catalog(locale), &format!("format.{kind}"))
        .and_then(Value::as_str)
        .unwrap_or("%Y-%m-%d %H:%M:%S");
    let zoned = jiff::Timestamp::from_second(timestamp)
        .ok()
        .map(|value| value.to_zoned(jiff::tz::TimeZone::system()));
    let Some(zoned) = zoned else {
        return timestamp.to_string();
    };
    let months = string_array(locale, "format.months");
    let months_short = string_array(locale, "format.months_short");
    let days = string_array(locale, "format.days");
    let days_short = string_array(locale, "format.days_short");
    let weekday = zoned.weekday().to_sunday_zero_offset() as usize;
    let mut out = String::new();
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let Some(code) = chars.next() else {
            break;
        };
        let month = zoned.month() as usize - 1;
        let value = match code {
            '%' => "%".to_owned(),
            'Y' => format!("{:04}", zoned.year()),
            'y' => format!("{:02}", zoned.year().rem_euclid(100)),
            'm' => format!("{:02}", zoned.month()),
            'd' => format!("{:02}", zoned.day()),
            'e' => format!("{}", zoned.day()),
            'H' => format!("{:02}", zoned.hour()),
            'I' => format!("{:02}", (zoned.hour() + 11) % 12 + 1),
            'M' => format!("{:02}", zoned.minute()),
            'S' => format!("{:02}", zoned.second()),
            'B' => months.get(month).cloned().unwrap_or_default(),
            'b' => months_short.get(month).cloned().unwrap_or_default(),
            'A' => days.get(weekday).cloned().unwrap_or_default(),
            'a' => days_short.get(weekday).cloned().unwrap_or_default(),
            'p' => string_array(locale, "format.am_pm")
                .get(usize::from(zoned.hour() >= 12))
                .cloned()
                .unwrap_or_default(),
            'Z' => zoned.strftime("%Z").to_string(),
            'z' => zoned.strftime("%z").to_string(),
            other => format!("%{other}"),
        };
        out.push_str(&value);
    }
    let digits = at_path(catalog(locale), "format.digits")
        .and_then(Value::as_str)
        .unwrap_or("0123456789");
    out.chars()
        .map(|ch| {
            ch.to_digit(10)
                .and_then(|d| digits.chars().nth(d as usize))
                .unwrap_or(ch)
        })
        .collect()
}

fn string_array(locale: Locale, path: &str) -> Vec<String> {
    at_path(catalog(locale), path)
        .and_then(Value::as_array)
        .map(|array| {
            array
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub fn validate_catalogs() -> Result<(), String> {
    let parsed: Vec<Value> = CATALOGS
        .iter()
        .map(|raw| serde_json::from_str(raw).map_err(|error| format!("catalog JSON: {error}")))
        .collect::<Result<_, _>>()?;
    let categories: [&[&str]; 6] = [
        &["one", "other"],
        &["one", "many", "other"],
        &["one", "many", "other"],
        &["one", "other"],
        &["one", "many", "other"],
        &["zero", "one", "two", "few", "many", "other"],
    ];
    let baseline = message_paths(&parsed[0], "", true);
    for (index, catalog) in parsed.iter().enumerate() {
        let lang = Locale::ALL[index].code();
        for field in ["language", "name", "native_name", "direction", "version"] {
            if catalog
                .pointer(&format!("/meta/{field}"))
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                return Err(format!("{lang}: invalid meta.{field}"));
            }
        }
        if catalog.pointer("/meta/language").and_then(Value::as_str) != Some(lang)
            || catalog.pointer("/meta/direction").and_then(Value::as_str)
                != Some(Locale::ALL[index].direction())
        {
            return Err(format!("{lang}: inconsistent locale metadata"));
        }
        if message_paths(catalog, "", true) != baseline {
            return Err(format!("{lang}: message keys differ from en"));
        }
        for field in ["date", "time", "datetime"] {
            if catalog
                .pointer(&format!("/format/{field}"))
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            {
                return Err(format!("{lang}: missing format.{field}"));
            }
        }
        for (field, length) in [
            ("months", 12),
            ("months_short", 12),
            ("days", 7),
            ("days_short", 7),
            ("am_pm", 2),
        ] {
            if catalog
                .pointer(&format!("/format/{field}"))
                .and_then(Value::as_array)
                .is_none_or(|values| {
                    values.len() != length
                        || values
                            .iter()
                            .any(|value| value.as_str().is_none_or(str::is_empty))
                })
            {
                return Err(format!("{lang}: invalid format.{field}"));
            }
        }
        if catalog
            .pointer("/format/digits")
            .and_then(Value::as_str)
            .is_none_or(|digits| digits.chars().count() != 10)
        {
            return Err(format!("{lang}: invalid format.digits"));
        }
        for key in &baseline {
            if key.starts_with("plurals.") {
                continue;
            }
            let left = at_path(&parsed[0], key).ok_or_else(|| format!("en: missing {key}"))?;
            let right = at_path(catalog, key).ok_or_else(|| format!("{lang}: missing {key}"))?;
            match (left, right) {
                (Value::String(left), Value::String(right)) => {
                    if placeholders(left) != placeholders(right) {
                        return Err(format!("{lang}: placeholder mismatch at {key}"));
                    }
                }
                (Value::Array(left), Value::Array(right)) if left.len() == right.len() => {
                    for (left, right) in left.iter().zip(right) {
                        let (Some(left), Some(right)) = (left.as_str(), right.as_str()) else {
                            return Err(format!("{lang}: invalid string array at {key}"));
                        };
                        if placeholders(left) != placeholders(right) {
                            return Err(format!("{lang}: placeholder mismatch at {key}"));
                        }
                    }
                }
                _ => return Err(format!("{lang}: invalid value type at {key}")),
            }
        }
        for key in plural_groups(catalog) {
            let group = at_path(catalog, &key)
                .and_then(Value::as_object)
                .ok_or_else(|| format!("{lang}: invalid {key}"))?;
            let reference = at_path(&parsed[0], &key)
                .and_then(Value::as_object)
                .ok_or_else(|| format!("en: invalid {key}"))?;
            let expected = reference
                .get("other")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("en: missing {key}.other"))?;
            let mut expected_placeholders = placeholders(expected);
            expected_placeholders.remove("count");
            let mut checked_categories = categories[index].to_vec();
            if group.contains_key("zero") && !checked_categories.contains(&"zero") {
                checked_categories.push("zero");
            }
            for category in checked_categories {
                let value = group
                    .get(category)
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("{lang}: missing {key}.{category}"))?;
                let mut found = placeholders(value);
                found.remove("count");
                if found != expected_placeholders {
                    return Err(format!("{lang}: placeholder mismatch at {key}.{category}"));
                }
            }
            for category in group.keys() {
                if !categories[index].contains(&category.as_str()) && category != "zero" {
                    return Err(format!(
                        "{lang}: unsupported plural category {key}.{category}"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn placeholders(value: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = value;
    while let Some(start) = rest.find('{') {
        let Some(end) = rest[start + 1..].find('}') else {
            break;
        };
        names.insert(rest[start + 1..start + 1 + end].to_owned());
        rest = &rest[start + 2 + end..];
    }
    names
}
fn message_paths(value: &Value, prefix: &str, skip_plural_categories: bool) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    if let Some(object) = value.as_object() {
        for (key, child) in object {
            let path = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            if skip_plural_categories && path.starts_with("plurals.") && child.is_object() {
                paths.insert(path);
            } else if child.is_object() {
                paths.extend(message_paths(child, &path, skip_plural_categories));
            } else {
                paths.insert(path);
            }
        }
    }
    paths
}
fn plural_groups(value: &Value) -> Vec<String> {
    let mut groups = Vec::new();
    if let Some(plurals) = value.get("plurals") {
        collect_plural_groups(plurals, "plurals", &mut groups);
    }
    groups
}
fn collect_plural_groups(value: &Value, prefix: &str, groups: &mut Vec<String>) {
    let Some(object) = value.as_object() else {
        return;
    };
    if object.values().all(Value::is_string) {
        groups.push(prefix.to_owned());
        return;
    }
    for (key, value) in object {
        collect_plural_groups(value, &format!("{prefix}.{key}"), groups);
    }
}

#[cfg(test)]
mod tests {
    use super::{Locale, plural_category, validate_catalogs};

    #[test]
    fn shipped_catalogs_have_matching_keys_and_placeholders() {
        assert_eq!(validate_catalogs(), Ok(()));
    }

    #[test]
    fn plural_categories_follow_each_shipped_locale() {
        assert_eq!(plural_category(Locale::En, 1), "one");
        assert_eq!(plural_category(Locale::En, 0), "other");
        assert_eq!(plural_category(Locale::Fr, 0), "one");
        assert_eq!(plural_category(Locale::Es, 1_000_000), "many");
        assert_eq!(plural_category(Locale::Fr, 1_000_000), "many");
        assert_eq!(plural_category(Locale::It, 1_000_000), "many");
        assert_eq!(plural_category(Locale::It, 2), "other");
        assert_eq!(plural_category(Locale::Ar, 0), "zero");
        assert_eq!(plural_category(Locale::Ar, 2), "two");
        assert_eq!(plural_category(Locale::Ar, 7), "few");
        assert_eq!(plural_category(Locale::Ar, 17), "many");
        assert_eq!(plural_category(Locale::Ar, 102), "other");
    }
}
