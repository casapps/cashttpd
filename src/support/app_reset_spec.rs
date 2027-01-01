#[derive(Debug, PartialEq, Eq)]
pub struct AppResetRule {
    pub enabled: bool,
    pub reset_cutoff: Option<String>,
    pub reset_floor: Option<String>,
}

pub fn parse(spec: &str, parse_bool: fn(&str) -> Option<bool>) -> Result<AppResetRule, String> {
    let mut section = false;
    let mut fence = None;
    let mut in_comment = false;
    let mut reset_values = Vec::new();
    let mut cutoffs = Vec::new();
    let mut floors = Vec::new();

    for source_line in spec.lines() {
        let line = strip_html_comments(source_line, &mut in_comment);
        let trimmed = line.trim();
        let leading = line.trim_start();

        if let Some(marker) = fence {
            if leading.starts_with(marker)
                && leading.chars().take_while(|ch| *ch == marker).count() >= 3
            {
                fence = None;
            }
            continue;
        }
        if leading.starts_with("```") {
            fence = Some('`');
            continue;
        }
        if leading.starts_with("~~~") {
            fence = Some('~');
            continue;
        }

        if trimmed.starts_with('#') {
            section = trimmed == "## App reset";
            continue;
        }
        if !section {
            continue;
        }

        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let value = scalar_value(value);
        match key.trim() {
            "app_reset" => reset_values.push(parse_bool(&value)),
            "reset_cutoff" => cutoffs.push(value),
            "reset_floor" => floors.push(value),
            _ => {}
        }
    }

    let enabled = match reset_values.first().copied().flatten() {
        Some(value)
            if reset_values
                .iter()
                .all(|candidate| candidate.is_some_and(|candidate| candidate == value)) =>
        {
            value
        }
        _ => false,
    };
    let checked = if enabled {
        vec![("reset_cutoff", &cutoffs), ("reset_floor", &floors)]
    } else {
        vec![("reset_floor", &floors)]
    };
    for (name, values) in checked {
        if values.iter().any(|value| {
            !value.is_empty() && (value.len() != 12 || !value.bytes().all(|b| b.is_ascii_digit()))
        }) {
            return Err(format!("{name} must contain exactly twelve digits"));
        }
        if values.iter().any(|value| value != &values[0]) {
            return Err(format!("conflicting {name} values"));
        }
    }

    Ok(AppResetRule {
        enabled,
        reset_cutoff: enabled
            .then(|| cutoffs.into_iter().next())
            .flatten()
            .filter(|value| !value.is_empty()),
        reset_floor: floors.into_iter().next().filter(|value| !value.is_empty()),
    })
}

fn scalar_value(value: &str) -> String {
    let value = value
        .split_once('#')
        .map_or(value, |(value, _)| value)
        .trim();
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|value| value.strip_suffix('\''))
        })
        .unwrap_or(value)
        .trim()
        .to_string()
}

fn strip_html_comments(line: &str, in_comment: &mut bool) -> String {
    let mut visible = String::new();
    let mut rest = line;
    loop {
        if *in_comment {
            let Some((_, after)) = rest.split_once("-->") else {
                break;
            };
            let _ = std::mem::replace(in_comment, false);
            rest = after;
            continue;
        }
        let Some((before, after)) = rest.split_once("<!--") else {
            visible.push_str(rest);
            break;
        };
        visible.push_str(before);
        let _ = std::mem::replace(in_comment, true);
        rest = after;
    }
    visible
}

#[cfg(test)]
mod tests {
    use super::{AppResetRule, parse};

    fn parse_spec(spec: &str) -> Result<AppResetRule, String> {
        parse(spec, crate::support::env::parse_bool)
    }

    #[test]
    fn reads_reset_only_from_the_real_section() {
        assert_eq!(
            parse_spec("## Other\napp_reset: true\n\n## App reset\napp_reset: yes\nreset_cutoff: 202612310818\n").unwrap(),
            AppResetRule {
                enabled: true,
                reset_cutoff: Some("202612310818".to_string()),
                reset_floor: None,
            }
        );
    }

    #[test]
    fn ignores_code_fences_and_html_comments() {
        let spec = "## App reset\n<!-- app_reset: true -->\n```markdown\napp_reset: true\n```\napp_reset: false\n";
        assert_eq!(
            parse_spec(spec).unwrap(),
            AppResetRule {
                enabled: false,
                reset_cutoff: None,
                reset_floor: None,
            }
        );
    }

    #[test]
    fn conflicting_or_unrecognized_reset_values_turn_reset_off() {
        for value in ["app_reset: true\napp_reset: false", "app_reset: sometimes"] {
            assert!(
                !parse_spec(&format!("## App reset\n{value}\n"))
                    .unwrap()
                    .enabled
            );
        }
    }

    #[test]
    fn conflicting_reset_cutoffs_are_rejected() {
        assert!(parse_spec("## App reset\napp_reset: true\nreset_cutoff: 202612310818\nreset_cutoff: 202612310819\n").is_err());
    }

    #[test]
    fn reads_reset_floor_even_when_reset_is_off() {
        assert_eq!(
            parse_spec("## App reset\napp_reset: false\nreset_floor: 202612311211\n").unwrap(),
            AppResetRule {
                enabled: false,
                reset_cutoff: None,
                reset_floor: Some("202612311211".to_string()),
            }
        );
    }
}
