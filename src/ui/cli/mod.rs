//! CLI-style plain output surface — used for `--daemon` and non-interactive
//! fallback (AI.md PART 3), and the `serve` subcommand entry point (AI.md
//! PART 14 "Runtime Model": `serve` always forces CLI mode).

use clap::builder::TypedValueParser;
use clap::error::{ContextKind, ErrorKind};
use clap::parser::ValueSource;
use clap::{Arg, ArgAction, Command, ValueHint};
use clap_complete::Shell;
use std::io::Write;
use std::str::FromStr;

/// Builds the top-level flag/subcommand grammar for the CLI-style surface
/// (IDEA.md "CLI flags (full reference)"). Uses clap's builder API rather
/// than `features = ["derive"]`; the builder keeps this server's command
/// grammar explicit while still getting `--help`/`-h` and
/// per-subcommand help generated for free instead of hand-rolled
/// `std::env::args()` scanning. `--version` keeps its own hand-written
/// output (embedded build metadata), so clap's automatic version flag is
/// disabled here and replaced below with an equivalent `--version`/`-v`
/// arg (AI.md "Standard CLI Flags" — `-v` is the required short form) that
/// this module's own handler renders.
fn help_template() -> String {
    format!(
        "{{before-help}}{{about-with-newline}}{} {{usage}}\n\n{{all-args}}{{after-help}}\n",
        crate::common::i18n::text("cli.help_sections.usage")
    )
}

fn help_arg() -> Arg {
    Arg::new("help")
        .short('h')
        .long("help")
        .help(crate::common::i18n::text("cli.help_sections.help"))
        .action(ArgAction::Help)
        .global(true)
}

fn cli() -> Command {
    Command::new("cashttpd")
        .about(crate::common::i18n::text("cli.about"))
        .disable_version_flag(true)
        .disable_help_flag(true)
        .help_template(help_template())
        .next_help_heading(crate::common::i18n::text("cli.help_sections.options"))
        .subcommand_help_heading(crate::common::i18n::text("cli.help_sections.commands"))
        .arg(help_arg())
        .arg(
            Arg::new("__complete")
                .long("__complete")
                .value_names([
                    crate::common::i18n::text("cli.value.shell"),
                    crate::common::i18n::text("cli.value.line"),
                ])
                .num_args(2)
                .hide(true),
        )
        .arg(
            Arg::new("version")
                .long("version")
                .short('v')
                .help(crate::common::i18n::text("cli.version.help"))
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("config-test")
                .long("config-test")
                .short('t')
                .help(crate::common::i18n::text("cli.config_test.help"))
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .value_name(crate::common::i18n::text("cli.value.config_file"))
                .value_hint(ValueHint::FilePath)
                .value_parser(clap::value_parser!(std::path::PathBuf))
                .global(true),
        )
        .arg(
            Arg::new("licenses")
                .long("licenses")
                .alias("credits")
                .help(crate::common::i18n::text("cli.licenses.help"))
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("shell")
                .long("shell")
                .value_names([
                    crate::common::i18n::text("cli.value.action"),
                    crate::common::i18n::text("cli.value.shell"),
                ])
                .num_args(1..=2)
                .global(true)
                .help(crate::common::i18n::text("cli.shell.help")),
        )
        .arg(color_arg())
        .arg(debug_arg())
        .arg(
            Arg::new("quiet")
                .long("quiet")
                .help(crate::common::i18n::text("cli.quiet.help"))
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("daemon")
                .long("daemon")
                .help(crate::common::i18n::text("cli.daemon.help"))
                .action(ArgAction::SetTrue),
        )
        .subcommand(
            Command::new("serve")
                .about(crate::common::i18n::text("cli.serve.about"))
                .help_template(help_template())
                .next_help_heading(crate::common::i18n::text("cli.help_sections.options"))
                .arg(
                    Arg::new("quiet")
                        .long("quiet")
                        .help(crate::common::i18n::text("cli.serve.quiet.help"))
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("listen")
                        .long("listen")
                        .value_name(crate::common::i18n::text("cli.value.address")),
                )
                .arg(
                    Arg::new("port")
                        .long("port")
                        .value_name(crate::common::i18n::text("cli.value.port"))
                        .value_parser(clap::value_parser!(u16)),
                )
                .arg(
                    Arg::new("dir")
                        .long("dir")
                        .value_name(crate::common::i18n::text("cli.value.directory"))
                        .value_hint(ValueHint::DirPath)
                        .value_parser(clap::value_parser!(std::path::PathBuf)),
                )
                .arg(
                    Arg::new("fqdn")
                        .long("fqdn")
                        .value_name(crate::common::i18n::text("cli.value.fqdn")),
                )
                .arg(
                    Arg::new("log")
                        .long("log")
                        .value_name(crate::common::i18n::text("cli.value.directory"))
                        .value_hint(ValueHint::DirPath)
                        .value_parser(clap::value_parser!(std::path::PathBuf)),
                )
                .arg(color_arg())
                .arg(debug_arg()),
        )
}

/// The universal `--debug` flag (AI.md "Standard CLI Flags" — Universal Flags
/// apply to ALL binaries, so it must parse at the top level too, not only on
/// `serve`). Declared identically on both so it is accepted on either side of
/// the subcommand, exactly like `--color`.
///
/// No downstream wiring is needed: `crate::server::parse_cli_overrides`
/// scans the raw argv positionally and already picks `--debug` up wherever it
/// appears.
fn debug_arg() -> Arg {
    Arg::new("debug")
        .long("debug")
        .help(crate::common::i18n::text("cli.debug.help"))
        .action(ArgAction::SetTrue)
}

/// The standard three-value `--color` flag, declared identically at the top
/// level and on `serve` so it is accepted on either side of the subcommand.
/// There is deliberately no `--no-color`: `--color no` and the `NO_COLOR`
/// environment variable are the two documented ways to turn color off.
fn color_arg() -> Arg {
    Arg::new("color")
        .long("color")
        .value_name(crate::common::i18n::text("cli.value.when"))
        .default_value("auto")
        .value_parser(
            clap::builder::StringValueParser::new().try_map(|value: String| {
                let normalized = value.trim().to_ascii_lowercase();
                if normalized == "auto" || crate::support::env::parse_bool(&normalized).is_some() {
                    Ok(normalized)
                } else {
                    Err(clap::Error::raw(
                        clap::error::ErrorKind::ValueValidation,
                        crate::common::i18n::text("cli.color.invalid"),
                    ))
                }
            }),
        )
        .help(crate::common::i18n::text("cli.color.help"))
}

/// Entry point for CLI-style mode.
pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    std::process::exit(run_with_args(&args));
}

/// The binary name as actually invoked, taken from `argv[0]`.
///
/// AI.md "Output Rules" requires help and version output to show the actual
/// invoked binary name, so a renamed or symlinked binary must not keep
/// announcing itself as `cashttpd`. clap derives usage lines from `argv[0]`
/// already; this covers the hand-written `--version` and `--licenses` output.
fn invoked_name(args: &[String]) -> String {
    args.first()
        .map(std::path::Path::new)
        .and_then(std::path::Path::file_name)
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| env!("CARGO_PKG_NAME").to_string())
}

fn localized_build_date() -> String {
    match crate::support::version::BUILD_EPOCH.parse::<i64>() {
        Ok(timestamp) if timestamp > 0 => crate::common::i18n::format_datetime(timestamp),
        _ => crate::common::i18n::text("common.not_available").to_string(),
    }
}

fn error_context(error: &clap::Error, kind: ContextKind) -> String {
    error.get(kind).map(ToString::to_string).unwrap_or_default()
}

fn localized_cli_error(error: &clap::Error) -> String {
    let argument = error_context(error, ContextKind::InvalidArg);
    let command = error_context(error, ContextKind::InvalidSubcommand);
    let value = error_context(error, ContextKind::InvalidValue);
    let detail = match error.kind() {
        ErrorKind::UnknownArgument => crate::common::i18n::message(
            "cli.parse_error.unknown_argument",
            &[("argument", &argument)],
        ),
        ErrorKind::InvalidSubcommand => crate::common::i18n::message(
            "cli.parse_error.invalid_subcommand",
            &[("command", &command)],
        ),
        ErrorKind::InvalidValue if value.is_empty() => crate::common::i18n::message(
            "cli.parse_error.missing_value",
            &[("argument", &argument)],
        ),
        ErrorKind::InvalidValue => crate::common::i18n::message(
            "cli.parse_error.invalid_value",
            &[("argument", &argument), ("value", &value)],
        ),
        ErrorKind::ValueValidation => crate::common::i18n::text("cli.color.invalid").to_string(),
        ErrorKind::MissingRequiredArgument => crate::common::i18n::message(
            "cli.parse_error.missing_required",
            &[("argument", &argument)],
        ),
        ErrorKind::TooManyValues => crate::common::i18n::message(
            "cli.parse_error.too_many_values",
            &[("argument", &argument)],
        ),
        ErrorKind::TooFewValues => crate::common::i18n::message(
            "cli.parse_error.too_few_values",
            &[("argument", &argument)],
        ),
        ErrorKind::ArgumentConflict => {
            let prior = error_context(error, ContextKind::PriorArg);
            let arguments = [argument.as_str(), prior.as_str()]
                .into_iter()
                .filter(|value| !value.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            crate::common::i18n::message(
                "cli.parse_error.argument_conflict",
                &[("arguments", &arguments)],
            )
        }
        ErrorKind::NoEquals => {
            crate::common::i18n::message("cli.parse_error.no_equals", &[("argument", &argument)])
        }
        _ => crate::common::i18n::text("cli.parse_error.invalid_arguments").to_string(),
    };
    format!(
        "{detail}\n{}",
        crate::common::i18n::text("cli.parse_error.try_help")
    )
}

/// Dispatch logic split out from `run()` so it is unit testable without
/// invoking `std::process::exit` on the test process itself — `run()`
/// remains the real entry point and still exits with the code this
/// returns. The `serve` branch is intentionally not covered by unit tests
/// here since it starts a real listener; `server::run` and
/// `server::parse_serve_options` have their own direct unit tests instead.
/// `args` includes the program name at index 0, matching `std::env::args()`
/// and clap's own expected `argv` shape.
fn run_with_args(args: &[String]) -> i32 {
    let matches = match cli().try_get_matches_from(args) {
        Ok(matches) => matches,
        Err(err) => {
            if err.kind() == ErrorKind::DisplayHelp {
                print!("{}", err.render());
            } else {
                eprintln!("{}", localized_cli_error(&err));
            }
            return err.exit_code();
        }
    };

    if let Some(values) = matches.get_many::<String>("__complete") {
        let values = values.map(String::as_str).collect::<Vec<_>>();
        if let [shell, line] = values.as_slice() {
            for candidate in completion_candidates(shell, line) {
                println!("{candidate}");
            }
        }
        return 0;
    }

    // `--color` is resolved before anything is printed, so even `--version`
    // and clap's own error output obey it. The subcommand's own occurrence
    // wins when both are given (`cashttpd --color yes serve --color no`),
    // matching how clap scopes a repeated flag.
    let color = matches
        .subcommand_matches("serve")
        .filter(|serve| serve.value_source("color") == Some(ValueSource::CommandLine))
        .and_then(|serve| serve.get_one::<String>("color"))
        .or_else(|| matches.get_one::<String>("color"))
        .map(String::as_str)
        .unwrap_or("auto");
    crate::support::color::set_cli_color(crate::support::color::parse_color_flag(color));

    if let Some(values) = matches.get_many::<String>("shell") {
        let values = values.map(String::as_str).collect::<Vec<_>>();
        return shell_action(args, &values);
    }

    // `--version` / `-v`: print version plus embedded build metadata (AI.md
    // PART 6 "Build Metadata") and exit.
    if matches.get_flag("version") {
        let site = if crate::support::version::OFFICIAL_SITE.is_empty() {
            String::new()
        } else {
            crate::common::i18n::message(
                "cli.version.site",
                &[("site", crate::support::version::OFFICIAL_SITE)],
            )
        };
        println!(
            "{}",
            crate::common::i18n::message(
                "cli.version.output",
                &[
                    ("binary", &invoked_name(args)),
                    ("version", crate::support::version::VERSION),
                    ("commit", crate::support::version::COMMIT_ID),
                    ("date", &localized_build_date()),
                    ("site", &site),
                ],
            )
        );
        return 0;
    }

    // `--licenses` / `--credits`: print the compile-time-embedded LICENSE.md
    // in full, with the version, commit ID, and build date shown alongside it
    // (AI.md PART 11 "User-Visible Attribution Surface").
    if matches.get_flag("licenses") {
        println!(
            "{}\n",
            crate::common::i18n::message(
                "cli.license.header",
                &[
                    ("binary", &invoked_name(args)),
                    ("version", crate::support::version::VERSION),
                    ("commit", crate::support::version::COMMIT_ID),
                    ("date", &localized_build_date()),
                ],
            )
        );
        print!("{}", crate::assets::LICENSE_TEXT);
        return 0;
    }

    // `--config-test` / `-t`: parse and validate config, print errors to
    // stderr, exit 0 (valid) or 78 (invalid, EX_CONFIG); never touches sockets
    // or running state (AI.md PART 14 "Signals & Lifecycle").
    if matches.get_flag("config-test") {
        let overrides = crate::server::parse_cli_overrides(args);
        return match crate::config::validate(&overrides) {
            Ok(()) => {
                println!("{}", crate::common::i18n::text("cli.config.valid"));
                0
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    crate::common::i18n::message(
                        "cli.config.error",
                        &[("error", &err.to_string())]
                    )
                );
                78
            }
        };
    }

    // `serve`: starts the daemon in the foreground (AI.md PART 14 "Runtime
    // Model" — never self-daemonizes; systemd/the container runtime
    // supervises it). `--daemon` forces CLI-style output and never detaches;
    // `--quiet` is a CLI-only mode-selection flag and is never persisted to
    // config (IDEA.md "CLI flags (full reference)").
    if let Some(serve_matches) = matches.subcommand_matches("serve") {
        // `--quiet` is accepted on either side of the subcommand, so honor a
        // top-level occurrence too rather than silently ignoring it.
        let quiet = serve_matches.get_flag("quiet") || matches.get_flag("quiet");
        // The actual override values are re-derived from the raw argument
        // list by `crate::server::parse_serve_options`, the single place
        // that layers CLI > env > project > global > built-in settings.
        let (opts, cli_overrides) = match crate::server::parse_serve_options(args) {
            Ok(parsed) => parsed,
            Err(err) => {
                eprintln!(
                    "{}",
                    crate::common::i18n::message(
                        "cli.config.error",
                        &[("error", &err.to_string())]
                    )
                );
                return 78;
            }
        };
        return match crate::server::run(opts, quiet, cli_overrides) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!(
                    "{}",
                    crate::common::i18n::message("cli.fatal", &[("error", &err.to_string())])
                );
                1
            }
        };
    }

    println!(
        "{}",
        crate::common::i18n::message(
            "cli.banner",
            &[
                ("binary", &invoked_name(args)),
                ("version", crate::support::version::VERSION),
            ],
        )
    );
    0
}

fn shell_action(args: &[String], values: &[&str]) -> i32 {
    let Some(action) = values.first().copied() else {
        eprintln!("{}", crate::common::i18n::text("cli.shell.action_required"));
        return 2;
    };
    if !matches!(action, "completions" | "init") {
        eprintln!(
            "{}",
            crate::common::i18n::message("cli.shell.action_unsupported", &[("action", action)])
        );
        return 2;
    }
    let shell = values
        .get(1)
        .copied()
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            std::env::var("SHELL").ok().and_then(|path| {
                std::path::Path::new(&path)
                    .file_name()?
                    .to_str()
                    .map(str::to_ascii_lowercase)
            })
        })
        .unwrap_or_default();

    if matches!(shell.as_str(), "sh" | "dash" | "ksh") {
        if action == "init" {
            println!(
                "# {}",
                crate::common::i18n::message("cli.shell.unavailable", &[("shell", &shell)])
            );
            return 0;
        }
        eprintln!(
            "{}",
            crate::common::i18n::message("cli.shell.unavailable", &[("shell", &shell)])
        );
        return 2;
    }

    let shell_name = if shell == "pwsh" {
        "powershell"
    } else {
        &shell
    };
    let Ok(shell_kind) = Shell::from_str(shell_name) else {
        eprintln!(
            "{}",
            crate::common::i18n::message("cli.shell.unsupported", &[("shell", &shell)])
        );
        return 2;
    };
    let binary = invoked_name(args);

    match action {
        "completions" => {
            let mut output = std::io::stdout().lock();
            let script = completion_script(shell_kind, &binary);
            if let Err(err) = output.write_all(script.as_bytes()) {
                eprintln!(
                    "{}",
                    crate::common::i18n::message(
                        "cli.shell.write_error",
                        &[("error", &err.to_string())]
                    )
                );
                return 74;
            }
            if let Err(err) = output.flush() {
                eprintln!(
                    "{}",
                    crate::common::i18n::message(
                        "cli.shell.write_error",
                        &[("error", &err.to_string())]
                    )
                );
                return 74;
            }
        }
        "init" => {
            let command = posix_quote(&binary);
            match shell.as_str() {
                "fish" => println!("{command} --shell completions fish | source"),
                "powershell" | "pwsh" => {
                    let command = powershell_quote(&binary);
                    println!("Invoke-Expression (& {command} --shell completions powershell)");
                }
                _ => println!("source <({command} --shell completions {shell_name})"),
            }
        }
        _ => {
            eprintln!(
                "{}",
                crate::common::i18n::message("cli.shell.action_unsupported", &[("action", action)])
            );
            return 2;
        }
    }
    0
}

fn completion_script(shell: Shell, binary: &str) -> String {
    let command = posix_quote(binary);
    match shell {
        Shell::Bash => format!(
            "_cashttpd_complete() {{\n  local line=\"${{COMP_LINE:0:COMP_POINT}}\"\n  mapfile -t COMPREPLY < <({command} --__complete bash \"$line\")\n}}\ncomplete -F _cashttpd_complete {command}\n"
        ),
        Shell::Zsh => format!(
            "_cashttpd_complete() {{\n  local -a replies\n  replies=(\"${{(@f)$({command} --__complete zsh \"$LBUFFER\")}}\")\n  compadd -Q -- \"${{replies[@]}}\"\n}}\ncompdef _cashttpd_complete {command}\n"
        ),
        Shell::Fish => {
            let fish_command = fish_quote(binary);
            format!(
                "function __cashttpd_complete\n  set -l line (commandline -cp)\n  command {fish_command} --__complete fish $line\nend\ncomplete -c {fish_command} -f -a '(__cashttpd_complete)'\n"
            )
        }
        Shell::PowerShell => {
            let powershell_command = powershell_quote(binary);
            format!(
                "Register-ArgumentCompleter -Native -CommandName {powershell_command} -ScriptBlock {{\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $line = $commandAst.ToString().Substring(0, $cursorPosition)\n  & {powershell_command} --__complete powershell $line | ForEach-Object {{\n    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n  }}\n}}\n"
            )
        }
        _ => String::new(),
    }
}

fn completion_candidates(shell: &str, line: &str) -> Vec<String> {
    let (mut words, trailing_space) = split_completion_words(shell, line);
    if words.first().is_some_and(|word| {
        std::path::Path::new(word)
            .file_name()
            .is_some_and(|name| name == "cashttpd")
    }) {
        words.remove(0);
    }

    let partial = if trailing_space {
        String::new()
    } else {
        words.pop().unwrap_or_default()
    };
    let used_words = words;

    if let Some((flag, _value_prefix)) = partial.split_once('=') {
        if flag == "--color" {
            return color_values()
                .into_iter()
                .map(|value| format!("{flag}={value}"))
                .filter(|value| value.starts_with(&partial))
                .collect();
        }
        if flag == "--shell" {
            return filter_prefix(shell_actions(), _value_prefix, false)
                .into_iter()
                .map(|value| format!("{flag}={value}"))
                .collect();
        }
    }

    if let Some(previous) = used_words.last() {
        if previous == "--color" {
            return filter_prefix(color_values(), &partial, false);
        }
        if previous == "--shell" {
            return filter_prefix(shell_actions(), &partial, false);
        }
        if matches!(previous.as_str(), "--dir" | "--log" | "--config") {
            return path_candidates(&partial);
        }
        if matches!(previous.as_str(), "completions" | "init")
            && used_words.len() >= 2
            && used_words[used_words.len() - 2] == "--shell"
        {
            return filter_prefix(shell_names(), &partial, false);
        }
    }

    let has_serve = used_words.iter().any(|word| word == "serve");
    let mut command = cli();
    let mut candidates = Vec::new();

    if !has_serve {
        candidates.extend(
            command
                .get_subcommands()
                .filter(|subcommand| !subcommand.is_hide_set())
                .map(|subcommand| subcommand.get_name().to_string()),
        );
    }

    for arg in command.get_arguments() {
        add_argument_candidates(arg, &used_words, &mut candidates);
    }
    if has_serve && let Some(serve) = command.find_subcommand_mut("serve") {
        for arg in serve.get_arguments() {
            add_argument_candidates(arg, &used_words, &mut candidates);
        }
    }

    candidates.sort();
    candidates.dedup();
    candidates.retain(|candidate| candidate.starts_with(&partial));
    candidates
}

fn add_argument_candidates(arg: &Arg, used_words: &[String], candidates: &mut Vec<String>) {
    if arg.get_id().as_str() == "__complete"
        || arg.is_hide_set()
        || argument_was_used(arg, used_words)
    {
        return;
    }
    if let Some(long) = arg.get_long() {
        candidates.push(format!("--{long}"));
    }
    if let Some(short) = arg.get_short() {
        candidates.push(format!("-{short}"));
    }
}

fn argument_was_used(arg: &Arg, words: &[String]) -> bool {
    words.iter().any(|word| {
        arg.get_long().is_some_and(|long| {
            word == &format!("--{long}") || word.starts_with(&format!("--{long}="))
        }) || arg
            .get_short()
            .is_some_and(|short| word == &format!("-{short}"))
    })
}

fn shell_actions() -> Vec<String> {
    vec!["completions".to_string(), "init".to_string()]
}

fn shell_names() -> Vec<String> {
    vec![
        "bash".to_string(),
        "zsh".to_string(),
        "fish".to_string(),
        "powershell".to_string(),
        "pwsh".to_string(),
    ]
}

fn color_values() -> Vec<String> {
    let mut values = vec!["auto".to_string()];
    values.extend(crate::support::env::boolean_words().map(str::to_string));
    values.sort();
    values.dedup();
    values
}

fn filter_prefix(values: Vec<String>, prefix: &str, case_sensitive: bool) -> Vec<String> {
    values
        .into_iter()
        .filter(|value| {
            if case_sensitive {
                value.starts_with(prefix)
            } else {
                value
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            }
        })
        .collect()
}

fn path_candidates(prefix: &str) -> Vec<String> {
    let path = std::path::Path::new(prefix);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut candidates = std::fs::read_dir(parent)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let entry_name = entry.file_name().to_string_lossy().into_owned();
            if !entry_name.starts_with(name.as_ref()) {
                return None;
            }
            let mut candidate = if parent == std::path::Path::new(".") {
                entry_name
            } else {
                parent.join(entry_name).to_string_lossy().into_owned()
            };
            if entry.file_type().ok()?.is_dir() {
                candidate.push(std::path::MAIN_SEPARATOR);
            }
            Some(candidate)
        })
        .collect::<Vec<_>>();
    candidates.sort();
    candidates
}

fn split_completion_words(shell: &str, line: &str) -> (Vec<String>, bool) {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && shell != "powershell" && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(open) = quote {
            if ch == open {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    let trailing_space = line.chars().last().is_some_and(char::is_whitespace) && quote.is_none();
    if !current.is_empty() || !trailing_space {
        words.push(current);
    }
    (words, trailing_space)
}

fn fish_quote(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn posix_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn powershell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(rest: &[&str]) -> Vec<String> {
        std::iter::once("cashttpd".to_string())
            .chain(rest.iter().map(|s| s.to_string()))
            .collect()
    }

    #[test]
    fn version_flag_prints_and_reports_success() {
        assert_eq!(run_with_args(&args(&["--version"])), 0);
        assert_eq!(run_with_args(&args(&["-v"])), 0);
    }

    #[test]
    fn config_test_flag_reports_success_when_no_config_files_exist() {
        assert_eq!(run_with_args(&args(&["--config-test"])), 0);
        assert_eq!(run_with_args(&args(&["-t"])), 0);
    }

    #[test]
    fn unsupported_shell_completion_and_init_follow_their_exit_contracts() {
        for shell in ["sh", "dash", "ksh"] {
            assert_eq!(
                run_with_args(&args(&["--shell", "completions", shell])),
                2,
                "{shell} completions report a usage error"
            );
            assert_eq!(
                run_with_args(&args(&["--shell", "init", shell])),
                0,
                "{shell} init is a safe no-op"
            );
        }
    }

    #[test]
    fn config_test_returns_ex_config_for_invalid_config() {
        let temp_root = std::env::var_os("TMPDIR")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(std::path::PathBuf::from)
                    .map(|home| home.join(".local/tmp"))
            })
            .expect("tests need TMPDIR or HOME for project-scoped temporary files");
        let dir = temp_root
            .join("casapps/cashttpd/runs")
            .join(format!("cashttpd-cli-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create project-scoped test directory");
        let path = dir.join("invalid.yaml");
        std::fs::write(&path, "not: [valid: yaml").expect("write malformed config");
        let path_string = path.to_string_lossy().into_owned();
        let status = run_with_args(&args(&["--config-test", "--config", &path_string]));
        std::fs::remove_file(&path).expect("remove malformed config");
        std::fs::remove_dir(&dir).expect("remove project-scoped test directory");
        assert_eq!(status, 78);
    }

    #[test]
    fn no_recognized_flags_falls_back_to_cli_banner_and_reports_success() {
        assert_eq!(run_with_args(&args(&[])), 0);
    }

    #[test]
    fn help_flag_is_provided_by_clap_and_exits_successfully() {
        assert_eq!(run_with_args(&args(&["--help"])), 0);
        assert_eq!(run_with_args(&args(&["-h"])), 0);
    }

    #[test]
    fn help_headings_and_help_option_use_the_active_catalog() {
        let mut command = cli();
        let help = command.render_help().to_string();
        assert!(help.contains(crate::common::i18n::text("cli.help_sections.usage")));
        assert!(help.contains(&format!(
            "{}:",
            crate::common::i18n::text("cli.help_sections.options")
        )));
        assert!(help.contains(crate::common::i18n::text("cli.help_sections.help")));

        let help = command
            .find_subcommand_mut("serve")
            .unwrap()
            .render_help()
            .to_string();
        assert!(help.contains(crate::common::i18n::text("cli.help_sections.usage")));
        assert!(help.contains(&format!(
            "{}:",
            crate::common::i18n::text("cli.help_sections.options")
        )));
    }

    #[test]
    fn color_flag_is_accepted_in_both_forms_and_rejects_other_values() {
        assert_eq!(run_with_args(&args(&["--color", "no", "--version"])), 0);
        assert_eq!(run_with_args(&args(&["--color=yes", "--version"])), 0);
        assert_eq!(
            run_with_args(&args(&["--color", "  OKAY  ", "--version"])),
            0
        );
        assert_eq!(run_with_args(&args(&["--color", "nee", "--version"])), 0);
        assert_eq!(run_with_args(&args(&["--color", "auto", "--version"])), 0);
        assert_ne!(run_with_args(&args(&["--color", "sometimes"])), 0);
    }

    #[test]
    fn color_flag_is_also_accepted_on_the_serve_subcommand() {
        let matches = cli()
            .try_get_matches_from(args(&["serve", "--color", "no"]))
            .expect("serve accepts --color");
        let serve = matches.subcommand_matches("serve").unwrap();
        assert_eq!(
            serve.get_one::<String>("color").map(String::as_str),
            Some("no")
        );
        assert_eq!(
            serve.value_source("color"),
            Some(ValueSource::CommandLine),
            "an explicit serve-level --color must outrank the top-level default"
        );
    }

    /// AI.md "Standard CLI Flags" makes `--debug` universal, so it must parse
    /// at the top level and not only on `serve`.
    #[test]
    fn debug_flag_is_accepted_at_the_top_level_and_on_serve() {
        assert_eq!(run_with_args(&args(&["--debug", "--version"])), 0);
        cli()
            .try_get_matches_from(args(&["--debug"]))
            .expect("--debug parses at the top level");
        cli()
            .try_get_matches_from(args(&["serve", "--debug"]))
            .expect("--debug still parses on serve");
    }

    /// `--quiet` is a mode-selection trigger (IDEA.md "CLI flags"), so it has
    /// to parse before the subcommand too.
    #[test]
    fn quiet_flag_is_accepted_at_the_top_level_and_on_serve() {
        cli()
            .try_get_matches_from(args(&["--quiet"]))
            .expect("--quiet parses at the top level");
        cli()
            .try_get_matches_from(args(&["serve", "--quiet"]))
            .expect("--quiet still parses on serve");
    }

    #[test]
    fn licenses_flag_and_its_credits_alias_print_the_embedded_text() {
        assert_eq!(run_with_args(&args(&["--licenses"])), 0);
        assert_eq!(run_with_args(&args(&["--credits"])), 0);
        assert!(crate::assets::LICENSE_TEXT.contains("# Project License"));
    }

    #[test]
    fn shell_completion_flag_parses_actions_and_shell_after_subcommand() {
        for argv in [
            args(&["--shell", "completions", "bash"]),
            args(&["--shell", "init", "fish"]),
            args(&["serve", "--shell", "completions", "zsh"]),
        ] {
            cli()
                .try_get_matches_from(argv)
                .expect("shell completion syntax should parse in any command position");
        }
    }

    #[test]
    fn every_supported_shell_drives_both_command_and_flag_orders() {
        for shell in ["bash", "zsh", "fish", "powershell", "pwsh"] {
            assert!(
                completion_candidates(shell, "cashttpd serve --qui")
                    .contains(&"--quiet".to_string()),
                "{shell} completes a serve flag after the command"
            );
            assert!(
                completion_candidates(shell, "cashttpd --debug ser").contains(&"serve".to_string()),
                "{shell} completes the command after a global flag"
            );
        }
    }

    #[test]
    fn completions_scope_flags_and_suppress_flags_already_on_the_line() {
        for shell in ["bash", "zsh", "fish", "powershell", "pwsh"] {
            let top_level = completion_candidates(shell, "cashttpd --debug ");
            assert!(top_level.contains(&"serve".to_string()));
            assert!(!top_level.contains(&"--port".to_string()));

            let serve = completion_candidates(shell, "cashttpd serve --debug --port 8080 --");
            assert!(serve.contains(&"--listen".to_string()));
            assert!(serve.contains(&"--quiet".to_string()));
            assert!(!serve.contains(&"--port".to_string()));
            assert!(!serve.contains(&"--debug".to_string()));
        }
    }

    #[test]
    fn completion_values_come_from_shared_cli_and_boolean_definitions() {
        for shell in ["bash", "zsh", "fish", "powershell", "pwsh"] {
            let actions = completion_candidates(shell, "cashttpd --shell ");
            assert!(actions.contains(&"completions".to_string()));
            assert!(actions.contains(&"init".to_string()));

            let color = completion_candidates(shell, "cashttpd serve --color ");
            assert!(color.contains(&"auto".to_string()));
            for value in crate::support::env::boolean_words() {
                assert!(color.contains(&value.to_string()), "{shell}: {value}");
                cli()
                    .try_get_matches_from(args(&["--color", value, "--version"]))
                    .expect("every suggested boolean word must parse as a color value");
            }

            let shell_names = completion_candidates(shell, "cashttpd --shell init ");
            for name in ["bash", "zsh", "fish", "powershell", "pwsh"] {
                assert!(shell_names.contains(&name.to_string()), "{shell}: {name}");
            }
        }
    }

    #[test]
    fn path_flags_offer_matching_files_and_directories() {
        let candidates = completion_candidates("bash", "cashttpd serve --dir src/ser");
        assert!(candidates.contains(&format!("src/server{}", std::path::MAIN_SEPARATOR)));
    }

    #[test]
    fn generated_shell_scripts_send_the_whole_line_to_the_binary() {
        for (shell, line_source) in [
            (Shell::Bash, "COMP_LINE:0:COMP_POINT"),
            (Shell::Zsh, "$LBUFFER"),
            (Shell::Fish, "commandline -cp"),
            (Shell::PowerShell, "$commandAst.ToString()"),
        ] {
            let script = completion_script(shell, "cashttpd");
            assert!(script.contains("--__complete"));
            assert!(script.contains(line_source));
        }
    }

    #[test]
    fn completion_init_quotes_binary_names_for_shells() {
        assert_eq!(posix_quote("cashttpd"), "'cashttpd'");
        assert_eq!(powershell_quote("cas'httpd"), "'cas''httpd'");
    }

    /// AI.md "Output Rules": version output shows the actual invoked name.
    #[test]
    fn invoked_name_comes_from_argv0_and_strips_any_directory() {
        assert_eq!(invoked_name(&["cashttpd".to_string()]), "cashttpd");
        assert_eq!(invoked_name(&["/usr/local/bin/webby".to_string()]), "webby");
        assert_eq!(invoked_name(&[]), env!("CARGO_PKG_NAME"));
    }

    #[test]
    fn unknown_flag_reports_failure() {
        assert_ne!(run_with_args(&args(&["--not-a-real-flag"])), 0);
        let error = cli()
            .try_get_matches_from(args(&["--not-a-real-flag"]))
            .unwrap_err();
        let output = localized_cli_error(&error);
        let prefix = crate::common::i18n::text("cli.parse_error.unknown_argument")
            .split("{argument}")
            .next()
            .unwrap();
        assert!(output.contains(prefix));
        assert!(output.contains(crate::common::i18n::text("cli.parse_error.try_help")));
    }
}
