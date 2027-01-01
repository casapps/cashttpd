//! cashttpd — RFC-compliant local-development HTTP/HTTPS server.
//!
//! Picks the presentation mode (TUI vs CLI-style) per AI.md PART 3
//! "Runtime Mode Selection", then hands off to the shared application core.

mod app;
mod assets;
mod common;
mod config;
mod platform;
mod server;
mod state;
mod support;
mod ui;

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    if !is_read_only_invocation(&args) {
        match config::startup_step_zero(&args) {
            Ok(()) => {}
            Err(error) => {
                eprintln!("ERROR: application reset failed: {error}");
                std::process::exit(74);
            }
        }
    }
    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("cashttpd: unable to install the AWS-LC TLS provider");
        std::process::exit(78);
    }
    if let Err(error) = common::i18n::validate_catalogs() {
        eprintln!("cashttpd: invalid localization catalogs: {error}");
        std::process::exit(78);
    }
    let mode = ui::detect_ui_mode(&args);

    match mode {
        ui::UiMode::Tui => ui::tui::run(),
        ui::UiMode::Cli => ui::cli::run(),
    }
}

fn is_read_only_invocation(args: &[String]) -> bool {
    args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--help"
                | "-h"
                | "--version"
                | "-V"
                | "--config-test"
                | "--licenses"
                | "--credits"
                | "--shell"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::is_read_only_invocation;

    #[test]
    fn metadata_and_config_validation_commands_skip_startup_reset() {
        for flag in [
            "--help",
            "-h",
            "--version",
            "-V",
            "--config-test",
            "--licenses",
            "--credits",
            "--shell",
        ] {
            assert!(is_read_only_invocation(&[
                "cashttpd".to_string(),
                flag.to_string()
            ]));
        }
        assert!(!is_read_only_invocation(&[
            "cashttpd".to_string(),
            "serve".to_string()
        ]));
    }
}
