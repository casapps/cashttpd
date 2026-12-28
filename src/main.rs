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
    let args = std::env::args().collect::<Vec<_>>();

    let mode = ui::detect_ui_mode(&args);

    match mode {
        ui::UiMode::Tui => ui::tui::run(),
        ui::UiMode::Cli => ui::cli::run(),
    }
}
