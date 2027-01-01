use std::{env, fs, path::Path};

#[path = "src/support/app_reset_spec.rs"]
mod app_reset_spec;
#[path = "src/support/env.rs"]
#[allow(dead_code)]
mod env_support;

fn main() {
    println!("cargo:rerun-if-changed=site.txt");
    println!("cargo:rerun-if-changed=AI.md");
    println!("cargo:rerun-if-changed=SPEC.md");
    println!("cargo:rerun-if-changed=src/support/app_reset_spec.rs");
    println!("cargo:rerun-if-changed=src/support/env.rs");

    emit_app_reset_constants();

    if Path::new("site.txt").exists() {
        match fs::read_to_string("site.txt") {
            Ok(site) => println!(
                "cargo:rustc-env=APP_OFFICIAL_SITE={}",
                site.lines().next().unwrap_or("").trim()
            ),
            Err(error) => panic!("could not read site.txt: {error}"),
        }
    }

    for (src, dst) in [
        ("VERSION", "APP_VERSION"),
        ("COMMIT_ID", "APP_COMMIT_ID"),
        ("BUILD_EPOCH", "APP_BUILD_EPOCH"),
    ] {
        println!("cargo:rerun-if-env-changed={src}");
        if let Ok(value) = env::var(src) {
            println!("cargo:rustc-env={dst}={}", value.trim());
        }
    }
}

fn emit_app_reset_constants() {
    let ai = fs::read_to_string("AI.md").expect("AI.md must be available at build time");
    let spec = fs::read_to_string("SPEC.md").expect("SPEC.md must be available at build time");
    let title_version = ai_title_version(&ai);
    let reset = app_reset_spec::parse(&spec, env_support::parse_bool)
        .unwrap_or_else(|error| panic!("invalid SPEC.md app reset rule: {error}"));
    let mut reset_cutoff = title_version.to_string();
    if reset.enabled
        && let Some(spec_cutoff) = reset.reset_cutoff
    {
        validate_timestamp(&spec_cutoff, "SPEC.md reset_cutoff");
        if spec_cutoff > reset_cutoff {
            reset_cutoff = spec_cutoff;
        }
    }
    let reset_floor = reset.reset_floor.unwrap_or_default();
    if !reset_floor.is_empty() {
        validate_timestamp(&reset_floor, "SPEC.md reset_floor");
        if reset_floor > reset_cutoff {
            reset_cutoff = reset_floor.clone();
        }
    }

    let out_dir = env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo");
    let output = Path::new(&out_dir).join("app_reset.rs");
    let contents = format!(
        "pub const APP_RESET: bool = {};\npub const CASHTTPD_SPEC_VERSION: &str = \"{}\";\npub const APP_RESET_CUTOFF: &str = \"{}\";\npub const APP_RESET_FLOOR: &str = \"{}\";\n",
        reset.enabled, title_version, reset_cutoff, reset_floor
    );
    fs::write(output, contents).expect("could not write app reset constants");
}

fn ai_title_version(ai: &str) -> String {
    let title = ai.lines().next().unwrap_or_default();
    let version = title.rsplit('.').next().unwrap_or_default();
    validate_timestamp(version, "AI.md title timestamp");
    version.to_string()
}

fn validate_timestamp(value: &str, name: &str) {
    if value.len() != 12 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        panic!("{name} must contain exactly twelve digits");
    }
}
