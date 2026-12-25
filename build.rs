use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=release.txt");
    println!("cargo:rerun-if-changed=site.txt");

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
