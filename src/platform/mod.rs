//! OS/platform integration — per-user config/data/cache/log path
//! resolution (AI.md PART 4 "Path Rule"), using the frozen
//! `internal_org`/`internal_name` identifiers.

/// Reads the system light/dark preference through the native settings API.
/// A missing portal, registry value, or platform command means no preference.
pub fn system_theme_preference() -> Option<crate::config::ThemePreference> {
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        query_freedesktop_theme_preference()
    }

    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_DWORD, RegCloseKey, RegOpenKeyExW,
            RegQueryValueExW,
        };

        let subkey: Vec<u16> =
            "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
                .encode_utf16()
                .collect();
        let name: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
        let mut key = std::ptr::null_mut();
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut key,
            )
        };
        if opened != 0 {
            return None;
        }
        let mut value = 0u32;
        let mut value_type = 0u32;
        let mut length = size_of::<u32>() as u32;
        let queried = unsafe {
            RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                (&mut value as *mut u32).cast(),
                &mut length,
            )
        };
        unsafe { RegCloseKey(key) };
        return (queried == 0 && value_type == REG_DWORD).then_some(if value == 0 {
            crate::config::ThemePreference::Dark
        } else {
            crate::config::ThemePreference::Light
        });
    }

    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleInterfaceStyle"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        return match String::from_utf8_lossy(&output.stdout).trim() {
            value if value.eq_ignore_ascii_case("light") => {
                Some(crate::config::ThemePreference::Light)
            }
            value if value.eq_ignore_ascii_case("dark") => {
                Some(crate::config::ThemePreference::Dark)
            }
            _ => None,
        };
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        windows,
        target_os = "macos"
    )))]
    {
        None
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn query_freedesktop_theme_preference() -> Option<crate::config::ThemePreference> {
    let worker = std::thread::Builder::new()
        .name("cashttpd-theme-detection".to_string())
        .spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            runtime.block_on(async {
                let connection = zbus::Connection::session().await.ok()?;
                let proxy = zbus::Proxy::new(
                    &connection,
                    "org.freedesktop.portal.Desktop",
                    "/org/freedesktop/portal/desktop",
                    "org.freedesktop.portal.Settings",
                )
                .await
                .ok()?;
                let value: zbus::OwnedVariant = proxy
                    .call("Read", &("org.freedesktop.appearance", "color-scheme"))
                    .await
                    .ok()?;
                match u32::try_from(value).ok()? {
                    1 => Some(crate::config::ThemePreference::Dark),
                    2 => Some(crate::config::ThemePreference::Light),
                    _ => None,
                }
            })
        })
        .ok()?;
    worker.join().ok().flatten()
}

/// Dedicated non-root user/group name the binary creates and drops
/// privileges to when started as root inside a container (AI.md PART 5
/// "Container Runtime Rules" -> "Privilege drop, not Dockerfile users").
#[cfg(unix)]
pub const SERVICE_USER: &str = "cashttpd";

/// If running as root (uid 0) on Unix, create `SERVICE_USER`'s dedicated
/// user/group if they don't already exist, then drop to that identity.
/// No-op (and no error) when not running as root, or on non-Unix targets —
/// privilege drop only applies to the root-started-in-container case.
#[cfg(unix)]
pub fn drop_privileges_if_root() -> std::io::Result<()> {
    use nix::unistd::{Uid, setgid, setuid};

    if !Uid::effective().is_root() {
        return Ok(());
    }

    let (uid, gid) = ensure_service_account()?;
    // Drop the group first, then the user — dropping uid first would
    // remove the permission needed to change gid afterward.
    setgid(gid).map_err(std::io::Error::from)?;
    setuid(uid).map_err(std::io::Error::from)?;
    Ok(())
}

/// Create the log directory before dropping privileges. The default runtime
/// directory is owned by the service account in containers; an explicitly
/// configured directory keeps its existing ownership and permissions.
#[cfg(unix)]
pub fn prepare_log_dir(path: &std::path::Path, is_default: bool) -> std::io::Result<()> {
    use nix::unistd::chown;

    std::fs::create_dir_all(path)?;
    if is_default && nix::unistd::Uid::effective().is_root() {
        let (uid, gid) = ensure_service_account()?;
        chown(path, Some(uid), Some(gid)).map_err(std::io::Error::from)?;
    }
    Ok(())
}

#[cfg(unix)]
pub fn prepare_service_tls_dir(
    directory: &std::path::Path,
    certificate: &std::path::Path,
    private_key: &std::path::Path,
) -> std::io::Result<()> {
    use nix::unistd::{Uid, chown};
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir_all(directory)?;
    if Uid::effective().is_root() {
        let (uid, gid) = ensure_service_account()?;
        chown(directory, Some(uid), Some(gid)).map_err(std::io::Error::from)?;
        for path in [certificate, private_key] {
            chown(path, Some(uid), Some(gid)).map_err(std::io::Error::from)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn drop_privileges_if_root() -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
pub fn prepare_log_dir(path: &std::path::Path, _is_default: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}

#[cfg(not(unix))]
pub fn prepare_service_tls_dir(
    directory: &std::path::Path,
    _certificate: &std::path::Path,
    _private_key: &std::path::Path,
) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)
}

/// Honestly-scoped, human-readable summary of what cashttpd actually does
/// (and does not) to contain a served request, for internal diagnostics and
/// error reporting. Only describes capability that
/// genuinely exists elsewhere in this codebase (`drop_privileges_if_root`)
/// — never overstates protection that isn't implemented, such as
/// process-tree isolation, cgroup/rlimit containment, or a seccomp filter,
/// none of which cashttpd currently applies to spawned CGI/script children
/// or the framework dev-server child process.
#[cfg(unix)]
pub fn sandboxing_posture() -> &'static str {
    "privilege drop only (root, if started as root, drops to the dedicated \
     cashttpd service user/group after binding); no process-tree isolation, \
     cgroup/rlimit containment, or seccomp filtering is applied to spawned \
     CGI/script or framework dev-server child processes"
}

#[cfg(not(unix))]
pub fn sandboxing_posture() -> &'static str {
    "no privilege drop or process containment on this platform; CGI/script \
     and framework dev-server child processes run with the same privileges \
     as cashttpd itself"
}

/// Ensure `SERVICE_USER`'s system user/group exist, creating them via
/// direct `/etc/passwd` / `/etc/group` entries if missing (the runtime
/// image ships no `useradd`/`adduser` binary — see AI.md PART 5 "Container
/// Runtime Rules"). Returns the resolved `(uid, gid)`.
#[cfg(unix)]
fn ensure_service_account() -> std::io::Result<(nix::unistd::Uid, nix::unistd::Gid)> {
    use nix::unistd::{Gid, Uid};
    use std::fs::OpenOptions;
    use std::io::Write;

    const SERVICE_UID: u32 = 8877;
    const SERVICE_GID: u32 = 8877;

    let group_line = std::fs::read_to_string("/etc/group")
        .unwrap_or_default()
        .lines()
        .any(|line| line.split(':').next() == Some(SERVICE_USER));
    if !group_line {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open("/etc/group")?;
        writeln!(f, "{SERVICE_USER}:x:{SERVICE_GID}:")?;
    }

    let user_line = std::fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
        .any(|line| line.split(':').next() == Some(SERVICE_USER));
    if !user_line {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open("/etc/passwd")?;
        writeln!(
            f,
            "{SERVICE_USER}:x:{SERVICE_UID}:{SERVICE_GID}:cashttpd service user:/nonexistent:/sbin/nologin"
        )?;
    }

    Ok((Uid::from_raw(SERVICE_UID), Gid::from_raw(SERVICE_GID)))
}

/// Per-user platform-standard directories (AI.md PART 4 "Path Rule"),
/// anchored on the frozen `internal_org`/`internal_name` pair
/// (`casapps`/`cashttpd`) so a project/org rename never moves user data.
pub mod paths {
    use std::{
        ffi::OsStr,
        fs, io,
        path::{Path, PathBuf},
    };

    const INTERNAL_ORG: &str = "casapps";
    const INTERNAL_NAME: &str = "cashttpd";

    fn home() -> PathBuf {
        #[cfg(windows)]
        {
            std::env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
        }
        #[cfg(not(windows))]
        {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
        }
    }

    /// Per-user config directory — `~/.config/casapps/cashttpd/` on Linux/
    /// BSD, the macOS `Application Support/.../config/` variant, or
    /// `%AppData%\casapps\cashttpd\config\` on Windows.
    pub fn config_dir() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            home()
                .join("Library/Application Support")
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
                .join("config")
        }
        #[cfg(windows)]
        {
            std::env::var_os("AppData")
                .map(PathBuf::from)
                .unwrap_or_else(home)
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
                .join("config")
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home().join(".config"))
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
        }
    }

    /// Per-user data directory — see `config_dir()` for the per-OS pattern
    /// this mirrors. Used for TLS certificate storage
    /// (`{data_dir}/certs/{derived_name}/` per IDEA.md "TLS certificate
    /// resolution") — see `server::tls::cert_dir()`.
    pub fn data_dir() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            home()
                .join("Library/Application Support")
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
                .join("data")
        }
        #[cfg(windows)]
        {
            std::env::var_os("LocalAppData")
                .map(PathBuf::from)
                .unwrap_or_else(home)
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
                .join("data")
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home().join(".local/share"))
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
        }
    }

    /// Per-user log directory (the default `--log`/`log_dir` target) — see
    /// `config_dir()` for the per-OS pattern this mirrors.
    pub fn log_dir() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            home()
                .join("Library/Logs")
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
        }
        #[cfg(windows)]
        {
            std::env::var_os("LocalAppData")
                .map(PathBuf::from)
                .unwrap_or_else(home)
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
                .join("logs")
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home().join(".local/state"))
                .join(INTERNAL_ORG)
                .join(INTERNAL_NAME)
                .join("logs")
        }
    }

    /// Clears known app roots without traversing a symbolic link.
    pub(crate) fn reset_app_directories_at(
        roots: &[PathBuf],
        config_file: &Path,
    ) -> io::Result<()> {
        let mut cleared = Vec::new();
        for root in roots {
            if !root.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("app reset path is not absolute: {}", root.display()),
                ));
            }
            if cleared.contains(root) {
                continue;
            }
            clear_directory_contents(root, config_file)?;
            cleared.push(root.clone());
        }
        match fs::symlink_metadata(config_file) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("app config is a directory: {}", config_file.display()),
                ));
            }
            Ok(_) => fs::remove_file(config_file)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn clear_directory_contents(root: &Path, config_file: &Path) -> io::Result<()> {
        let metadata = match fs::symlink_metadata(root) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("app reset root is not a real directory: {}", root.display()),
            ));
        }

        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if path == config_file {
                continue;
            }
            let name = entry.file_name();
            let metadata = fs::symlink_metadata(&path)?;
            let protected = ["ssl", "tor", "i2p"]
                .iter()
                .any(|protected| name == OsStr::new(protected));
            if protected && (metadata.is_dir() || metadata.file_type().is_symlink()) {
                continue;
            }
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;

        #[test]
        fn config_data_log_dirs_are_distinct_and_non_empty() {
            let c = config_dir();
            let d = data_dir();
            let l = log_dir();
            assert!(!c.as_os_str().is_empty());
            assert!(!d.as_os_str().is_empty());
            assert!(!l.as_os_str().is_empty());
            assert_ne!(c, d);
            assert_ne!(d, l);
        }

        #[test]
        fn reset_removes_app_contents_and_keeps_network_directories() {
            let root = crate::common::test_support::unique_dir("app-reset");
            let config = root.join("config");
            fs::create_dir_all(config.join("ssl")).unwrap();
            fs::create_dir_all(config.join("tor")).unwrap();
            fs::create_dir_all(config.join("i2p")).unwrap();
            fs::create_dir_all(config.join("projects")).unwrap();
            fs::write(config.join("config.yaml"), "old config").unwrap();
            fs::write(config.join("config.yaml.bak"), "old backup").unwrap();
            fs::write(config.join("ssl/key"), "kept").unwrap();
            fs::write(config.join("tor/key"), "kept").unwrap();
            fs::write(config.join("i2p/key"), "kept").unwrap();
            fs::write(config.join("projects/project.yaml"), "old config").unwrap();

            reset_app_directories_at(std::slice::from_ref(&config), &config.join("config.yaml"))
                .unwrap();

            assert!(!config.join("config.yaml").exists());
            assert!(!config.join("config.yaml.bak").exists());
            assert!(!config.join("projects").exists());
            for directory in ["ssl", "tor", "i2p"] {
                assert_eq!(
                    fs::read_to_string(config.join(directory).join("key")).unwrap(),
                    "kept"
                );
            }
            fs::remove_dir_all(root).unwrap();
        }

        #[cfg(unix)]
        #[test]
        fn reset_removes_symlinks_without_following_them() {
            use std::os::unix::fs::symlink;

            let root = crate::common::test_support::unique_dir("app-reset-symlink");
            let app = root.join("app");
            let outside = root.join("outside");
            fs::create_dir_all(&app).unwrap();
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("keep"), "outside").unwrap();
            symlink(&outside, app.join("link")).unwrap();

            reset_app_directories_at(std::slice::from_ref(&app), &app.join("config.yaml")).unwrap();

            assert!(!app.join("link").exists());
            assert_eq!(fs::read_to_string(outside.join("keep")).unwrap(), "outside");
            fs::remove_dir_all(root).unwrap();
        }

        #[cfg(unix)]
        #[test]
        fn reset_rejects_a_symlink_root_without_touching_its_target() {
            use std::os::unix::fs::symlink;

            let root = crate::common::test_support::unique_dir("app-reset-root-symlink");
            let outside = root.join("outside");
            let link = root.join("app");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("keep"), "outside").unwrap();
            symlink(&outside, &link).unwrap();

            assert!(
                reset_app_directories_at(std::slice::from_ref(&link), &link.join("config.yaml"))
                    .is_err()
            );
            assert_eq!(fs::read_to_string(outside.join("keep")).unwrap(), "outside");
            fs::remove_dir_all(root).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandboxing_posture_is_non_empty() {
        assert!(!sandboxing_posture().is_empty());
    }
}

// No unit tests for `drop_privileges_if_root()` / `ensure_service_account()`:
// the project's toolchain container (`casjaysdev/rust:latest`) runs as real
// root, so calling `drop_privileges_if_root()` in-process would take the
// genuine root path — writing to `/etc/passwd`/`/etc/group` and calling
// `setuid`/`setgid`, which is process-wide and would permanently drop
// privileges for every other test sharing this test binary's process
// (Rust's test harness runs tests as threads within one process). There is
// no safe non-root branch to exercise here without either running the
// entire test binary as a non-root user (not how CI invokes `cargo test`)
// or refactoring privilege-drop out of a directly-callable function, which
// is a larger design change than this coverage pass is scoped to make.
