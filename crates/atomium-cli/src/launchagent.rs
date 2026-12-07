use anyhow::{bail, Context, Result};
use clap::Subcommand;
use std::collections::BTreeMap;
#[cfg(all(test, target_os = "macos"))]
use std::fs;
mod managed;
use std::path::{Path, PathBuf};

const ALLOWED: [&str; 9] = [
    "ATOMIUM_LOG_DIR",
    "ATOMIUM_L3_MANIFEST",
    "ATOMIUM_SOCKET",
    "ATOMIUM_DB",
    "ATOMIUM_VAULT_DIR",
    "ATOMIUM_RUNS_DIR",
    "ATOMIUM_BROKER_DIR",
    "ATOMIUM_USE_MACOS_KEYCHAIN",
    "RUST_LOG",
];

#[derive(Subcommand)]
pub enum LaunchAgentAction {
    Print,
    Install {
        #[arg(long, required = true)]
        write: bool,
    },
    Status,
    Uninstall,
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn managed_path(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|c| {
            c != std::path::Component::ParentDir
                && c.as_os_str() != "target"
                && c.as_os_str() != ".build"
        })
}

pub(crate) fn render(program: &Path, env: &BTreeMap<String, String>, log: &Path) -> Result<String> {
    if !managed_path(program) || program.file_name().is_none_or(|name| name != "atomiumd") {
        bail!("ProgramArguments requires the absolute atomiumd executable without shell arguments");
    }
    if !managed_path(log) {
        bail!("log path must be absolute");
    }
    for (key, value) in env {
        if !ALLOWED.contains(&key.as_str()) {
            let upper = key.to_ascii_uppercase();
            if ["TOKEN", "KEY", "SECRET", "PASSWORD", "PROXY"]
                .iter()
                .any(|pattern| upper.contains(pattern))
            {
                bail!("credential or proxy environment key is forbidden: {key}");
            }
            bail!("environment key is outside the exact allowlist: {key}");
        }
        if key != "RUST_LOG"
            && key != "ATOMIUM_USE_MACOS_KEYCHAIN"
            && !managed_path(Path::new(value))
        {
            bail!("invalid managed path for {key}");
        }
        if key == "ATOMIUM_L3_MANIFEST"
            && Path::new(value)
                .file_name()
                .is_none_or(|name| name != "manifest.json")
        {
            bail!("expected manifest.json");
        }
        if key == "ATOMIUM_USE_MACOS_KEYCHAIN"
            && !["true", "false", "1", "0"]
                .iter()
                .any(|valid| value.eq_ignore_ascii_case(valid))
        {
            bail!("invalid keychain setting");
        }
        if key == "RUST_LOG" && !["error", "warn", "info"].contains(&value.as_str()) {
            bail!("RUST_LOG must be error, warn or info");
        }
        if key == "ATOMIUM_SOCKET" {
            atomium_runtime::probes::validate_control_socket_path(Path::new(value))?;
        }
    }
    let environment = env
        .iter()
        .map(|(key, value)| format!("<key>{}</key><string>{}</string>", xml(key), xml(value)))
        .collect::<String>();
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>io.atomium.daemon</string>
<key>ProgramArguments</key><array><string>{}</string></array>
<key>EnvironmentVariables</key><dict>{environment}</dict>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>10</integer>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>Umask</key><integer>63</integer>
<key>StandardOutPath</key><string>{}</string>
<key>StandardErrorPath</key><string>{}</string>
</dict></plist>
"#,
        xml(&program.to_string_lossy()),
        xml(&log.to_string_lossy()),
        xml(&log.to_string_lossy())
    ))
}

#[cfg(target_os = "macos")]
fn user_temp_dir() -> Result<PathBuf> {
    let length = unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, std::ptr::null_mut(), 0) };
    if length == 0 {
        bail!("confstr could not resolve Darwin user temporary directory");
    }
    let mut bytes = vec![0u8; length];
    let actual = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if actual != length {
        bail!("Darwin user temporary directory changed during resolution");
    }
    bytes.pop();
    use std::os::unix::ffi::OsStringExt;
    Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
}

#[cfg(not(target_os = "macos"))]
fn user_temp_dir() -> Result<PathBuf> {
    bail!("LaunchAgent defaults require macOS")
}

fn quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

fn inherited_environment(read: impl Fn(&str) -> Option<String>) -> BTreeMap<String, String> {
    ALLOWED
        .into_iter()
        .filter_map(|key| read(key).map(|value| (key.to_owned(), value)))
        .collect()
}

pub fn run(action: LaunchAgentAction) -> Result<()> {
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME is required")?);
    let plist = home.join("Library/LaunchAgents/io.atomium.daemon.plist");
    if matches!(action, LaunchAgentAction::Status) {
        println!("plist={} installed={}", plist.display(), plist.is_file());
        return Ok(());
    }
    if matches!(action, LaunchAgentAction::Uninstall) {
        println!("launchctl bootout gui/$(id -u) {}", quote(&plist));
        println!("After bootout, remove {}", quote(&plist));
        return Ok(());
    }
    if std::env::var_os("ATOMIUM_DEV_UNSANDBOXED").is_some() {
        bail!("ATOMIUM_DEV_UNSANDBOXED is forbidden in a LaunchAgent configuration");
    }
    let support = home.join("Library/Application Support/Atomium");
    let program = support.join("bin/atomiumd");
    let logs = home.join("Library/Logs/Atomium");
    let mut env = BTreeMap::from([
        (
            "ATOMIUM_SOCKET".to_owned(),
            user_temp_dir()?
                .join("atomiumd.sock")
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "ATOMIUM_DB".into(),
            support
                .join("atomium.sqlite")
                .to_string_lossy()
                .into_owned(),
        ),
        (
            "ATOMIUM_VAULT_DIR".into(),
            support.join("vault").to_string_lossy().into_owned(),
        ),
        (
            "ATOMIUM_RUNS_DIR".into(),
            support.join("runs").to_string_lossy().into_owned(),
        ),
        (
            "ATOMIUM_BROKER_DIR".into(),
            support.join("broker").to_string_lossy().into_owned(),
        ),
        ("ATOMIUM_USE_MACOS_KEYCHAIN".into(), "true".into()),
        ("RUST_LOG".into(), "info".into()),
        (
            "ATOMIUM_LOG_DIR".into(),
            logs.to_string_lossy().into_owned(),
        ),
    ]);
    let inherited = inherited_environment(|key| std::env::var(key).ok());
    eprintln!(
        "Inherited environment keys: {}",
        inherited
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    );
    env.extend(inherited);
    let logs = Path::new(&env["ATOMIUM_LOG_DIR"]);
    let bootstrap = logs.join("launchd-bootstrap.err.log");
    let document = render(&program, &env, &bootstrap)?;
    match action {
        LaunchAgentAction::Print => print!("{document}"),
        LaunchAgentAction::Install { write: true } => {
            managed::install(
                &std::env::current_exe()?,
                &support,
                &bootstrap,
                &plist,
                &document,
            )?;
            println!("launchctl bootstrap gui/$(id -u) {}", quote(&plist));
        }
        LaunchAgentAction::Install { write: false } => bail!("install requires --write"),
        LaunchAgentAction::Status | LaunchAgentAction::Uninstall => unreachable!(),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_environment_allowlist_precedes_credential_patterns() {
        let program = Path::new("/opt/atomium/atomiumd");
        let log = Path::new("/tmp/atomium.log");
        for key in ALLOWED {
            let env = BTreeMap::from([(
                key.to_owned(),
                if key == "ATOMIUM_USE_MACOS_KEYCHAIN" {
                    "true"
                } else if key == "ATOMIUM_L3_MANIFEST" {
                    "/opt/manifest.json"
                } else if key == "RUST_LOG" {
                    "info"
                } else {
                    "/tmp/value"
                }
                .into(),
            )]);
            assert!(render(program, &env, log).is_ok(), "{key}");
        }
        for key in [
            "TOKEN",
            "OPENAI_API_KEY",
            "SECRET",
            "PASSWORD",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "PROXY_AUTHORIZATION",
            "ATOMIUM_DEV_UNSANDBOXED",
            "atomium_use_macos_keychain",
            "ATOMIUM_USE_MACOS_KEYCHAIN_X",
            "X_ATOMIUM_USE_MACOS_KEYCHAIN",
        ] {
            assert!(
                render(
                    program,
                    &BTreeMap::from([(key.into(), "value".into())]),
                    log
                )
                .is_err(),
                "{key}"
            );
        }
        for key in ALLOWED {
            for changed in [
                key.to_ascii_lowercase(),
                format!("PREFIX_{key}"),
                format!("{key}_SUFFIX"),
            ] {
                assert!(
                    render(
                        program,
                        &BTreeMap::from([(changed.clone(), "value".into())]),
                        log
                    )
                    .is_err(),
                    "{changed}"
                );
            }
        }
        for key in [
            "TOKEN",
            "API_KEY",
            "SECRET",
            "PASSWORD",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "PROXY_AUTHORIZATION",
        ] {
            for changed in [
                key.to_ascii_lowercase(),
                format!("PREFIX_{key}"),
                format!("{key}_SUFFIX"),
            ] {
                let error = render(
                    program,
                    &BTreeMap::from([(changed.clone(), "value".into())]),
                    log,
                )
                .unwrap_err();
                assert!(
                    error.to_string().contains("credential or proxy"),
                    "{changed}"
                );
            }
        }
        assert!(render(Path::new("/bin/sh"), &BTreeMap::new(), log).is_err());
        assert!(render(Path::new("atomiumd"), &BTreeMap::new(), log).is_err());
        assert!(render(
            program,
            &BTreeMap::from([("ATOMIUM_SOCKET".into(), format!("/{}", "x".repeat(103)))]),
            log
        )
        .is_err());
        assert!(render(
            program,
            &BTreeMap::from([("ATOMIUM_DB".into(), "relative".into())]),
            log
        )
        .is_err());
        let plist = render(program, &BTreeMap::new(), log).unwrap();
        for key in [
            "Sockets",
            "MachServices",
            "inetdCompatibility",
            "UserName",
            "GroupName",
            "Interactive",
        ] {
            assert!(!plist.contains(key));
        }
    }
    #[test]
    fn reject_build_and_unmanaged_paths() {
        let log = Path::new("/tmp/log");
        for path in [
            "/a/target/debug/atomiumd",
            "/a/.build/atomiumd",
            "../atomiumd",
            "/a/../atomiumd",
            "/bin/sh",
        ] {
            assert!(render(Path::new(path), &BTreeMap::new(), log).is_err());
        }
        for key in ALLOWED
            .into_iter()
            .filter(|key| !matches!(*key, "RUST_LOG" | "ATOMIUM_USE_MACOS_KEYCHAIN"))
        {
            for value in [
                "/a/target/manifest.json",
                "/a/.build/manifest.json",
                "/a/../manifest.json",
                "relative",
            ] {
                assert!(render(
                    Path::new("/opt/atomiumd"),
                    &BTreeMap::from([(key.into(), value.into())]),
                    log
                )
                .is_err());
            }
        }
        for key in ALLOWED
            .into_iter()
            .filter(|key| !matches!(*key, "RUST_LOG" | "ATOMIUM_USE_MACOS_KEYCHAIN"))
        {
            assert!(render(
                Path::new("/opt/Atomium App/atomiumd"),
                &BTreeMap::from([(key.into(), "/tmp/Atomium App/manifest.json".into())]),
                Path::new("/tmp/Atomium App/bootstrap.log")
            )
            .is_ok());
        }
        assert!(render(
            Path::new("/opt/atomiumd"),
            &BTreeMap::from([("ATOMIUM_L3_MANIFEST".into(), "/opt/image.json".into())]),
            log
        )
        .is_err());
    }
    #[test]
    fn inherited_keys_include_only_present_allowlisted_names() {
        let caller = BTreeMap::from([
            ("RUST_LOG", "warn"),
            ("OPENAI_API_KEY", "fixture"),
            ("PATH", "/usr/bin"),
            ("ATOMIUM_DB", "/tmp/db.sqlite"),
        ]);
        assert_eq!(
            inherited_environment(|key| caller.get(key).map(|value| (*value).to_owned())),
            BTreeMap::from([
                ("ATOMIUM_DB".into(), "/tmp/db.sqlite".into()),
                ("RUST_LOG".into(), "warn".into()),
            ])
        );
    }

    #[test]
    fn log_filters_and_all_socket_forms_are_bounded() {
        let program = Path::new("/opt/atomium/atomiumd");
        let log = Path::new("/tmp/atomiumd.log");
        for filter in ["debug", "trace", "info,hyper=trace", "warn,debug"] {
            assert!(render(
                program,
                &BTreeMap::from([("RUST_LOG".into(), filter.into())]),
                log
            )
            .is_err());
        }
        for length in 96..=103 {
            let socket = format!("/tmp/{}", "x".repeat(length - 5));
            let result = render(
                program,
                &BTreeMap::from([("ATOMIUM_SOCKET".into(), socket)]),
                log,
            );
            if cfg!(target_os = "macos") && length > 95 {
                assert!(result.is_err());
            } else {
                assert!(result.is_ok());
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plist_lints_and_contains_only_expected_fields() {
        let env = ALLOWED
            .into_iter()
            .map(|key| {
                (
                    key.to_owned(),
                    if key == "ATOMIUM_USE_MACOS_KEYCHAIN" {
                        "true"
                    } else if key == "ATOMIUM_L3_MANIFEST" {
                        "/opt/manifest.json"
                    } else if key == "RUST_LOG" {
                        "info"
                    } else {
                        "/tmp/value"
                    }
                    .to_owned(),
                )
            })
            .collect();
        let document = render(
            Path::new("/opt/atomium/atomiumd"),
            &env,
            Path::new("/tmp/atomiumd.log"),
        )
        .unwrap();
        let path =
            std::env::temp_dir().join(format!("atomium-plist-{}.plist", uuid::Uuid::now_v7()));
        fs::write(&path, &document).unwrap();
        let result = std::process::Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(&path)
            .output()
            .unwrap();
        fs::remove_file(&path).unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        for field in [
            "Label",
            "ProgramArguments",
            "EnvironmentVariables",
            "RunAtLoad",
            "KeepAlive",
            "SuccessfulExit",
            "ThrottleInterval",
            "LimitLoadToSessionType",
            "Umask",
            "StandardOutPath",
            "StandardErrorPath",
        ] {
            assert!(document.contains(&format!("<key>{field}</key>")), "{field}");
        }
        assert_eq!(document.matches("<key>").count(), 20);
        assert_eq!(env.len(), 9);
    }
}
