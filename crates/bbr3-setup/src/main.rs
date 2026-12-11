use clap::{Parser, Subcommand};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

#[derive(Parser)]
#[command(
    version,
    about = "Native Windows installer, upgrader, and uninstaller for BBR3 Edge Relay"
)]
struct SetupCli {
    #[command(subcommand)]
    action: SetupAction,
}

#[derive(Subcommand)]
enum SetupAction {
    /// Install or upgrade binaries, preserve existing `config.toml`, and register `AutoStart` service.
    Install {
        #[arg(long, default_value = r"C:\Program Files\BBR3EdgeRelay")]
        target_dir: PathBuf,
        #[arg(long)]
        source_dir: Option<PathBuf>,
        /// Headless Windows Server Core mode (install service & CLI only, omit GUI binary).
        #[arg(long)]
        headless: bool,
        /// Skip SCM service registration (useful for staged offline deployments).
        #[arg(long)]
        skip_service: bool,
    },
    /// Stop and unregister the service and remove binaries while preserving user config by default.
    Uninstall {
        #[arg(long, default_value = r"C:\Program Files\BBR3EdgeRelay")]
        target_dir: PathBuf,
        /// Also delete user config.toml and profiles/ directory.
        #[arg(long)]
        purge_config: bool,
        #[arg(long)]
        skip_service: bool,
    },
}

fn main() -> ExitCode {
    match run(SetupCli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "bbr3-setup: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: SetupCli) -> io::Result<()> {
    match cli.action {
        SetupAction::Install {
            target_dir,
            source_dir,
            headless,
            skip_service,
        } => {
            let src = match source_dir {
                Some(d) => d,
                None => std::env::current_exe()?
                    .parent()
                    .ok_or_else(|| io::Error::other("cannot resolve installer directory"))?
                    .to_path_buf(),
            };
            install_files(&src, &target_dir, headless)?;
            if !skip_service {
                let svc_exe = target_dir.join("bbr3-edge-relay.exe");
                let cfg_path = target_dir.join("config.toml");
                let _ = Command::new(&svc_exe)
                    .args(["service", "stop", "--json"])
                    .status();
                let _ = Command::new(&svc_exe)
                    .args(["service", "uninstall", "--json"])
                    .status();
                let status = Command::new(&svc_exe)
                    .arg("service")
                    .arg("install")
                    .arg("--config")
                    .arg(&cfg_path)
                    .arg("--json")
                    .status()?;
                if !status.success() {
                    return Err(io::Error::other(format!(
                        "service installation failed with {status}"
                    )));
                }
            }
            Ok(())
        }
        SetupAction::Uninstall {
            target_dir,
            purge_config,
            skip_service,
        } => {
            if !skip_service {
                let svc_exe = target_dir.join("bbr3-edge-relay.exe");
                if svc_exe.is_file() {
                    let _ = Command::new(&svc_exe)
                        .args(["service", "stop", "--json"])
                        .status();
                    let _ = Command::new(&svc_exe)
                        .args(["service", "uninstall", "--json"])
                        .status();
                }
            }
            uninstall_files(&target_dir, purge_config)
        }
    }
}

/// Install or upgrade binaries into `target_dir` while preserving existing `config.toml`.
///
/// # Errors
/// Returns an `io::Error` if creating directories or copying files fails.
pub fn install_files(source_dir: &Path, target_dir: &Path, headless: bool) -> io::Result<()> {
    fs::create_dir_all(target_dir)?;
    let mut bins = vec!["bbr3-edge-relay.exe", "bbr3-helper.exe"];
    if !headless {
        bins.push("bbr3-gui.exe");
    }
    for name in bins {
        let src = source_dir.join(name);
        if src.is_file() {
            fs::copy(&src, target_dir.join(name))?;
        }
    }
    let driver_src = source_dir.join("WinDivert64.sys");
    let driver_dst = target_dir.join("WinDivert64.sys");
    if driver_src.is_file() && !driver_dst.exists() {
        fs::copy(&driver_src, &driver_dst)?;
    }
    let example_src = source_dir.join("config.example.toml");
    let cfg_dst = target_dir.join("config.toml");
    // Preserve existing user configuration during upgrades (Spec 7).
    if !cfg_dst.exists() {
        if example_src.is_file() {
            fs::copy(&example_src, &cfg_dst)?;
        } else {
            fs::write(&cfg_dst, "schema_version = 1\nrtt_gate_ms = 50\n")?;
        }
    }
    Ok(())
}

/// Remove installed binaries from `target_dir`, optionally purging user configuration.
///
/// # Errors
/// Returns an `io::Error` if removing files or directories fails.
pub fn uninstall_files(target_dir: &Path, purge_config: bool) -> io::Result<()> {
    for name in [
        "bbr3-edge-relay.exe",
        "bbr3-helper.exe",
        "bbr3-gui.exe",
        "bbr3-setup.exe",
    ] {
        let p = target_dir.join(name);
        if p.is_file() {
            fs::remove_file(p)?;
        }
    }
    if purge_config {
        let cfg = target_dir.join("config.toml");
        if cfg.is_file() {
            fs::remove_file(cfg)?;
        }
        let profiles = target_dir.join("profiles");
        if profiles.is_dir() {
            fs::remove_dir_all(profiles)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_and_uninstall_preserve_existing_user_config_and_headless_omits_gui() {
        let root = std::env::temp_dir().join(format!("bbr3-setup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(&src).expect("src");
        for f in ["bbr3-edge-relay.exe", "bbr3-helper.exe", "bbr3-gui.exe"] {
            fs::write(src.join(f), b"v1").expect("bin");
        }

        // Headless Server Core install omits bbr3-gui.exe
        install_files(&src, &dst, true).expect("headless install");
        assert!(dst.join("bbr3-edge-relay.exe").is_file());
        assert!(!dst.join("bbr3-gui.exe").exists());

        // Customize user config.toml, then upgrade to desktop install -> config preserved
        fs::write(dst.join("config.toml"), "rtt_gate_ms = 123\n").expect("custom cfg");
        install_files(&src, &dst, false).expect("desktop upgrade");
        assert!(dst.join("bbr3-gui.exe").is_file());
        assert_eq!(
            fs::read_to_string(dst.join("config.toml")).expect("read cfg"),
            "rtt_gate_ms = 123\n"
        );

        // Default uninstall removes binaries but preserves user config.toml
        uninstall_files(&dst, false).expect("uninstall keep cfg");
        assert!(!dst.join("bbr3-gui.exe").exists());
        assert!(dst.join("config.toml").is_file());

        // Purge uninstall removes config.toml
        uninstall_files(&dst, true).expect("uninstall purge");
        assert!(!dst.join("config.toml").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
