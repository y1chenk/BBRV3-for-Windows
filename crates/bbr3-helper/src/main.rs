use bbr3_ipc::protocol::{
    IPC_PIPE_NAME, IPC_PROTOCOL_VERSION, IpcEnvelope, IpcRequest, IpcResponse, decode_frame,
    encode_frame,
};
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
    about = "Allowlisted UAC elevation helper for BBR3 Edge Relay"
)]
struct HelperCli {
    #[command(subcommand)]
    action: HelperAction,
}

#[derive(Subcommand)]
enum HelperAction {
    /// Register the Windows background service with AutoStart.
    ServiceInstall {
        #[arg(long)]
        config: PathBuf,
    },
    /// Stop and unregister the Windows background service.
    ServiceUninstall,
    /// Start the registered Windows background service.
    ServiceStart,
    /// Install the service if it is missing (seeding config from the example), apply any staged
    /// update, and start (or restart) it. Optionally mints a GUI admin session token in the same UAC hop.
    ServiceEnsureRunning {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        restart: bool,
        #[arg(long)]
        authorize_pid: Option<u32>,
        #[arg(long)]
        out_token_file: Option<PathBuf>,
    },
    /// Stop the registered Windows background service.
    ServiceStop,
    /// Request a PID-scoped admin session token from the running service for an unprivileged GUI.
    AuthorizeGui {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        out_token_file: PathBuf,
    },
    /// Verify SHA-256 digest and install an approved driver binary (e.g. WinDivert64.sys).
    InstallDriver {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        expected_sha256: String,
        #[arg(long)]
        dest_dir: PathBuf,
    },
}

fn main() -> ExitCode {
    match execute(HelperCli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "bbr3-helper: {err}");
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: HelperCli) -> io::Result<()> {
    match cli.action {
        HelperAction::ServiceInstall { config } => {
            let cfg_str = config.to_string_lossy().into_owned();
            run_service_cli(&["service", "install", "--config", &cfg_str, "--json"])
        }
        HelperAction::ServiceUninstall => run_service_cli(&["service", "uninstall", "--json"]),
        HelperAction::ServiceStart => run_service_cli(&["service", "start", "--json"]),
        HelperAction::ServiceEnsureRunning {
            config,
            restart,
            authorize_pid,
            out_token_file,
        } => {
            ensure_service_running(&config, restart)?;
            if let (Some(pid), Some(out_file)) = (authorize_pid, out_token_file) {
                let mut last_err = None;
                for _ in 0..20 {
                    match authorize_gui_pid(pid, &out_file) {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => {
                            last_err = Some(e);
                            std::thread::sleep(std::time::Duration::from_millis(150));
                        }
                    }
                }
                if let Some(err) = last_err {
                    return Err(err);
                }
            }
            Ok(())
        }
        HelperAction::ServiceStop => run_service_cli(&["service", "stop", "--json"]),
        HelperAction::AuthorizeGui {
            pid,
            out_token_file,
        } => authorize_gui_pid(pid, &out_token_file),
        HelperAction::InstallDriver {
            source,
            expected_sha256,
            dest_dir,
        } => install_verified_driver(&source, &expected_sha256, &dest_dir),
    }
}

fn apply_staged_service_update_if_present() -> io::Result<bool> {
    let self_exe = std::env::current_exe()?;
    let target_exe = self_exe.with_file_name("bbr3-edge-relay.exe");
    let staged_exe = self_exe.with_file_name("bbr3-edge-relay.exe.new");
    if !staged_exe.is_file() {
        return Ok(false);
    }
    if target_exe.is_file() {
        let _ = run_service_cli(&["service", "stop", "--json"]);
        let _ = Command::new("sc.exe")
            .args(["stop", "bbr3-edge-relay"])
            .status();
    }
    let mut last_err = None;
    for _ in 0..25 {
        match fs::copy(&staged_exe, &target_exe) {
            Ok(_) => {
                let _ = fs::remove_file(&staged_exe);
                return Ok(true);
            }
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to replace bbr3-edge-relay.exe")))
}

fn ensure_service_running(config: &Path, restart: bool) -> io::Result<()> {
    let updated = apply_staged_service_update_if_present()?;
    if restart && !updated {
        let _ = run_service_cli(&["service", "stop", "--json"]);
    }
    // Fast path: service already registered -> just start it (idempotent if running).
    if run_service_cli(&["service", "start", "--json"]).is_ok() {
        return Ok(());
    }
    if !config.is_file() {
        let example = config.with_file_name("config.example.toml");
        if example.is_file() {
            fs::copy(&example, config)?;
        } else {
            fs::write(config, "")?;
        }
    }
    let cfg_str = config.to_string_lossy().into_owned();
    run_service_cli(&["service", "install", "--config", &cfg_str, "--json"])?;
    run_service_cli(&["service", "start", "--json"])
}

fn run_service_cli(args: &[&str]) -> io::Result<()> {
    let exe = std::env::current_exe()?.with_file_name("bbr3-edge-relay.exe");
    if !exe.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("sibling service binary not found at {}", exe.display()),
        ));
    }
    let status = Command::new(exe).args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "bbr3-edge-relay exited with status {status}"
        )))
    }
}

fn install_verified_driver(
    source: &Path,
    expected_sha256: &str,
    dest_dir: &Path,
) -> io::Result<()> {
    let Some(filename) = source.file_name().and_then(|s| s.to_str()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "driver source filename missing",
        ));
    };
    if !matches!(
        filename.to_ascii_lowercase().as_str(),
        "windivert64.sys" | "xdp.sys"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("driver '{filename}' is not in the helper allowlist"),
        ));
    }
    let bytes = fs::read(source)?;
    let actual_hex = sha256_hex(&bytes);
    if !actual_hex.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SHA-256 mismatch for {filename}: expected {}, got {actual_hex}",
                expected_sha256.trim()
            ),
        ));
    }
    fs::create_dir_all(dest_dir)?;
    let dest = dest_dir.join(filename);
    fs::write(dest, bytes)
}

#[cfg(windows)]
fn authorize_gui_pid(pid: u32, out_token_file: &Path) -> io::Result<()> {
    use std::ffi::c_void;
    use std::io::Read;
    use windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_BROKEN_PIPE, HANDLE},
            Storage::FileSystem::{
                CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                FILE_SHARE_NONE, FlushFileBuffers, OPEN_EXISTING, ReadFile, WriteFile,
            },
        },
        core::PCWSTR,
    };

    struct Guard(HANDLE);
    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && self.0.0 != 0 {
                // SAFETY: handle opened by `CreateFileW` and owned exclusively by `Guard`.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }
    struct Stream(HANDLE);
    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            let mut n = 0u32;
            // SAFETY: `self.0` is an open named pipe handle; `buf` is valid writable memory.
            let ok = unsafe {
                ReadFile(
                    self.0,
                    Some(buf.as_mut_ptr().cast::<c_void>()),
                    len,
                    Some(&raw mut n),
                    None,
                )
            };
            if ok.as_bool() {
                Ok(n as usize)
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_BROKEN_PIPE.0.cast_signed()) {
                    Ok(0)
                } else {
                    Err(err)
                }
            }
        }
    }
    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut n = 0u32;
            // SAFETY: `self.0` is an open named pipe handle; `buf` is valid readable memory.
            let ok = unsafe { WriteFile(self.0, Some(buf), Some(&raw mut n), None) };
            if ok.as_bool() {
                Ok(n as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            // SAFETY: `self.0` is an open named pipe handle.
            let ok = unsafe { FlushFileBuffers(self.0) };
            if ok.as_bool() {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
    }

    let wide: Vec<u16> = IPC_PIPE_NAME.encode_utf16().chain([0]).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| io::Error::other(e.to_string()))?;
    let guard = Guard(handle);
    let mut stream = Stream(guard.0);
    let env = IpcEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id: 1,
        session_token: None,
        payload: IpcRequest::IssueAdminSessionToken { client_pid: pid },
    };
    let raw = encode_frame(&env).map_err(|e| io::Error::other(e.to_string()))?;
    stream.write_all(&raw)?;
    stream.flush()?;
    let reply: IpcEnvelope<IpcResponse> =
        decode_frame(&mut stream).map_err(|e| io::Error::other(e.to_string()))?;
    match reply.payload {
        IpcResponse::AdminSessionIssued { token, .. } => fs::write(out_token_file, token),
        IpcResponse::Error { message, .. } => {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, message))
        }
        other => Err(io::Error::other(format!("unexpected IPC reply: {other:?}"))),
    }
}

#[cfg(not(windows))]
fn authorize_gui_pid(_pid: u32, _out_token_file: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows Named Pipes required",
    ))
}

/// Pure FIPS-180-4 SHA-256 digest (hex lowercase) with zero external dependencies.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (idx, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            if let Some(slot) = w.get_mut(idx) {
                *slot = u32::from_be_bytes(*word);
            }
        }
        for i in 16..64 {
            let w15 = w.get(i - 15).copied().unwrap_or(0);
            let w2 = w.get(i - 2).copied().unwrap_or(0);
            let w16 = w.get(i - 16).copied().unwrap_or(0);
            let w7 = w.get(i - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let ki = K.get(i).copied().unwrap_or(0);
            let wi = w.get(i).copied().unwrap_or(0);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (acc, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *acc = acc.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn install_driver_enforces_filename_allowlist_and_sha256_verification() {
        let dir = std::env::temp_dir().join(format!("bbr3-helper-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let dest = dir.join("dest");

        let bad_name = dir.join("arbitrary.exe");
        fs::write(&bad_name, b"abc").expect("write");
        assert!(install_verified_driver(&bad_name, &sha256_hex(b"abc"), &dest).is_err());

        let driver = dir.join("WinDivert64.sys");
        fs::write(&driver, b"signed-driver-payload").expect("write driver");
        let expected = sha256_hex(b"signed-driver-payload");

        assert!(install_verified_driver(&driver, "0000000000000000", &dest).is_err());
        install_verified_driver(&driver, &expected, &dest).expect("verified install");
        assert_eq!(
            fs::read(dest.join("WinDivert64.sys")).expect("installed"),
            b"signed-driver-payload"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
