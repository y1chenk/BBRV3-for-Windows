use std::env;
use std::path::PathBuf;

fn main() {
    let manifest = "windows/bbr3-edge-relay.manifest";
    println!("cargo:rerun-if-changed={manifest}");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join(manifest);
    // Keep CONSOLE for shell waiting and inherited pipes. The manifest skips
    // a fresh console when Explorer starts the executable on supported Windows.
    println!("cargo:rustc-link-arg-bin=bbr3-edge-relay=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bin=bbr3-edge-relay=/MANIFESTINPUT:{}",
        manifest.display()
    );
    println!("cargo:rustc-link-arg-bin=bbr3-edge-relay=/INCLUDE:BBR3_WINDIVERT_TLS_ENTRY");
    // GUI-specific imports only load when a desktop operation uses them.
    println!("cargo:rustc-link-arg-bin=bbr3-edge-relay=delayimp.lib");
    // Tests strip the GUI entry point and can leave the delay-load list empty.
    println!("cargo:rustc-link-arg-bin=bbr3-edge-relay=/IGNORE:4199");
    for dll in ["user32.dll", "gdi32.dll", "shell32.dll", "comdlg32.dll"] {
        println!("cargo:rustc-link-arg-bin=bbr3-edge-relay=/DELAYLOAD:{dll}");
    }
}
