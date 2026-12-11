use std::env;
use std::path::PathBuf;

fn main() {
    let manifest = "windows/bbr3-gui.manifest";
    println!("cargo:rerun-if-changed={manifest}");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let Some(dir) = env::var_os("CARGO_MANIFEST_DIR") else {
        return;
    };
    let manifest_path = PathBuf::from(dir).join(manifest);
    println!("cargo:rustc-link-arg-bin=bbr3-gui=/MANIFESTUAC:NO");
    println!("cargo:rustc-link-arg-bin=bbr3-gui=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bin=bbr3-gui=/MANIFESTINPUT:{}",
        manifest_path.display()
    );
}
