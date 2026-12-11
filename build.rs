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
    let Some(manifest_dir) = env::var_os("CARGO_MANIFEST_DIR") else {
        return;
    };
    let root = PathBuf::from(manifest_dir);
    // Official XDP for Windows API v3 is header-only; compile its inline
    // helpers once so Rust never hand-codes XDP IOCTLs or object layouts.
    let shim = "src/interceptor/xdp_io/shim/xdp_v3_shim.c";
    println!("cargo:rerun-if-changed={shim}");
    println!("cargo:rerun-if-changed=vendor/xdp-for-windows/include");
    cc::Build::new()
        .file(root.join(shim))
        .include(root.join("vendor/xdp-for-windows/include"))
        .define("UNICODE", None)
        .define("_UNICODE", None)
        .flag_if_supported("/W3")
        .static_crt(true)
        .compile("bbr3_xdp_v3");
    println!("cargo:rustc-link-lib=ntdll");
    let manifest = root.join(manifest);
    println!("cargo:rustc-link-arg-bin=bbr3-edge-relay=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bin=bbr3-edge-relay=/MANIFESTINPUT:{}",
        manifest.display()
    );
    println!("cargo:rustc-link-arg-bin=bbr3-edge-relay=/INCLUDE:BBR3_WINDIVERT_TLS_ENTRY");
}
