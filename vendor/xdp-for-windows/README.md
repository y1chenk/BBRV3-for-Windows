# Microsoft XDP for Windows SDK headers (vendored)

- Upstream: https://github.com/microsoft/xdp-for-windows (`published/external`)
- Version: 1.4.0 (`xdpapi.dll` FileVersion `1.4.0+d372b525-153388331-official` on the reference host)
- License: MIT, Copyright (c) Microsoft Corporation (see `LICENSE`)
- Contents: user-mode headers only (`include/`). No kernel sources are vendored.

These headers are compiled by `build.rs` into `src/interceptor/xdp_io/shim/xdp_v3_shim.c`
with `XDP_API_VERSION=3`. API version 3 is header-only: XSK, program, interface and map
objects are opened with the SDK's own inline `NtCreateFile` / `NtDeviceIoControlFile`
helpers. The Rust crate never hand-codes an XDP IOCTL number or object layout; it calls the
shim and verifies every `#[repr(C)]` mirror against `sizeof`/`offsetof` values exported by
the shim (`bbr3_xdp_abi`).

SHA-256 of two sentinel headers at vendoring time:

| File | SHA-256 |
|---|---|
| `afxdp.h` | `F9446CFA52B9FD834B5877FE1C700269900A1EA5EC35EE57EB818E21B8B64F28` |
| `xdpapi.h` | `FB7BB919EF7800DDEA6E047781A5952EAA028608E429D8F576D2893C8BC4930E` |

To upgrade: replace `include/` with a newer `published/external` tree, rebuild, and run
`cargo test xdp_abi` — any layout drift fails the ABI verification tests.
