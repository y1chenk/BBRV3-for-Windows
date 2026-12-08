use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_THREAD_DETACH: u32 = 3;
const DLL_PROCESS_DETACH: u32 = 0;
static ATTACHED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" {
    fn WinDivertDllEntry(module: *mut c_void, reason: u32, reserved: *mut c_void) -> i32;
}

unsafe extern "system" fn divert_tls(module: *mut c_void, reason: u32, reserved: *mut c_void) {
    // WinDivert normally uses its DLL entry point to initialize a TLS index.
    // A statically linked copy needs the EXE loader notifications instead.
    if reason == DLL_PROCESS_ATTACH {
        let attached = unsafe { WinDivertDllEntry(module, reason, reserved) } != 0;
        ATTACHED.store(attached, Ordering::Relaxed);
    } else if matches!(reason, DLL_THREAD_DETACH | DLL_PROCESS_DETACH)
        && ATTACHED.load(Ordering::Relaxed)
    {
        // The library creates per-thread events lazily on its first call,
        // so only the thread-detach notification is needed for their cleanup.
        unsafe { WinDivertDllEntry(module, reason, reserved) };
    }
}

// MSVC collects these pointers into the PE TLS callback table.
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".CRT$XLB")]
static BBR3_WINDIVERT_TLS_ENTRY: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) =
    divert_tls;

pub fn initialize() -> std::io::Result<()> {
    if ATTACHED.load(Ordering::Relaxed) {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "WinDivert user-mode initialization failed",
        ))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_loader_initializes_statically_linked_windivert_before_main() {
        super::initialize().unwrap();
    }
}
