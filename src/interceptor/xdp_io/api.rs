//! Microsoft XDP v1.4.0, published/external/{afxdp.h,xdp/xdpapi_v1.h}.
//! DLL consumers negotiate version 2 or 1. Version 3 is a header-only API.
use super::super::{cleanup_error, invalid, topology::system_dir};
use std::{
    ffi::{OsStr, c_void},
    io,
    mem::{offset_of, size_of, transmute},
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{NonNull, null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FreeLibrary, HANDLE, HMODULE, INVALID_HANDLE_VALUE},
    System::LibraryLoader::{GetProcAddress, LoadLibraryW},
};

pub(super) type H = HANDLE;
// Numeric values from Microsoft's published afxdp.h and xdpapi.h.
pub(super) mod option {
    pub const UMEM: u32 = 1;
    pub const RX_SIZE: u32 = 2;
    pub const FILL_SIZE: u32 = 3;
    pub const TX_SIZE: u32 = 4;
    pub const COMPLETION_SIZE: u32 = 5;
    pub const RING_INFO: u32 = 6;
    pub const RX_ERROR: u32 = 10;
    pub const FILL_ERROR: u32 = 11;
    pub const TX_ERROR: u32 = 12;
    pub const COMPLETION_ERROR: u32 = 13;
}
pub(super) mod flags {
    pub const BIND_RX: u32 = 1;
    pub const BIND_TX: u32 = 2;
    pub const BIND_GENERIC: u32 = 4;
    pub const BIND_NATIVE: u32 = 8;
    pub const PROGRAM_GENERIC: u32 = 1;
    pub const PROGRAM_NATIVE: u32 = 2;
    pub const RING_ERROR: u32 = 1;
    pub const NEED_POKE: u32 = 2;
    pub const OFFLOAD_CHANGED: u32 = 8;
    pub const POKE_RX: u32 = 1;
    pub const POKE_TX: u32 = 2;
    pub const WAIT_RX: u32 = 4;
    pub const WAIT_TX: u32 = 8;
}
type Open = unsafe extern "system" fn(u32, *mut *const Table) -> i32;
type Close = unsafe extern "system" fn(*const Table);
type Create = unsafe extern "system" fn(*mut H) -> i32;
type Bind = unsafe extern "system" fn(H, u32, u32, u32) -> i32;
type Activate = unsafe extern "system" fn(H, u32) -> i32;
type Notify = unsafe extern "system" fn(H, u32, u32, *mut u32) -> i32;
type Set = unsafe extern "system" fn(H, u32, *const c_void, u32) -> i32;
type Get = unsafe extern "system" fn(H, u32, *mut c_void, *mut u32) -> i32;
type Attach =
    unsafe extern "system" fn(u32, *const [u32; 3], u32, u32, *const Rule, u32, *mut H) -> i32;
#[repr(C)]
struct Table {
    open: Option<Open>,
    close: Option<Close>,
    get_routine: *const c_void,
    program: Option<Attach>,
    interface_open: *const c_void,
    create: Option<Create>,
    bind: Option<Bind>,
    activate: Option<Activate>,
    notify: Option<Notify>,
    notify_async: *const c_void,
    async_result: *const c_void,
    set: Option<Set>,
    get: Option<Get>,
    ioctl: *const c_void,
}
#[repr(C)]
pub(super) struct Registration {
    pub size: u64,
    pub chunk: u32,
    pub headroom: u32,
    pub base: *mut u8,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct RingInfo {
    pub base: *mut u8,
    pub descriptors: u32,
    pub producer: u32,
    pub consumer: u32,
    pub flags: u32,
    pub count: u32,
    pub stride: u32,
    pub reserved: u32,
}
#[repr(C)]
#[derive(Default)]
pub(super) struct InfoSet {
    pub fill: RingInfo,
    pub completion: RingInfo,
    pub rx: RingInfo,
    pub tx: RingInfo,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct Descriptor {
    pub address: u64,
    pub length: u32,
    pub reserved: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct IpPorts {
    address: [u8; 16],
    port_set: *const u8,
    reserved: *const c_void,
}
#[repr(C)]
union Pattern {
    ip_ports: IpPorts,
    storage: [u64; 5],
}
#[repr(C)]
struct Redirect {
    kind: u32,
    target: H,
}
#[repr(C)]
struct Rule {
    kind: u32,
    pattern: Pattern,
    action: u32,
    redirect: Redirect,
}
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Table>() == 112);
    assert!(size_of::<Registration>() == 24);
    assert!(size_of::<RingInfo>() == 40);
    assert!(size_of::<InfoSet>() == 160);
    assert!(size_of::<Descriptor>() == 16);
    assert!(size_of::<Rule>() == 72);
    assert!(
        offset_of!(Table, create) == 40
            && offset_of!(Table, set) == 88
            && offset_of!(Table, get) == 96
    );
    assert!(offset_of!(Registration, base) == 16 && offset_of!(RingInfo, flags) == 20);
    assert!(offset_of!(InfoSet, rx) == 80 && offset_of!(Descriptor, length) == 8);
    assert!(
        offset_of!(Rule, pattern) == 8
            && offset_of!(Rule, action) == 48
            && offset_of!(Rule, redirect) == 56
    );
    assert!(offset_of!(IpPorts, port_set) == 16);
};

pub(super) fn check(op: &'static str, hr: i32) -> io::Result<()> {
    if hr >= 0 {
        return Ok(());
    }
    let code = hr as u32;
    let detail = if code >> 16 == 0x8007 {
        io::Error::from_raw_os_error((code & 0xffff) as i32)
    } else {
        io::Error::from_raw_os_error(hr)
    };
    Err(io::Error::new(
        detail.kind(),
        format!("{op}: HRESULT 0x{code:08X} ({detail})"),
    ))
}
pub(super) struct Handle(H);
impl Handle {
    fn new(h: H) -> io::Result<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(invalid("XDP returned invalid handle"))
        } else {
            Ok(Self(h))
        }
    }
    pub fn raw(&self) -> H {
        self.0
    }
    pub fn close(&mut self) -> io::Result<()> {
        if !self.0.is_null() {
            if unsafe { CloseHandle(self.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            self.0 = null_mut();
        }
        Ok(())
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        if let Err(e) = self.close() {
            cleanup_error("CloseHandle", &e);
        }
    }
}
struct Module(HMODULE);
impl Drop for Module {
    fn drop(&mut self) {
        if unsafe { FreeLibrary(self.0) } == 0 {
            cleanup_error("FreeLibrary", &io::Error::last_os_error());
        }
    }
}

pub(super) struct Api {
    ptr: NonNull<Table>,
    close: Close,
    _module: Module,
    pub version: u32,
}
impl Api {
    pub fn load(path: Option<&Path>) -> io::Result<Self> {
        let path = match path {
            Some(p) if p.is_absolute() => p.to_owned(),
            Some(_) => return Err(invalid("XDP DLL path must be absolute")),
            None => system_dir()?.join("xdpapi.dll"),
        };
        let mut wide: Vec<u16> = OsStr::new(&path).encode_wide().collect();
        if wide.contains(&0) {
            return Err(invalid("NUL in DLL path"));
        }
        wide.push(0);
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let module = Module(h);
        let open = unsafe { GetProcAddress(h, c"XdpOpenApi".as_ptr().cast()) }
            .ok_or_else(io::Error::last_os_error)?;
        let close = unsafe { GetProcAddress(h, c"XdpCloseApi".as_ptr().cast()) }
            .ok_or_else(io::Error::last_os_error)?;
        // The only conversions from untyped exports follow the checked SDK signatures.
        let open: Open = unsafe { transmute(open) };
        let close: Close = unsafe { transmute(close) };
        let mut last = 0;
        for version in [2, 1] {
            let mut t = null();
            last = unsafe { open(version, &mut t) };
            if last < 0 {
                continue;
            }
            let ptr = NonNull::new(t.cast_mut())
                .ok_or_else(|| invalid("XdpOpenApi returned null table"))?;
            let api = Self {
                ptr,
                close,
                _module: module,
                version,
            };
            let t = api.table();
            if t.create.is_none()
                || t.bind.is_none()
                || t.activate.is_none()
                || t.set.is_none()
                || t.get.is_none()
                || t.notify.is_none()
                || t.program.is_none()
            {
                return Err(invalid("incomplete XDP function table"));
            }
            return Ok(api);
        }
        check("XdpOpenApi", last)?;
        Err(invalid("no usable XDP API version"))
    }
    fn table(&self) -> &Table {
        unsafe { self.ptr.as_ref() }
    }
    pub fn socket(&self) -> io::Result<Handle> {
        let mut h = null_mut();
        check("XskCreate", unsafe {
            (self.table().create.unwrap())(&mut h)
        })?;
        Handle::new(h)
    }
    pub fn set<T>(&self, h: H, id: u32, value: &T) -> io::Result<()> {
        check("XskSetSockopt", unsafe {
            (self.table().set.unwrap())(h, id, (value as *const T).cast(), size_of::<T>() as u32)
        })
    }
    pub fn bind(&self, h: H, nic: u32, q: u32, mode: u32) -> io::Result<()> {
        check("XskBind", unsafe {
            (self.table().bind.unwrap())(h, nic, q, flags::BIND_RX | flags::BIND_TX | mode)
        })
    }
    pub fn activate(&self, h: H) -> io::Result<()> {
        check("XskActivate", unsafe {
            (self.table().activate.unwrap())(h, 0)
        })
    }
    pub fn get<T: Default>(&self, h: H, id: u32) -> io::Result<T> {
        let mut v = T::default();
        let mut n = size_of::<T>() as u32;
        check("XskGetSockopt", unsafe {
            (self.table().get.unwrap())(h, id, (&raw mut v).cast(), &mut n)
        })?;
        if n as usize != size_of::<T>() {
            return Err(invalid("XskGetSockopt returned unexpected size"));
        }
        Ok(v)
    }
    pub fn notify(&self, h: H, flags: u32, timeout: u32) -> io::Result<u32> {
        let mut result = 0;
        let hr = unsafe { (self.table().notify.unwrap())(h, flags, timeout, &mut result) };
        // Win32 wait, general, and semaphore timeout forms.
        if flags & (flags::WAIT_RX | flags::WAIT_TX) != 0
            && matches!(hr as u32, 0x80070102 | 0x800705b4 | 0x80070079)
        {
            return Ok(0);
        }
        check("XskNotifySocket", hr)?;
        Ok(result)
    }
    pub fn attach(
        &self,
        h: H,
        nic: u32,
        q: u32,
        mode: u32,
        ip: std::net::IpAddr,
        set: &[u8; 8192],
    ) -> io::Result<Handle> {
        let mut addr = [0; 16];
        let kind = match ip {
            std::net::IpAddr::V4(v) => {
                addr[..4].copy_from_slice(&v.octets());
                12
            }
            std::net::IpAddr::V6(v) => {
                addr = v.octets();
                13
            }
        };
        let mut pattern = Pattern { storage: [0; 5] };
        pattern.ip_ports = IpPorts {
            address: addr,
            port_set: set.as_ptr(),
            reserved: null(),
        };
        let rule = Rule {
            kind,
            pattern,
            action: 2,
            redirect: Redirect { kind: 0, target: h },
        };
        let mut program = null_mut();
        check("XdpCreateProgram", unsafe {
            (self.table().program.unwrap())(nic, &[0, 0, 0], q, mode, &rule, 1, &mut program)
        })?;
        Handle::new(program)
    }
}
impl Drop for Api {
    fn drop(&mut self) {
        unsafe { (self.close)(self.ptr.as_ptr()) };
    }
}
