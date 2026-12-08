use std::{
    ffi::OsString,
    io,
    path::PathBuf,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering::Release},
    },
    time::Duration,
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};
const NAME: &str = "bbr3-edge-relay";
pub(crate) mod admin;
static CONFIG: OnceLock<PathBuf> = OnceLock::new();
define_windows_service!(entry, service_main);

pub fn dispatch(path: PathBuf) -> io::Result<()> {
    CONFIG
        .set(path)
        .map_err(|_| io::Error::other("service already initialized"))?;
    service_dispatcher::start(NAME, entry).map_err(io::Error::other)
}
fn report(handle: ServiceStatusHandle, state: ServiceState, code: u32) -> io::Result<()> {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: if code == 0 {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::ServiceSpecific(code)
            },
            checkpoint: u32::from(pending),
            wait_hint: if pending {
                Duration::from_secs(20)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
        .map_err(io::Error::other)
}
fn service_main(_: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let shared = Arc::new(OnceLock::new());
    let notify = shared.clone();
    let handler = service_control_handler::register(NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            flag.store(true, Release);
            if let Some(h) = notify.get() {
                let _ = report(*h, ServiceState::StopPending, 0);
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    });
    let Ok(handle) = handler else { return };
    let _ = shared.set(handle);
    let result = report(handle, ServiceState::StartPending, 0).and_then(|()| {
        let path = CONFIG
            .get()
            .cloned()
            .ok_or_else(|| io::Error::other("missing service configuration"))?;
        crate::runtime::run(path, stop, move || report(handle, ServiceState::Running, 0))
    });
    let _ = report(handle, ServiceState::Stopped, u32::from(result.is_err()));
}
