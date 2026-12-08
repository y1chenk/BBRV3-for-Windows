use super::NAME;
use crate::ServiceAction;
use bbr3_edge_relay::config::Config;
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    io,
    path::Path,
    thread,
    time::{Duration, Instant},
};
use windows_service::{
    Error,
    service::{
        Service, ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
    ERROR_SERVICE_NOT_ACTIVE,
};

fn io_error(error: Error) -> io::Error {
    match error {
        Error::Winapi(error) => error,
        error => io::Error::other(error),
    }
}

fn has_error(error: &Error, code: u32) -> bool {
    matches!(error, Error::Winapi(e) if e.raw_os_error() == Some(code as i32))
}

fn settle(service: &Service, deadline: Instant) -> io::Result<ServiceStatus> {
    loop {
        let status = service.query_status().map_err(io_error)?;
        if !matches!(
            status.current_state,
            ServiceState::StartPending
                | ServiceState::StopPending
                | ServiceState::ContinuePending
                | ServiceState::PausePending
        ) {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "Windows Service Control Manager still reports {:?}",
                    status.current_state
                ),
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn expect_state(service: &Service, deadline: Instant, expected: ServiceState) -> io::Result<()> {
    let status = settle(service, deadline)?;
    if status.current_state == expected {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "SCM reports {:?} with exit status {:?}",
        status.current_state, status.exit_code,
    )))
}

fn install(config: &Path) -> io::Result<()> {
    let config = config.canonicalize()?;
    Config::load(&config)?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(io_error)?;
    manager
        .create_service(
            &ServiceInfo {
                name: NAME.into(),
                display_name: "BBR3 Edge Relay".into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::OnDemand,
                error_control: ServiceErrorControl::Normal,
                executable_path: std::env::current_exe()?,
                launch_arguments: vec![
                    "service".into(),
                    "--config".into(),
                    config.into_os_string(),
                ],
                dependencies: vec![],
                account_name: None,
                account_password: None,
            },
            ServiceAccess::QUERY_STATUS,
        )
        .map_err(io_error)?;
    Ok(())
}

pub(crate) fn manage(action: ServiceAction, config: &Path) -> io::Result<Value> {
    if matches!(action, ServiceAction::Install) {
        install(config)?;
        return Ok(json!({"service":NAME,"action":"install","state":"installed"}));
    }
    let (verb, state, rights) = match action {
        ServiceAction::Start => ("start", "running", ServiceAccess::START),
        ServiceAction::Stop => ("stop", "stopped", ServiceAccess::STOP),
        ServiceAction::Uninstall => (
            "uninstall",
            "unregistered",
            ServiceAccess::STOP | ServiceAccess::DELETE,
        ),
        ServiceAction::Install => unreachable!(),
    };
    let result = json!({"service":NAME,"action":verb,"state":state});
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io_error)?;
    let service = match manager.open_service(NAME, ServiceAccess::QUERY_STATUS | rights) {
        Ok(service) => service,
        Err(error)
            if matches!(action, ServiceAction::Uninstall)
                && has_error(&error, ERROR_SERVICE_DOES_NOT_EXIST) =>
        {
            return Ok(result);
        }
        Err(error) => return Err(io_error(error)),
    };
    let deadline = Instant::now() + Duration::from_secs(45);
    if matches!(action, ServiceAction::Start) {
        if settle(&service, deadline)?.current_state != ServiceState::Running {
            if let Err(error) = service.start::<&OsStr>(&[])
                && !has_error(&error, ERROR_SERVICE_ALREADY_RUNNING)
            {
                return Err(io_error(error));
            }
            expect_state(&service, deadline, ServiceState::Running)?;
        }
    } else {
        if settle(&service, deadline)?.current_state != ServiceState::Stopped {
            if let Err(error) = service.stop()
                && !has_error(&error, ERROR_SERVICE_NOT_ACTIVE)
            {
                return Err(io_error(error));
            }
            expect_state(&service, deadline, ServiceState::Stopped)?;
        }
        if matches!(action, ServiceAction::Uninstall)
            && let Err(error) = service.delete()
            && !has_error(&error, ERROR_SERVICE_MARKED_FOR_DELETE)
        {
            return Err(io_error(error));
        }
    }
    Ok(result)
}
