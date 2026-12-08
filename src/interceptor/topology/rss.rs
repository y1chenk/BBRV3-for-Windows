//! Query the local NetAdapter CIM provider through COM. This is startup I/O.
use super::Rss;
use std::{
    collections::BTreeMap,
    io,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::RPC_E_CHANGED_MODE,
        System::{
            Com::*,
            Ole::VariantClear,
            Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE},
            Wmi::*,
        },
    },
    core::{BSTR, Error, PCWSTR, w},
};

fn com_error(operation: &str, error: Error) -> io::Error {
    io::Error::other(format!(
        "{operation}: HRESULT 0x{:08X} ({error})",
        error.code().0 as u32
    ))
}

struct Apartment;
impl Apartment {
    fn enter() -> io::Result<Option<Self>> {
        match unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) } {
            Ok(()) => Ok(Some(Self)),
            // The caller already owns an STA. Reuse it without altering its reference count.
            Err(e) if e.code() == RPC_E_CHANGED_MODE => Ok(None),
            Err(e) => Err(com_error("CoInitializeEx", e)),
        }
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}

struct Property(VARIANT);
impl Property {
    fn get(row: &IWbemClassObject, name: PCWSTR) -> io::Result<Self> {
        let mut field = Self(VARIANT::default());
        unsafe { row.Get(name, 0, &mut field.0, None, None) }
            .map_err(|e| com_error("IWbemClassObject::Get", e))?;
        Ok(field)
    }
    fn value(&self) -> &VARIANT_0_0 {
        // IWbemClassObject::Get initialized the VARIANT; the tag gates each union read.
        unsafe { &self.0.Anonymous.Anonymous }
    }
    fn string(&self) -> Option<String> {
        let v = self.value();
        (v.vt == VT_BSTR)
            .then(|| unsafe { String::from_utf16_lossy(v.Anonymous.bstrVal.as_wide()) })
    }
    fn boolean(&self) -> Option<bool> {
        let v = self.value();
        (v.vt == VT_BOOL).then(|| unsafe { v.Anonymous.boolVal.0 != 0 })
    }
    fn unsigned(&self) -> Option<u32> {
        let v = self.value();
        // CIM_UINT32 can be marshalled as the bit pattern of a VT_I4.
        match v.vt {
            VT_I4 => Some(unsafe { v.Anonymous.lVal } as u32),
            VT_UI4 => Some(unsafe { v.Anonymous.ulVal }),
            _ => None,
        }
    }
}
impl Drop for Property {
    fn drop(&mut self) {
        if let Err(e) = unsafe { VariantClear(&mut self.0) } {
            super::super::cleanup_error("VariantClear", &com_error("RSS property", e));
        }
    }
}

fn read_row(row: &IWbemClassObject) -> io::Result<(String, Rss)> {
    let name = Property::get(row, w!("Name"))?
        .string()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::Error::other("RSS provider returned an empty adapter name"))?;
    let failure = || io::Error::other(format!("incomplete RSS settings for {name}"));
    let enabled = Property::get(row, w!("Enabled"))?
        .boolean()
        .ok_or_else(&failure)?;
    let configured_queues = Property::get(row, w!("NumberOfReceiveQueues"))?
        .unsigned()
        .ok_or_else(failure)?;
    Ok((
        name.to_lowercase(),
        Rss {
            enabled,
            configured_queues,
        },
    ))
}

pub(super) fn settings(diagnostics: &mut Vec<String>) -> io::Result<BTreeMap<String, Rss>> {
    let _apartment = Apartment::enter()?;
    let locator: IWbemLocator =
        unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| com_error("CoCreateInstance(WbemLocator)", e))?;
    let empty = BSTR::new();
    let services = unsafe {
        locator.ConnectServer(
            &BSTR::from(r"ROOT\StandardCimv2"),
            &empty,
            &empty,
            &empty,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
            &empty,
            None,
        )
    }
    .map_err(|e| com_error("IWbemLocator::ConnectServer", e))?;
    unsafe {
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(|e| com_error("CoSetProxyBlanket", e))?;
    let rows = unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(
                "SELECT Name, Enabled, NumberOfReceiveQueues FROM MSFT_NetAdapterRssSettingData",
            ),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .map_err(|e| com_error("IWbemServices::ExecQuery", e))?;
    let mut result = BTreeMap::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            diagnostics.push("RSS inventory timed out".into());
            break;
        }
        let mut objects = [None];
        let mut returned = 0;
        let hr = unsafe {
            rows.Next(
                remaining.as_millis().max(1) as i32,
                &mut objects,
                &mut returned,
            )
        };
        if let Err(e) = hr.ok() {
            diagnostics.push(com_error("IEnumWbemClassObject::Next", e).to_string());
            break;
        }
        if let Some(row) = objects[0].take() {
            if returned != 1 {
                return Err(io::Error::other("invalid WMI result count"));
            }
            match read_row(&row) {
                Ok((name, rss)) => {
                    result.insert(name, rss);
                }
                Err(e) => diagnostics.push(e.to_string()),
            }
        } else if returned != 0 {
            return Err(io::Error::other("missing WMI result row"));
        }
        if hr.0 == WBEM_S_FALSE.0 || hr.0 == WBEM_S_NO_MORE_DATA.0 {
            break;
        }
        if returned == 0 && hr.0 != WBEM_S_TIMEDOUT.0 {
            return Err(io::Error::other(format!(
                "unexpected WMI enumeration status 0x{:08X}",
                hr.0 as u32
            )));
        }
    }
    Ok(result)
}
