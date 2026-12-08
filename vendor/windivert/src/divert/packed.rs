//! Packed NETWORK I/O. The caller owns the storage across calls.
use super::WinDivert;
use crate::{address::WinDivertAddress, layer::NetworkLayer};
use std::{
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};
use windivert_sys::{address::WINDIVERT_ADDRESS, WinDivertRecvEx, WinDivertSendEx};
use windows::{
    core::PCWSTR,
    Win32::{
        Foundation::{ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, HANDLE, WAIT_OBJECT_0},
        System::{
            Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE},
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        },
    },
};

type Address = WinDivertAddress<NetworkLayer>;

/// Maximum number of addresses permitted by the driver ABI.
pub const NETWORK_BATCH_MAX: usize = windivert_sys::WINDIVERT_BATCH_MAX as usize;

fn manual_event() -> io::Result<OwnedHandle> {
    // The unnamed event is new and the returned handle is owned by this caller.
    let event =
        unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(io::Error::other)?;
    Ok(unsafe { OwnedHandle::from_raw_handle(event.0 as _) })
}

fn event_handle(event: &OwnedHandle) -> HANDLE {
    HANDLE(event.as_raw_handle() as isize)
}

/// A reusable manual-reset completion event for one outstanding receive at a time.
pub struct NetworkRxWait(OwnedHandle);

impl NetworkRxWait {
    /// Allocate one wait event before the receive loop.
    pub fn new() -> io::Result<Self> {
        Ok(Self(manual_event()?))
    }
}

/// A sticky signal to cancel a pending receive and reject future receives.
pub struct NetworkRxAbort {
    event: OwnedHandle,
    requested: AtomicBool,
}

impl NetworkRxAbort {
    /// Create an initially inactive signal.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            event: manual_event()?,
            requested: false.into(),
        })
    }

    /// Request forced cancellation. A receive already completed by the driver may still succeed.
    pub fn request(&self) -> io::Result<()> {
        self.requested.store(true, Ordering::Release);
        if !unsafe { SetEvent(event_handle(&self.event)) }.as_bool() {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }
}

fn complete_receive(
    handle: HANDLE,
    overlapped: *mut OVERLAPPED,
    completion: HANDLE,
    abort: &NetworkRxAbort,
    packet_len: &mut u32,
) -> io::Result<()> {
    let handles = [completion, event_handle(&abort.event)];
    let mut wait_error = None;
    // Completion comes first if both events are ready. A request that already
    // completed also survives a CancelIoEx call racing the completion.
    let cancel = if abort.requested() {
        true
    } else {
        // Both events remain open for the entire wait.
        let status = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        if status.0 > WAIT_OBJECT_0.0 + 1 {
            wait_error = Some(io::Error::last_os_error());
        }
        status != WAIT_OBJECT_0
    };
    if cancel {
        // This points to the exact request issued on `handle`. Cancellation
        // can race success, so the completion call below determines the result.
        let _ = unsafe { CancelIoEx(handle, Some(overlapped)) };
    }
    // Always reap the pending operation before any OVERLAPPED, packet storage
    // or metadata storage goes out of scope, even if a wait or cancel failed.
    let ok = unsafe { GetOverlappedResult(handle, overlapped, packet_len, true) };
    if let Some(error) = wait_error {
        return Err(error);
    }
    if !ok.as_bool() {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reusable, layer-typed output storage for WinDivertRecvEx.
pub struct NetworkRxAddresses {
    slots: Vec<Address>,
    filled: usize,
}

impl NetworkRxAddresses {
    /// Allocate space for a bounded number of packet metadata records.
    pub fn new(count: usize) -> io::Result<Self> {
        check_count(count)?;
        let mut slots = Vec::new();
        slots.try_reserve_exact(count).map_err(io::Error::other)?;
        slots.resize_with(count, || Address::from_raw(WINDIVERT_ADDRESS::default()));
        Ok(Self { slots, filled: 0 })
    }

    /// Addresses written by the last successful receive.
    pub fn received(&self) -> &[Address] {
        &self.slots[..self.filled]
    }
}

fn check_count(count: usize) -> io::Result<()> {
    if !(1..=NETWORK_BATCH_MAX).contains(&count) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid network batch count",
        ));
    }
    Ok(())
}

fn packet_bytes(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "packet buffer exceeds WinDivert length",
        )
    })
}

impl WinDivert<NetworkLayer> {
    /// Receive packed IP packets and metadata in one driver call. `limit` is a
    /// maximum. A single queued packet is sufficient to complete the receive.
    pub fn recv_ex_into(
        &self,
        bytes: &mut [u8],
        addresses: &mut NetworkRxAddresses,
        limit: usize,
    ) -> io::Result<usize> {
        self.receive_network_batch(bytes, addresses, limit, None)
    }

    /// Receive one packed batch, with cancellation of a pending operation on `abort`.
    pub fn recv_ex_into_cancellable(
        &self,
        bytes: &mut [u8],
        addresses: &mut NetworkRxAddresses,
        limit: usize,
        wait: &mut NetworkRxWait,
        abort: &NetworkRxAbort,
    ) -> io::Result<usize> {
        self.receive_network_batch(bytes, addresses, limit, Some((wait, abort)))
    }

    fn receive_network_batch(
        &self,
        bytes: &mut [u8],
        addresses: &mut NetworkRxAddresses,
        limit: usize,
        events: Option<(&mut NetworkRxWait, &NetworkRxAbort)>,
    ) -> io::Result<usize> {
        addresses.filled = 0;
        check_count(limit)?;
        if limit > addresses.slots.len() || bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid receive capacity",
            ));
        }
        let mut request = OVERLAPPED::default();
        let mut completion = HANDLE::default();
        let overlapped = if let Some((wait, abort)) = &events {
            if abort.requested() {
                return Err(io::Error::from_raw_os_error(
                    ERROR_OPERATION_ABORTED.0 as i32,
                ));
            }
            completion = event_handle(&wait.0);
            request.hEvent = completion;
            &raw mut request
        } else {
            ptr::null_mut()
        };
        let bytes_len = packet_bytes(bytes.len())?;
        let mut packet_len = 0u32;
        let mut addr_len = (limit * size_of::<Address>()) as u32;
        // SAFETY: Address is repr(transparent) over WINDIVERT_ADDRESS. Both
        // exclusive slices and addr_len remain live through terminal completion.
        let ok = unsafe {
            WinDivertRecvEx(
                self.handle,
                bytes.as_mut_ptr().cast(),
                bytes_len,
                &mut packet_len,
                0,
                addresses.slots.as_mut_ptr().cast(),
                &mut addr_len,
                overlapped,
            )
        };
        if !ok.as_bool() {
            let error = io::Error::last_os_error();
            match events {
                Some((_, abort)) if error.raw_os_error() == Some(ERROR_IO_PENDING.0 as i32) => {
                    complete_receive(self.handle, overlapped, completion, abort, &mut packet_len)?;
                }
                _ => return Err(error),
            }
        }
        let count = addr_len as usize / size_of::<Address>();
        if count == 0
            || count > limit
            || addr_len as usize % size_of::<Address>() != 0
            || packet_len == 0
            || packet_len > bytes_len
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "inconsistent RecvEx lengths",
            ));
        }
        addresses.filled = count;
        Ok(packet_len as usize)
    }

    /// Submit contiguous, already-framed IP packets in one driver operation.
    /// A successful return is a byte count. An error may have side effects
    /// and must not cause the caller to replay the submission.
    pub fn send_ex_packed(&self, bytes: &[u8], addresses: &[Address]) -> io::Result<usize> {
        check_count(addresses.len())?;
        let bytes_len = packet_bytes(bytes.len())?;
        let mut sent = 0u32;
        // SAFETY: Address has the ABI of WINDIVERT_ADDRESS. Both packed input
        // slices remain immutable until WinDivert completes this synchronous call.
        let ok = unsafe {
            WinDivertSendEx(
                self.handle,
                bytes.as_ptr().cast(),
                bytes_len,
                &mut sent,
                0,
                addresses.as_ptr().cast(),
                std::mem::size_of_val(addresses) as u32,
                ptr::null_mut(),
            )
        };
        if !ok.as_bool() {
            return Err(io::Error::last_os_error());
        }
        Ok(sent as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};
    use windows::{
        core::HSTRING,
        Win32::{
            Foundation::ERROR_PIPE_CONNECTED,
            Storage::FileSystem::{
                CreateFileW, ReadFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED,
                FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
            },
            System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_TYPE_BYTE},
        },
    };

    #[test]
    fn abort_reaps_a_truly_pending_windows_request() {
        let name = HSTRING::from(format!(r"\\.\pipe\bbr3-overlapped-{}", std::process::id()));
        let server = unsafe {
            CreateNamedPipeW(
                &name,
                PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE,
                1,
                0,
                512,
                0,
                None,
            )
        };
        assert!(!server.is_invalid(), "{}", io::Error::last_os_error());
        let _server = unsafe { OwnedHandle::from_raw_handle(server.0 as _) };
        let client = unsafe {
            CreateFileW(
                &name,
                FILE_GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                HANDLE::default(),
            )
        }
        .unwrap();
        let _client = unsafe { OwnedHandle::from_raw_handle(client.0 as _) };

        let wait = NetworkRxWait::new().unwrap();
        let completion = event_handle(&wait.0);
        let mut request = OVERLAPPED {
            hEvent: completion,
            ..Default::default()
        };
        let overlapped = &raw mut request;
        assert!(!unsafe { ConnectNamedPipe(server, Some(overlapped)) }.as_bool());
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(ERROR_PIPE_CONNECTED.0 as i32)
        );

        let mut byte = 0u8;
        let mut read = 0;
        assert!(!unsafe {
            ReadFile(
                server,
                Some((&raw mut byte).cast()),
                1,
                None,
                Some(overlapped),
            )
        }
        .as_bool());
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(ERROR_IO_PENDING.0 as i32)
        );
        let abort = NetworkRxAbort::new().unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(10));
                abort.request().unwrap();
            });
            let error =
                complete_receive(server, overlapped, completion, &abort, &mut read).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(ERROR_OPERATION_ABORTED.0 as i32));
        });
        assert!(abort.requested());
    }
}
