use super::{AdaptiveWait, Arc, AtomicBool, Duration, Event, Instant, Receiver, Sender, Wake, io};
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null,
    sync::atomic::Ordering::SeqCst,
};
use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_PARAMETER, HANDLE, WAIT_OBJECT_0},
    System::Threading::{
        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, CreateEventW, CreateWaitableTimerExW, INFINITE,
        SetEvent, SetWaitableTimer, TIMER_ALL_ACCESS, WaitForMultipleObjects,
    },
};

fn owned(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() {
        Err(io::Error::last_os_error())
    }
    // Each successful Create* call here transfers one fresh handle to this owner.
    else {
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
}

struct Signal {
    handle: OwnedHandle,
    parked: AtomicBool,
}
#[derive(Clone)]
pub(super) struct EventSender {
    queue: Sender<Event>,
    signal: Arc<Signal>,
}
impl EventSender {
    pub fn channel(size: usize) -> io::Result<(Self, Receiver<Event>)> {
        let handle = owned(unsafe { CreateEventW(null(), 0, 0, null()) })?;
        let (queue, rx) = crossbeam_channel::bounded(size);
        Ok((
            Self {
                queue,
                signal: Arc::new(Signal {
                    handle,
                    parked: false.into(),
                }),
            },
            rx,
        ))
    }
    fn notify(&self) -> io::Result<()> {
        if self.signal.parked.swap(false, SeqCst)
            && unsafe { SetEvent(self.signal.handle.as_raw_handle()) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn send(&self, event: Event) -> io::Result<()> {
        self.queue
            .send(event)
            .map_err(|_| io::Error::other("worker disconnected"))?;
        self.notify()
    }
    pub fn try_send(&self, event: Event) -> io::Result<()> {
        self.queue
            .try_send(event)
            .map_err(|_| io::Error::other("worker queue unavailable"))?;
        self.notify()
    }
}

pub(super) struct DeadlineWait {
    timer: OwnedHandle,
    adaptive: AdaptiveWait,
}
impl DeadlineWait {
    pub fn new() -> io::Result<Self> {
        let create = |flags| {
            owned(unsafe { CreateWaitableTimerExW(null(), null(), flags, TIMER_ALL_ACCESS) })
        };
        let timer = create(CREATE_WAITABLE_TIMER_HIGH_RESOLUTION).or_else(|err| {
            if err.raw_os_error() == Some(i32::from_ne_bytes(ERROR_INVALID_PARAMETER.to_ne_bytes()))
            {
                create(0)
            } else {
                Err(err)
            }
        })?;
        Ok(Self {
            timer,
            adaptive: AdaptiveWait::default(),
        })
    }
    pub fn wait(
        &mut self,
        rx: &Receiver<Event>,
        sender: &EventSender,
        deadline: Option<Instant>,
        ceiling: Duration,
    ) -> io::Result<Wake<Event>> {
        let handles = [
            sender.signal.handle.as_raw_handle(),
            self.timer.as_raw_handle(),
        ];
        loop {
            match rx.try_recv() {
                Ok(event) => return Ok(Wake::Input(event)),
                Err(crossbeam_channel::TryRecvError::Disconnected) => return Ok(Wake::Closed),
                Err(crossbeam_channel::TryRecvError::Empty) => {}
            }
            let target = if let Some(at) = deadline {
                let now = Instant::now();
                if now >= at {
                    return Ok(Wake::Deadline);
                }
                let remaining = at - now;
                let spin = self.adaptive.window(ceiling);
                if remaining <= spin {
                    std::hint::spin_loop();
                    continue;
                }
                let sleep = remaining.saturating_sub(spin);
                let ticks = -(i64::try_from(sleep.as_nanos().div_ceil(100)).unwrap_or(i64::MAX));
                if unsafe { SetWaitableTimer(handles[1], &raw const ticks, 0, None, null(), 0) }
                    == 0
                {
                    return Err(io::Error::last_os_error());
                }
                at.checked_sub(spin)
            } else {
                None
            };
            // Arm, then check again. A producer racing the second check either
            // leaves a message in the queue or signals the auto-reset event.
            sender.signal.parked.store(true, SeqCst);
            if let Ok(event) = rx.try_recv() {
                sender.signal.parked.store(false, SeqCst);
                return Ok(Wake::Input(event));
            }
            let count = if target.is_some() { 2 } else { 1 };
            let result = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, INFINITE) };
            sender.signal.parked.store(false, SeqCst);
            if result == WAIT_OBJECT_0 + 1 {
                if let Some(at) = target {
                    self.adaptive.observe(at.elapsed());
                }
            } else if result != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    #[test]
    fn arrival_interrupts_deadline_and_idle_then_timer_expires() {
        let (tx, rx) = EventSender::channel(1).unwrap();
        let mut driver = DeadlineWait::new().unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(4));
                tx.send(Event::Stop).unwrap();
                tx.send(Event::Stop).unwrap();
            });
            for deadline in [Some(Instant::now() + Duration::from_secs(2)), None] {
                assert!(matches!(
                    driver.wait(&rx, &tx, deadline, Duration::ZERO).unwrap(),
                    Wake::Input(Event::Stop)
                ));
            }
        });
        let deadline = Instant::now() + Duration::from_micros(350);
        assert!(matches!(
            driver
                .wait(&rx, &tx, Some(deadline), Duration::from_micros(40))
                .unwrap(),
            Wake::Deadline
        ));
        assert!(Instant::now() >= deadline);
    }
}
