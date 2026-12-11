use super::{
    Address, Arc, CaptureBatch, CompiledRuleSet, Driver, Egress, IpInterval, Rc, Sender, TxBatch,
    WorkerShard, io, thread,
};
use std::cell::RefCell;
use windivert::NetworkRxWait;

pub(super) enum Event {
    Batch(IpInterval, CaptureBatch),
    Failed(IpInterval, io::Error),
    Rules(Arc<CompiledRuleSet>),
    Stop,
}

pub(super) struct BatchEgress {
    pub driver: Arc<Driver>,
    tx: RefCell<TxBatch>,
}
impl Egress for BatchEgress {
    fn send(&self, bytes: &[u8], address: &Address) -> io::Result<()> {
        self.tx.borrow_mut().push(&self.driver, bytes, address)
    }
    fn flush(&self) -> io::Result<()> {
        self.tx.borrow_mut().flush(&self.driver)
    }
    fn inject(&self, bytes: &mut [u8], address: &Address, outbound: bool) -> io::Result<()> {
        let mut tx = self.tx.borrow_mut();
        tx.push_injected(&self.driver, bytes, address, outbound)?;
        if outbound {
            // The sampled WAN leg may not wait behind a batch-fill policy.
            tx.flush(&self.driver)?;
        }
        Ok(())
    }
}

pub(super) struct Reader {
    pub egress: Rc<BatchEgress>,
    pub recycle: Sender<CaptureBatch>,
    pub join: thread::JoinHandle<()>,
    pub enabled: bool,
    pub reserved: usize,
}
impl Reader {
    pub fn open(worker: &WorkerShard, interval: IpInterval) -> io::Result<Self> {
        let cfg = &worker.config.runtime;
        let reserved = CaptureBatch::reserved_bytes(cfg.batch_packets)? * cfg.capture_pool_slots
            + TxBatch::reserved_bytes(cfg.batch_packets)?;
        if reserved > worker.io_limit.saturating_sub(worker.io_reserved) {
            return Err(io::Error::other("worker packet arena budget exhausted"));
        }
        let (recycle, free) = crossbeam_channel::bounded(cfg.capture_pool_slots);
        for _ in 0..cfg.capture_pool_slots {
            recycle
                .try_send(CaptureBatch::new(cfg.batch_packets)?)
                .map_err(|_| io::Error::other("capture pool initialization"))?;
        }
        let tx = TxBatch::new(cfg.batch_packets)?;
        let mut wait = NetworkRxWait::new()?;
        let input = Driver::open_interval_shard(interval, worker.id, worker.count)?;
        let driver = Arc::clone(&input);
        let events = worker.events.clone();
        let join = thread::Builder::new()
            .name(format!("rx-{}-{}", interval.start, worker.id))
            .spawn(move || {
                while let Ok(mut batch) = free.recv() {
                    if let Err(error) = input.receive_batch(&mut batch, &mut wait) {
                        let _ = events.send(Event::Failed(interval, error));
                        break;
                    }
                    // Backpressure holds the entire completed slab until its receiver has room.
                    if events.send(Event::Batch(interval, batch)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            egress: Rc::new(BatchEgress {
                driver,
                tx: RefCell::new(tx),
            }),
            recycle,
            join,
            enabled: true,
            reserved,
        })
    }
}
