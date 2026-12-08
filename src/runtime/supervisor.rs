use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub(super) fn run(
    path: PathBuf,
    config: Config,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let cpus = placement::placements(&config)?;
    let count = cpus.len();
    let metrics = Arc::new(Metrics {
        workers: (0..count).map(|_| Default::default()).collect(),
        ..Default::default()
    });
    let http = server::serve(config.telemetry.listen, metrics.clone(), stop.clone())?;
    let (started, starts) = crossbeam_channel::bounded(count);
    let (ended, ends) = crossbeam_channel::bounded(count);
    let mut workers = Vec::with_capacity(count);
    let mut channels = Vec::with_capacity(count);
    let result = (|| {
        for (id, cpu) in cpus.into_iter().enumerate() {
            let (tx, rx) = EventSender::channel(config.runtime.queue_batches)?;
            channels.push(tx.clone());
            let (flag, metrics, cfg) = (stop.clone(), metrics.clone(), config.clone());
            let (started, ended) = (started.clone(), ended.clone());
            workers.push(
                thread::Builder::new()
                    .name(format!("bbr3-worker-{id}"))
                    .spawn(move || {
                        let result = (|| {
                            placement::pin(cpu)?;
                            // Construct slabs and TCP state after applying affinity (Windows first touch).
                            let mut worker =
                                WorkerShard::new(id, count, cfg, metrics, flag, tx, rx)?;
                            let result = catch_unwind(AssertUnwindSafe(|| {
                                worker.run(move || started.send(()).map_err(io::Error::other))
                            }))
                            .unwrap_or_else(|_| Err(io::Error::other("transport worker panicked")));
                            let cleanup = worker.shutdown();
                            result.and(cleanup)
                        })();
                        let _ = ended.send(());
                        result
                    })?,
            );
        }
        drop(started);
        drop(ended);
        if starts.iter().count() != count {
            return Err(io::Error::other("worker startup failed"));
        }
        ready()?;
        let mut next = Instant::now() + RELOAD;
        let mut wanted = Arc::new(config.target_ips.clone());
        let mut notify = vec![false; count];
        while !stop.load(Acquire) {
            if ends.recv_timeout(Duration::from_millis(100)).is_ok() {
                break;
            }
            if Instant::now() >= next {
                if let Ok(cfg) = Config::load(&path) {
                    if cfg.target_ips != *wanted {
                        wanted = Arc::new(cfg.target_ips);
                        notify.fill(true);
                    }
                }
                next = Instant::now() + RELOAD;
            }
            for (dirty, channel) in notify.iter_mut().zip(&channels) {
                if *dirty && channel.try_send(Event::Targets(wanted.clone())).is_ok() {
                    *dirty = false;
                }
            }
        }
        Ok(())
    })();
    stop.store(true, Release);
    for tx in channels {
        let _ = tx.try_send(Event::Stop);
    }
    let mut worker_error = None;
    for worker in workers {
        if let Err(error) = worker
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("worker panicked")))
        {
            worker_error.get_or_insert(error);
        }
    }
    let _ = http.join();
    worker_error.map_or(result, Err)
}
