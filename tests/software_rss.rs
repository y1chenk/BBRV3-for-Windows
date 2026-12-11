#![cfg(windows)]
use bbr3_edge_relay::interceptor::{SoftwareFlowKey, SoftwareRssRouter};
use std::{collections::HashMap, io, net::SocketAddr, thread};

#[test]
fn software_rss_preserves_bidirectional_single_owner_across_reconfiguration() -> io::Result<()> {
    const WORKERS: usize = 4;
    let mut router = SoftwareRssRouter::new([0xa5; 40], WORKERS, vec![0, 1, 2, 3], 512)?;
    let dst = SocketAddr::from(([198, 51, 100, 10], 443));
    let flows = (20_000..20_256)
        .map(|p| {
            let src = SocketAddr::from(([192, 0, 2, 1], p));
            Ok((
                SoftwareFlowKey::new(7, src, dst)?,
                SoftwareFlowKey::new(7, dst, src)?,
            ))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let expected = flows
        .iter()
        .map(|(a, _)| router.owner_for(*a))
        .collect::<io::Result<Vec<_>>>()?;
    assert!(router.reconfigure(vec![WORKERS]).is_err());
    router.reconfigure(vec![3, 2, 1, 0])?;
    thread::scope(|scope| -> io::Result<()> {
        let mut senders = Vec::new();
        let mut workers = Vec::new();
        for worker in 0..WORKERS {
            let (tx, rx) = crossbeam_channel::bounded::<(SoftwareFlowKey, usize)>(32);
            senders.push(tx);
            workers.push(scope.spawn(move || {
                let mut state = HashMap::new();
                for (flow, sequence) in rx {
                    let next = state.entry(flow).or_insert(0usize);
                    assert_eq!(*next, sequence, "worker {worker} flow reordered");
                    *next += 1;
                }
                state
            }));
        }
        for sequence in 0..8 {
            for ((fwd, rev), &owner) in flows.iter().zip(&expected) {
                let key = if sequence % 2 == 0 { *fwd } else { *rev };
                assert_eq!(router.owner_for(key)?, owner);
                senders
                    .get(owner)
                    .ok_or_else(|| io::Error::other("invalid dispatched worker"))?
                    .send((key, sequence))
                    .map_err(io::Error::other)?;
            }
        }
        drop(senders);
        let mut unique = HashMap::new();
        for (worker, handle) in workers.into_iter().enumerate() {
            let state = handle
                .join()
                .map_err(|_| io::Error::other("simulated worker panicked"))?;
            for (flow, count) in state {
                assert_eq!(count, 8);
                assert!(
                    unique.insert(flow, worker).is_none(),
                    "flow has multiple owners"
                );
            }
        }
        assert_eq!(unique.len(), flows.len());
        Ok(())
    })?;
    for (key, _) in flows {
        assert!(router.release(key).is_some());
        assert!(router.release(key).is_none());
    }
    Ok(())
}

#[test]
fn software_rss_rejects_invalid_inputs_and_enforces_admission() -> io::Result<()> {
    assert!(SoftwareRssRouter::new([0; 40], 0, vec![0], 1).is_err());
    assert!(SoftwareRssRouter::new([0; 40], 2, vec![0, 1, 0], 1).is_err());
    let mut router = SoftwareRssRouter::new([0x6d; 40], 2, vec![0, 1], 1)?;
    let a = SocketAddr::from(([192, 0, 2, 1], 80));
    let b = SocketAddr::from(([198, 51, 100, 1], 1000));
    let x = SoftwareFlowKey::new(1, a, b)?;
    let y = SoftwareFlowKey::new(2, a, b)?;
    assert!(router.owner_for(x).is_ok());
    assert!(router.owner_for(y).is_err());
    assert!(router.release(x).is_some());
    assert!(router.owner_for(y).is_ok());
    Ok(())
}
