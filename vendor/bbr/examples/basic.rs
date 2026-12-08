//! Replay three controlled send/ACK measurements through the real BBRv3 controller.
//!
//! Run with `cargo run -p bbr --example basic`.
//!
//! This deterministic ACK-trace replay shows the adapter contract, not a network simulation.
//! Each send has one packet and one ACK. The application supplies no other data between sends.
//! Timestamps are fixed inputs, not measurements from a real connection or a throughput model.
//! The replay stores controller outputs. It does not send packets or schedule paced transmissions.
//! See `mem_transport` for an end-to-end simulation with pacing, loss detection, and recovery.

use std::num::NonZeroU64;

use bbr::v3::{Bbr, CongestionState, CwndEvent, DeliveryRate, RateSample, Transport};
use rand::{Rng, SeedableRng, rngs::StdRng};

const PACKET_BYTES: u32 = 1500;

fn main() {
    let mut transport = TraceTransport::new();
    let mut bbr = Bbr::new();
    bbr.init(&mut transport);

    println!("Deterministic ACK-trace replay (not a network or throughput simulation)");
    println!(
        "initial: cwnd={} packets, pacing={} bytes/s",
        transport.cwnd, transport.pacing_rate
    );

    // Each pair contains a send timestamp and its ACK timestamp, in microseconds.
    for (sent_us, ack_us) in [(0, 20_000), (25_000, 49_000), (55_000, 73_000)] {
        // Cache the send timestamp before notifying BBR that an empty flight restarts.
        transport.now_us = sent_us;
        transport.mark_app_limited_until(transport.delivered + 1);
        bbr.cwnd_event(&mut transport, CwndEvent::TxStart);
        transport.in_flight += 1;

        // Retain these values with the sent packet. ACK processing needs the send-time state.
        let prior_delivered = transport.delivered;
        let tx_in_flight = transport.in_flight;
        let is_app_limited = transport.is_app_limited();

        // Account for delivery before calling BBR. Keep the pre-ACK flight for the sample.
        transport.now_us = ack_us;
        let prior_in_flight = transport.in_flight;
        transport.in_flight -= 1;
        transport.delivered += 1;
        if transport
            .app_limited_until
            .is_some_and(|end| transport.delivered > end)
        {
            transport.app_limited_until = None;
        }
        let rtt_us = u32::try_from(ack_us - sent_us).expect("trace RTT fits u32");
        transport.observe_rtt(rtt_us);

        // The flight starts empty and contains one packet, so the send interval is zero.
        // The ACK interval spans send to ACK. Their maximum is therefore this packet's RTT.
        let sample = RateSample {
            delivery: Some(DeliveryRate {
                delivered: 1,
                interval_us: NonZeroU64::new(ack_us - sent_us).expect("trace ACK follows send"),
                prior_delivered,
            }),
            rtt_us: Some(rtt_us),
            newly_acked: 1,
            prior_in_flight,
            tx_in_flight,
            is_app_limited,
            // This trace has no loss, delayed ACKs, or tail-loss probes.
            ..RateSample::default()
        };
        bbr.update(&mut transport, &sample);

        println!(
            "ACK at {} us: delivered={} packets, cwnd={} packets, pacing={} bytes/s",
            ack_us, transport.delivered, transport.cwnd, transport.pacing_rate,
        );
    }
}

/// State for a short, loss-free trace with one outstanding packet at a time.
/// The trace lasts less than the RTT filter window, so its minimum RTT needs no expiration.
struct TraceTransport {
    now_us: u64,
    delivered: u64,
    in_flight: u32,
    cwnd: u32,
    pacing_rate: u64,
    srtt_us: Option<u32>,
    min_rtt_us: Option<u32>,
    app_limited_until: Option<u64>,
    random: StdRng,
}

impl TraceTransport {
    fn new() -> Self {
        Self {
            now_us: 0,
            delivered: 0,
            in_flight: 0,
            cwnd: 10,
            pacing_rate: 0,
            srtt_us: None,
            min_rtt_us: None,
            app_limited_until: None,
            random: StdRng::seed_from_u64(1),
        }
    }

    fn observe_rtt(&mut self, rtt_us: u32) {
        self.srtt_us = Some(self.srtt_us.map_or(rtt_us, |previous| {
            ((u64::from(previous) * 7 + u64::from(rtt_us)) / 8) as u32
        }));
        self.min_rtt_us = Some(
            self.min_rtt_us
                .map_or(rtt_us, |previous| previous.min(rtt_us)),
        );
    }
}

// The adapter exposes packet counts and microseconds, and stores pacing in bytes per second.
impl Transport for TraceTransport {
    fn now_us(&self) -> u64 {
        self.now_us
    }
    fn delivered(&self) -> u64 {
        self.delivered
    }
    fn packets_in_flight(&self) -> u32 {
        self.in_flight
    }
    fn cwnd(&self) -> u32 {
        self.cwnd
    }
    fn set_cwnd(&mut self, cwnd: u32) {
        self.cwnd = cwnd;
    }
    fn mss(&self) -> u32 {
        PACKET_BYTES
    }
    fn pacing_rate(&self) -> u64 {
        self.pacing_rate
    }
    fn set_pacing_rate(&mut self, rate: u64) {
        self.pacing_rate = rate;
    }
    fn max_pacing_rate(&self) -> u64 {
        u64::MAX
    }
    fn is_cwnd_limited(&self) -> bool {
        // This trace offers only one packet per flight, so no send stops at the window limit.
        // Real senders retain their send-side limit through ACK accounting. See `mem_transport`.
        false
    }
    fn random_below(&mut self, upper: u32) -> u32 {
        // A fixed seed makes probe timing repeatable while retaining uniform range selection.
        self.random.random_range(0..upper)
    }
    fn srtt_us(&self) -> Option<u32> {
        self.srtt_us
    }
    fn min_rtt_us(&self) -> Option<u32> {
        self.min_rtt_us
    }
    fn congestion_state(&self) -> CongestionState {
        // No loss or recovery events occur in this trace.
        CongestionState::Open
    }
    fn is_app_limited(&self) -> bool {
        self.app_limited_until.is_some()
    }
    fn mark_app_limited_until(&mut self, delivered: u64) {
        self.app_limited_until = Some(delivered);
    }
}
