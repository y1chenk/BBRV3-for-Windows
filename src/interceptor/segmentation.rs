//! Adapt the TCP stack's scatter/gather output to an MTU-limited raw IP device.
use std::io;
use xtun_wire::{Framing, Plan, Prefix, Takes, Writes};

pub struct WireEncoder {
    plan: Plan,
    device: Takes,
}

impl WireEncoder {
    #[must_use]
    pub fn new(mtu: usize) -> Self {
        Self {
            plan: Plan::new(),
            device: Takes {
                framing: Framing {
                    prefix: Prefix::None,
                    ethernet: false,
                },
                tcp: false,
                udp: false,
                udp_max_segments: 1,
                max_frame: mtu,
            },
        }
    }

    ///
    /// # Errors
    /// Packet segmentation, encoding or egress fails.
    pub fn emit(
        &mut self,
        packet: tcpip::Transmit<'_>,
        scratch: &mut Vec<u8>,
        send: &mut impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let packets = [packet];
        self.plan.plan_parts(&self.device, &packets)?;
        let writes = self.plan.writes(&packets);
        for index in 0..writes.count() {
            scratch.clear();
            writes.pieces(index, |piece| scratch.extend_from_slice(piece));
            if scratch.len() > self.device.max_frame {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "segment exceeds interface MTU",
                ));
            }
            send(scratch)?;
        }
        Ok(())
    }
}
