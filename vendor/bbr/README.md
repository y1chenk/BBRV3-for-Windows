# BBRv3

Congestion control for your own packet transport: a Rust QUIC implementation, an application protocol, or a kernel adapter.

BBR chooses **how much data may be in flight** and **how fast to send it**. Your transport measures packet delivery and loss, passes those observations to BBR, and enforces both limits. BBR does not own sockets, packet buffers, retransmissions, or an executor.

The controller is `no_std`, allocation-free, and statically dispatched. Its production crate has no dependencies or C code.

The minimum supported Rust version is **1.88**. Examples and tests use `std` and development dependencies.

## Add it to your project

From crates.io:

```toml
[dependencies]
bbr = "0.2.1"
```

To use the [Zk2u registry](https://git.zk2u.com/Zk2u/-/packages/cargo/bbr), add this entry to your project's `.cargo/config.toml`:

```toml
[registries.zk2u]
index = "sparse+https://git.zk2u.com/api/packages/Zk2u/cargo/"
credential-provider = "cargo:token"
```

Then select it in your manifest:

```toml
[dependencies]
bbr = { version = "0.2.1", registry = "zk2u" }
```

Import the controller with `use bbr::v3::Bbr`. Supply your transport through `bbr::v3::Transport`, as described below.
The crate has no runtime dependencies or optional features. No C compiler is needed to use the library.

## Try it

Clone the [standalone repository](https://git.zk2u.com/Zk2u/bbr), then start with the short [controller walkthrough](https://git.zk2u.com/Zk2u/bbr/src/branch/main/examples/basic.rs):

```sh
cargo run --example basic
```

It replays three controlled, application-limited send/ACK measurements through the real controller. Read it to see initialization, packet metadata, ACK accounting, and the resulting send limits. It does not send packets, run a pacer, or model network throughput.

For the complete adapter and an actual in-memory network simulation:

```sh
cargo run --example mem_transport -- 0 10 100 --duration-secs 3
```

This sends traffic over a simulated 100-Mbit/s link with 10-ms one-way latency and no random loss. The output shows the congestion window, pacing rate, observed RTT, and delivered throughput. The program stops after three seconds.

The arguments are:

```text
mem_transport <loss-percent> <latency-ms> <rate-Mbps> [--duration-secs <seconds>]
```

A zero rate disables link-rate limiting. Omitting the duration runs continuously. This example demonstrates a complete adapter, including packet measurements, pacing, delayed ACKs, and loss detection. Its datagrams are not retransmitted, and its ACK channel has no reverse-link delay. It is not a reliable transport or a real-network benchmark.

## Connect an existing transport

The public API is in the `v3` module. Implement `Transport` over the connection state you already maintain. Most methods read counters or update send limits. The optional methods cover offloads, queued departures, and TCP-specific monitoring. Read the [API documentation](https://docs.rs/bbr/0.2.1/bbr/), or run `cargo doc --no-deps --open` in this checkout.

A connection follows this sequence:

1. Construct `Bbr::new()`. Call `init` with the transport's current congestion window and RTT information.
2. When sending a packet, retain its delivery, loss, timing, flight, and application-limited metadata.
3. When an ACK arrives, update the transport's counters and flight accounting. Build a `RateSample` from the acknowledged metadata, then call `update`.
4. Let the sender run only when **both** the congestion window and pacer permit it. Updating the pacing rate must not grant extra pacing credit.

Cache the event's timestamps before entering BBR. Clock getters return that same snapshot throughout the callback. This keeps measurements consistent and avoids repeated clock reads on the hot path.

Keep send-side evidence of whether the congestion window blocked transmission. `is_cwnd_limited()` reports that evidence during ACK processing, not whether the remaining post-ACK flight still fills the window. Lack of application data or pacing credit alone must not set it. Multiple sending limits can coexist.

[`mem_transport.rs`](https://git.zk2u.com/Zk2u/bbr/src/branch/main/examples/mem_transport.rs) shows the complete sequence. Its `SentPacket` stores the metadata, `handle_ack` builds samples, and `maybe_send` enforces the controller's outputs.

## Build accurate samples

Most integration mistakes come from mixing measurements taken at different times.

| Measurement | What it means |
|---|---|
| `newly_acked`, `newly_lost` | Packets acknowledged or newly declared lost in this ACK event. |
| `delivery` | Packets delivered over the sampled packet's delivery interval, with its recorded delivery counter. |
| `tx_in_flight` | Flight when the sampled packet was sent, including that packet. |
| `prior_in_flight` | Flight immediately before processing the current ACK. |
| `lost` | Losses over the sampled flight: current cumulative losses minus the loss counter recorded at send time. |
| `rtt_us` | A separate RTT observation. `None` means unavailable; `Some(0)` remains a measured value. |

The delivery interval is **not the packet's RTT**. It is the larger of the send interval and ACK-delivery interval. This prevents compressed ACKs from looking like extra path capacity. Use the newest acknowledged packet's applicable metadata when an ACK covers multiple packets. The [reference sampling algorithm](https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/) explains the timestamps; the network example shows them in code.

Use `delivery: None` when no valid rate observation is available. Still report the ACK and loss counts, and any valid RTT observation.

### Units

- Windows, flights, delivery, losses, and send quanta: **packets**.
- Pacing rates: **bytes per second**.
- MSS: **bytes per packet**.
- Send, ACK, and departure timestamps: **monotonic microseconds**.

If the transport tracks bytes, convert packet-counted quantities consistently. Supply a raw minimum RTT separately from the smoothed RTT. Initial pacing treats `srtt_us: None` as no observation and clamps an observed `Some(0)` to one microsecond.

## Report loss, recovery, and idle periods

Call `on_packet_lost` before recovery reduces the congestion window. Its `LossSample` uses a loss delta over the packet's flight, not a lifetime total. Pass `None` when send-time delivery metadata is unavailable; the controller still records the loss episode for undo.

Report congestion-state transitions through `set_state`. Fast `Recovery` and timeout `Loss` are different states. Make `congestion_state()` reflect the new state before subsequent ACK updates. If the transport establishes that recovery was spurious, call `undo_cwnd`; it restores saved bounds and updates the window even when no ordinary ACK update follows.

Report transmission after an application-limited idle period through `CwndEvent::TxStart`. Report a tail-loss probe that repaired a lost packet through `CwndEvent::TlpRecovery`, including whether the original data was application-limited.

During ProbeRTT, BBR deliberately limits sending and calls `mark_app_limited_until`. Replace the marker with the supplied delivery boundary. Mark future packet samples accordingly, and clear it only after delivery passes that boundary. Otherwise, the deliberately low probing rate can corrupt the bandwidth estimate.

## Kernel and offload adapters

These hooks describe the transport environment. They are not algorithm tuning knobs:

- `TIMER_HZ` and `now_ticks` supply the wrapping clock used for RTT-filter windows and ProbeRTT deadlines. The default clock has microsecond resolution. A Linux adapter supplies its actual `HZ` and `jiffies32`.
- `send_quantum` supplies the positive packet count of a send/offload burst, including any minimum-RTT allowance. The default is one packet. BBR uses it for the reference's offload window budget and departure-flight calculation.
- `next_departure_us` describes queued pacing work. Its default means immediate departure with no backlog.
- `cwnd_clamp` limits the window. `prior_cwnd` supplies a window saved before controller initialization.
- `set_fast_ack_mode` is an optional receiver request. `set_ssthresh` is optional TCP monitoring, not an input to congestion decisions.

Delivery samples must fit a nonnegative signed 32-bit count, their intervals must fit positive signed 64-bit microseconds, and their fixed-point rates must fit `u32`. Compared delivery boundaries and timer ticks must remain less than `2^31` units apart. The API documentation gives the field-level contracts and wrapping-counter rules.

## Reference and verification

The algorithm target is Google's public BBRv3 release `bbr-v3-2026-09-16-01`, pinned at [`674859761ded9f32690c7bdaf22ef585531452ed`](https://github.com/google/bbr/blob/674859761ded9f32690c7bdaf22ef585531452ed/net/ipv4/tcp_bbr3.c). That tree names BBRv3 `tcp_bbr3.c`; `tcp_bbr.c` contains BBRv1.

The controller uses the release's fixed parameters. It has no ECN response: the reference release removes the older ECN implementation because it did not coexist adequately with TCP Prague.

The differential suite compiles the actual pinned C control functions and compares their decisions with Rust after each event. It covers equivalent transport measurements, timer environments, offload budgets, and departure schedules. It does not prove real-network throughput or multi-flow fairness.

```sh
cargo test --all-targets --locked
cargo test --all-targets --release --locked
cargo test --doc --locked
cargo +nightly fmt -- --check
cargo clippy --all-targets --locked -- -D warnings
```

Tests need a GNU C11-compatible `cc`, or the executable named by `CC`, on 64-bit macOS or Linux. `CC` must name one executable, not a shell command with arguments. The tests need no network access after Cargo resolves dependencies. They need no Linux headers or privileges. Production builds do not compile or link the oracle. See [the reference documentation](https://git.zk2u.com/Zk2u/bbr/src/branch/main/tests/reference/README) for provenance, licensing, and the comparison protocol.

The package includes its conformance tests, C oracle, examples, README, and license notices. Cargo can compile and test the extracted package without this repository's CI files.
The explicit package inclusion list excludes credentials, CI outputs, and desktop metadata.

## Release and publication

Forgejo Actions checks branches, pull requests, and release tags. Pull requests do not receive publication secrets.
The checks cover Rust 1.88.0 and stable, nightly formatting, strict Clippy, debug and release tests, examples, and doctests.
They also check the `no_std` library on `thumbv7em-none-eabi`, rustdoc with warnings denied, package contents, and the extracted package.

Publication requires a signed annotated `vX.Y.Z` tag that exactly matches the manifest version.
The release commit and tag must carry signatures from the authorized key:

```text
SHA256:D6i/aHCt6CGE6K96SphGg0cpHw396TBr046aBNK/OAo
```

Before pushing a release tag:

1. Set the release version in `Cargo.toml` and update `Cargo.lock`.
2. Run the Cargo checks above with Rust 1.88.0 and stable.
3. Sign the release commit with the authorized key. Keep the checkout clean.
4. Create and check the package with each compiler:

   ```sh
   cargo +1.88.0 package --locked
   python3 ci/check-package.py 1.88.0
   cargo +stable package --locked
   python3 ci/check-package.py stable
   ```

5. Configure the repository's `CRATES_IO_TOKEN` and confirm access to the inherited `PUB_PKG_PUBLISH` secret.
6. Create the signed annotated version tag with the authorized key.

Do not push the release tag before both publication secrets are available.
`PUB_PKG_PUBLISH` accepts a raw Forgejo API token or a token with the `Bearer ` prefix. CI ensures exactly one prefix in memory.
Never commit either token or a Cargo credentials file.

After all release checks succeed, separate jobs publish to crates.io and the Zk2u registry.
Each job receives only its destination's token. Both secrets must be available before either job publishes.
Retry only the failed destination if one publication succeeds. Existing-version errors remain errors.
Cargo's publication allowlist contains only `crates-io` and `zk2u`.

See [the CI guide](https://git.zk2u.com/Zk2u/bbr/src/branch/main/ci/README.md) for runner requirements and release-signature checks.

## Licenses

Copyright 2025-2026 Zk2u. The original Rust code, examples, test adapters, documentation, and configuration use **MIT OR Apache-2.0**, at your option.
See [LICENSE-MIT](https://git.zk2u.com/Zk2u/bbr/src/branch/main/LICENSE-MIT), [LICENSE-APACHE](https://git.zk2u.com/Zk2u/bbr/src/branch/main/LICENSE-APACHE), and [NOTICE](https://git.zk2u.com/Zk2u/bbr/src/branch/main/NOTICE). These licenses require retained legal notices, not a visible product badge.

The package also includes the unmodified upstream `tests/reference/tcp_bbr3.c` for conformance tests.
That file retains its **GPL-2.0 OR BSD-3-Clause** identifier and author notices. This package uses its BSD-3-Clause option.
Its terms remain separate from the original code's license choice. See [the upstream BSD license](https://git.zk2u.com/Zk2u/bbr/src/branch/main/tests/reference/LICENSE-BSD-3-Clause) and [reference provenance](https://git.zk2u.com/Zk2u/bbr/src/branch/main/tests/reference/README).
