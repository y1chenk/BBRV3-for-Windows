# tcpip

A TCP/IP stack in user space for Rust: packets in, sockets out.

![Where it sits](https://raw.githubusercontent.com/kirklin/tcpip/5557200cad352fe0c37c8fa391ef215257dca57d/assets/datapath.svg)

- TCP, UDP, ICMP and raw sockets over IPv4 and IPv6, on IP or Ethernet interfaces
- Segments of up to 64 KiB taken and handed over whole
- 64 shards and a port for each queue of the device, so every core works
- Payload copied once at most, under one memory limit
- No system calls, no clock, no threads: the same seed and input give the same output

## Example

```rust
async fn example(seed: [u8; 32]) -> std::io::Result<()> {
    let (device, queues) = xtun::Tun::builder().address("10.0.0.1/24".parse().unwrap()).build()?;
    let clock = tcpip::Clock::real();
    let stack = tcpip::Stack::builder(seed).clock(clock.clone()).build(clock.now());
    let interface = stack.add_interface(tcpip::Interface::ip().mtu(device.mtu()? as usize).ports(queues.len()).offload(tcpip::xtun::offload(&device)))?;
    interface.add_address("10.0.0.2/24".parse().unwrap())?;
    stack.add_route("0.0.0.0/0".parse().unwrap(), tcpip::Route::through(&interface))?;
    for (index, queue) in queues.into_iter().enumerate() {
        let (reader, writer) = queue.split()?;
        tokio::spawn(tcpip::drive(interface.port(index), reader, writer));
    }

    let listener = stack.tcp_listen(tcpip::Local::Port(7), tcpip::ListenOptions::default())?;
    loop {
        let stream = listener.accept().await?.accept().await?;
        tokio::spawn(async move {
            while let Some(bytes) = stream.recv().await? {
                stream.send(bytes).await?;
            }
            stream.shutdown().await
        });
    }
}
```

Features: `tokio` (default) for `drive`, `xtun` for xtun devices, `pcap` for captures. Without them, call `Port::input`, `Port::output` and `Stack::advance` yourself.

## Design

![TCP takes segments whole](https://raw.githubusercontent.com/kirklin/tcpip/5557200cad352fe0c37c8fa391ef215257dca57d/assets/segments.svg)

![Shards and ports](https://raw.githubusercontent.com/kirklin/tcpip/5557200cad352fe0c37c8fa391ef215257dca57d/assets/shards.svg)

![Architecture](https://raw.githubusercontent.com/kirklin/tcpip/5557200cad352fe0c37c8fa391ef215257dca57d/assets/architecture.svg)

## Protocols

| Layer | Implemented |
| --- | --- |
| TCP | RFC 9293, SACK, RACK-TLP, PRR, ECN, RFC 5961, Fast Open, SYN cookies |
| Congestion | Reno, CUBIC with HyStart++, BBR, pacing |
| IP | IPv4, IPv6, fragments, path MTU, ICMP errors, forwarding, hooks |
| UDP, ICMP | UDP with segments of datagrams, echo, raw sockets |
| Ethernet | ARP, neighbor discovery, DAD, router advertisements, IGMP, MLD |

## Performance

![TCP throughput](https://raw.githubusercontent.com/kirklin/tcpip/5557200cad352fe0c37c8fa391ef215257dca57d/assets/throughput.svg)

`node scripts/bench.ts`, in a Linux container, medians of three rounds:

| | tcpip, segments | tcpip, MTU | tcpip, 4 queues | netstack, segments | netstack, MTU | smoltcp |
| --- | --- | --- | --- | --- | --- | --- |
| TCP up, Gbit/s | 148.46 | 22.18 | 146.22 | 16.68 | 4.40 | 25.92 |
| TCP down, Gbit/s | 139.15 | 11.77 | 128.20 | 73.61 | 1.63 | 7.96 |
| 1,000 connections up, Gbit/s | 38.05 | 13.46 | 157.84 | 21.83 | 4.65 | 15.03 |
| 1,000 connections down, Gbit/s | 350.74 | 38.08 | 304.20 | 31.76 | 22.03 | 7.51 |
| 10,000 connections up, Gbit/s | 18.44 | 9.54 | 32.10 | 6.12 | 4.55 | 3.16 |
| connections a second | 123,587 | 122,507 | 155,670 | 9,837 | 8,656 | 194,618 |
| echo, µs (p99) | 55.0 (67.5) | 55.2 (68.2) | 55.1 (74.5) | 81.0 (117.4) | 80.5 (97.9) | 53.4 (66.4) |
| UDP, million datagrams a second | 2.561 | 2.657 | 2.859 | 0.198 | 0.361 | 3.208 |
| KiB per idle connection | 4.28 | 4.20 | 4.31 | 33.86 | 33.61 | |
| CPU seconds per GB up | 0.076 | 0.532 | 0.076 | 0.326 | 2.008 | 0.308 |

Segments: the interface carries segments of 64 KiB. MTU: packets of 1,500 bytes, as smoltcp always does.

## Tests

```bash
cargo test --workspace
```

![Against nine kernels](https://raw.githubusercontent.com/kirklin/tcpip/5557200cad352fe0c37c8fa391ef215257dca57d/assets/systems.svg)

`node scripts/linux.ts`, `android.ts`, `apple.ts`, `vm.ts <system>` and `windows.ts <user@address>` run the tests on each system. They make their machines with the scripts of [xtun](https://github.com/kirklin/xtun), and expect a checkout of it next to this one, at `../xtun`.
