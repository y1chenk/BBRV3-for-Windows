//! The stack against the TCP of the system's kernel, over a TUN interface: the kernel has one
//! address of the interface's subnet, the stack another, and sockets of the two talk to each
//! other.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tcpip::buffer::Pool;
use tcpip::drive::{Read, Write};
use tcpip::tcp::{Keepalive, State};
use tcpip::wire::tcp::Flags;
use tcpip::{
    Answer, Clock, Data, Datagram, Error, Interface, ListenOptions, Local, Port, Received, Route,
    Stack, TcpOptions, TcpStream, Transmit, UdpOptions,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{
    TcpListener as KernelListener, TcpStream as KernelStream, UdpSocket as KernelUdp,
};
use xtun::{Reader, Tun, Writer};

/// Whether the system is Linux, which names its interfaces as it is told.
const LINUX: bool = cfg!(any(target_os = "linux", target_os = "android"));

/// What a test may do to the packets between the stack and the device, and what it notes of
/// those from the kernel.
#[derive(Clone, Default)]
struct Faults {
    /// Every packet whose number is a multiple of this is lost on its way to the kernel.
    lose_out: Option<u64>,
    /// Every frame whose number is a multiple of this is lost on its way from the kernel.
    lose_in: Option<u64>,
    counted: Arc<(AtomicU64, AtomicU64)>,
    late: Arc<Late>,
}

/// The segments from the kernel that arrive after segments it made later: those without data
/// whose sequence number lies behind data that has arrived, and those with a timestamp more
/// than a tick older than one that has arrived. By the ports of their connection, where the
/// data that has arrived ends and the newest timestamp that has arrived; and how many came
/// late.
#[derive(Default)]
struct Late {
    flows: Mutex<Vec<((u16, u16), Arrived)>>,
    count: AtomicU64,
}

#[derive(Clone, Copy, Default)]
struct Arrived {
    end: Option<u32>,
    newest: Option<u32>,
}

/// What a TCP segment from the kernel says of where it was made.
struct Segment {
    ports: (u16, u16),
    seq: u32,
    len: u32,
    flags: Flags,
    timestamp: Option<u32>,
}

impl Late {
    /// Notes a frame that reaches the stack.
    fn saw(&self, frame: &[u8]) {
        let Some(segment) = segment(frame) else {
            return;
        };
        let after = |a: u32, b: u32| (a.wrapping_sub(b) as i32) > 0;
        let mut flows = self.flows.lock().unwrap();
        let index = match flows.iter().position(|(ports, _)| *ports == segment.ports) {
            Some(index) => index,
            None => {
                flows.push((segment.ports, Arrived::default()));
                flows.len() - 1
            }
        };
        let arrived = &mut flows[index].1;
        let without_data =
            segment.len == 0 && segment.flags.0 & (Flags::SYN.0 | Flags::FIN.0 | Flags::RST.0) == 0;
        let behind_data = without_data && arrived.end.is_some_and(|end| after(end, segment.seq));
        let older = segment
            .timestamp
            .zip(arrived.newest)
            .is_some_and(|(timestamp, newest)| after(newest.wrapping_sub(1), timestamp));
        if behind_data || older {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
        let end = segment.seq.wrapping_add(segment.len);
        if segment.len > 0 && arrived.end.is_none_or(|known| after(end, known)) {
            arrived.end = Some(end);
        }
        if let Some(timestamp) = segment.timestamp
            && arrived.newest.is_none_or(|newest| after(timestamp, newest))
        {
            arrived.newest = Some(timestamp);
        }
    }
}

/// The TCP segment in a packet, if it carries one.
fn segment(packet: &[u8]) -> Option<Segment> {
    use tcpip::wire::{ipv4, ipv6, protocol, tcp};
    let payload = match packet.first()? >> 4 {
        4 => {
            let header = ipv4::Header::parse(packet, false).ok()?;
            if header.protocol != protocol::TCP || header.total_len > packet.len() {
                return None;
            }
            &packet[header.header_len..header.total_len]
        }
        6 => {
            let header = ipv6::Header::parse(packet).ok()?;
            let upper = ipv6::walk(packet, &header).ok()?;
            if upper.protocol != protocol::TCP || header.total_len() > packet.len() {
                return None;
            }
            &packet[upper.offset..header.total_len()]
        }
        _ => return None,
    };
    let header = tcp::Header::parse(payload).ok()?;
    let timestamp = tcp::Options::parse(&payload[tcp::HEADER_LEN..header.header_len])
        .timestamp
        .map(|(value, _)| value);
    Some(Segment {
        ports: (header.src_port, header.dst_port),
        seq: header.seq,
        len: (payload.len() - header.header_len) as u32,
        flags: header.flags,
        timestamp,
    })
}

/// A reader that loses frames, and notes the segments of those it hands over.
struct FaultyReader(Reader, Faults);

/// A writer that loses packets.
struct FaultyWriter(Writer, Faults);

impl Read for FaultyReader {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        port: &Port,
        clock: &Clock,
    ) -> Poll<io::Result<usize>> {
        let mut batch = std::task::ready!(self.0.poll_recv(cx))?;
        let count = batch.len();
        let (every, counted, late) = (self.1.lose_in, &self.1.counted.0, &self.1.late);
        // The frames that are not lost go over as the reader of xtun hands them over: one that
        // has a block of memory to itself with its block.
        let frames = batch.frames().filter_map(|frame| {
            let number = counted.fetch_add(1, Ordering::Relaxed) + 1;
            if every.is_some_and(|every| number.is_multiple_of(every)) {
                return None;
            }
            late.saw(frame.data());
            let (checksum, gso) = (frame.checksum(), frame.gso());
            Some(match frame.block_len() {
                Some(memory) if !Pool::worth_copying(frame.data().len(), memory) => Received {
                    data: Data::Owned {
                        bytes: frame.into_owned().into(),
                        memory,
                    },
                    checksum,
                    gso,
                },
                _ => Received {
                    data: Data::Borrowed(frame.into_data()),
                    checksum,
                    gso,
                },
            })
        });
        port.input(clock.now(), frames);
        Poll::Ready(Ok(count))
    }
}

impl Write for FaultyWriter {
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Write::poll_writable(&mut self.0, cx)
    }

    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()> {
        let Some(every) = self.1.lose_out else {
            return Write::write(&mut self.0, packets);
        };
        let counted = &self.1.counted.1;
        let kept: Vec<Transmit<'_>> = packets
            .iter()
            .filter(|_| !(counted.fetch_add(1, Ordering::Relaxed) + 1).is_multiple_of(every))
            .copied()
            .collect();
        Write::write(&mut self.0, &kept)
    }
}

/// A TUN interface with the kernel on one address and a stack on another.
struct Net {
    stack: Stack,
    /// The address of the kernel on the interface.
    kernel: IpAddr,
    /// The address of the stack.
    ours: IpAddr,
    _device: xtun::Device,
    tasks: Vec<tokio::task::JoinHandle<io::Result<()>>>,
}

impl Drop for Net {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Net {
    /// An interface for the subnet number `subnet`, IPv6 or IPv4, with or without segments
    /// larger than the MTU, and with `faults` between the stack and the device. Ready once the
    /// kernel takes packets from it.
    async fn new(subnet: u8, v6: bool, offload: bool, faults: Faults) -> Net {
        Net::with_writers(subnet, v6, offload, faults, 1).await
    }

    /// The same, with `writers` tasks that write to each queue of the device at the same
    /// time: the one that drives the queue's port, and the others with a writer of their own.
    async fn with_writers(
        subnet: u8,
        v6: bool,
        offload: bool,
        faults: Faults,
        writers: usize,
    ) -> Net {
        let (kernel, ours, prefix): (IpAddr, IpAddr, u8) = if v6 {
            (
                format!("fd88:{subnet:x}::1").parse().unwrap(),
                format!("fd88:{subnet:x}::2").parse().unwrap(),
                64,
            )
        } else {
            (
                format!("10.88.{subnet}.1").parse().unwrap(),
                format!("10.88.{subnet}.2").parse().unwrap(),
                24,
            )
        };
        // An MTU of 1500, which the sizes of the tests count with, whatever the system's default:
        // Windows gives a Wintun adapter a far larger one.
        let builder = Tun::builder()
            .mtu(1500)
            .address(format!("{kernel}/{prefix}").parse().unwrap())
            .offload(offload);
        // A name of its own for each: the interface of an earlier call lives until the tasks
        // that drive it have ended.
        let builder = if LINUX {
            builder.name(format!("tcpip{subnet}v{}", if v6 { 6 } else { 4 }))
        } else {
            builder
        };
        // On Windows the interface is a Wintun adapter, with the `wintun.dll` the environment
        // points at.
        #[cfg(windows)]
        let builder =
            builder.wintun(std::env::var_os("XTUN_WINTUN").expect("XTUN_WINTUN names wintun.dll"));
        let (device, queues) = builder
            .build()
            .expect("an interface: these tests run as root");
        let clock = Clock::real();
        let stack = Stack::builder([subnet; 32])
            .clock(clock.clone())
            .build(clock.now());
        let mtu = device.mtu().unwrap() as usize;
        let interface = stack
            .add_interface(
                Interface::ip()
                    .mtu(mtu)
                    .ports(queues.len())
                    .offload(tcpip::xtun::offload(&device)),
            )
            .unwrap();
        interface
            .add_address(format!("{ours}/{prefix}").parse().unwrap())
            .unwrap();
        let everything = if v6 { "::/0" } else { "0.0.0.0/0" };
        stack
            .add_route(everything.parse().unwrap(), Route::through(&interface))
            .unwrap();
        let mut tasks = Vec::new();
        for (index, queue) in queues.into_iter().enumerate() {
            let (reader, writer) = queue.split().unwrap();
            let port = interface.port(index);
            for _ in 1..writers {
                tasks.push(tokio::spawn(tcpip::output(
                    port.clone(),
                    FaultyWriter(writer.try_clone().unwrap(), faults.clone()),
                )));
            }
            tasks.push(tokio::spawn(tcpip::drive(
                port,
                FaultyReader(reader, faults.clone()),
                FaultyWriter(writer, faults.clone()),
            )));
        }
        let net = Net {
            stack,
            kernel,
            ours,
            _device: device,
            tasks,
        };
        net.wait_until_packets_arrive().await;
        net
    }

    /// Waits until a socket of the kernel receives a datagram from the stack, and so the
    /// kernel takes packets from the interface. A system may drop what arrives on an interface
    /// for a while after it was made: Windows does on a new Wintun adapter for some seconds.
    async fn wait_until_packets_arrive(&self) {
        let kernel = self.kernel_udp().await;
        let to = kernel.local_addr().unwrap();
        let socket = self
            .stack
            .udp_bind(Local::Port(0), UdpOptions::default())
            .unwrap();
        let mut buffer = [0u8; 16];
        for _ in 0..240 {
            socket.send_to("ready?".into(), to).await.unwrap();
            if tokio::time::timeout(Duration::from_millis(250), kernel.recv(&mut buffer))
                .await
                .is_ok()
            {
                return;
            }
        }
        panic!("the kernel takes nothing from the interface after a minute");
    }

    /// A listener of the kernel on the interface's address, and where it listens.
    async fn kernel_listener(&self) -> (KernelListener, SocketAddr) {
        // An address that was just added may not be usable for a moment: IPv6 checks first
        // that nobody else on the link has it.
        for _ in 0..50 {
            if let Ok(listener) = KernelListener::bind(SocketAddr::new(self.kernel, 0)).await {
                let addr = listener.local_addr().unwrap();
                return (listener, addr);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the kernel does not let a socket bind to {}", self.kernel);
    }

    /// A UDP socket of the kernel on the interface's address, with room for the largest
    /// datagrams that the tests send and receive. BSD systems give a UDP socket room for 9,216
    /// bytes to send unless it asks for more.
    async fn kernel_udp(&self) -> KernelUdp {
        for _ in 0..50 {
            if let Ok(socket) = KernelUdp::bind(SocketAddr::new(self.kernel, 0)).await {
                let room = socket2::SockRef::from(&socket);
                room.set_send_buffer_size(64 << 10).unwrap();
                room.set_recv_buffer_size(64 << 10).unwrap();
                return socket;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the kernel does not let a socket bind to {}", self.kernel);
    }

    /// A connection from the kernel to a listener of the stack.
    async fn kernel_connect(&self, port: u16) -> io::Result<KernelStream> {
        for _ in 0..50 {
            let socket = if self.kernel.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            if socket.bind(SocketAddr::new(self.kernel, 0)).is_ok() {
                return socket.connect(SocketAddr::new(self.ours, port)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the kernel does not let a socket bind to {}", self.kernel);
    }
}

/// Bytes that tell where in a stream they lie.
fn pattern(seed: u8, offset: usize, out: &mut [u8]) {
    for (index, byte) in out.iter_mut().enumerate() {
        let at = offset + index;
        *byte = (at as u32).wrapping_mul(2_654_435_761).to_be_bytes()[1] ^ seed ^ (at >> 13) as u8;
    }
}

/// Writes `len` bytes of a pattern and finishes.
async fn write_pattern(
    mut stream: impl AsyncWriteExt + Unpin,
    seed: u8,
    len: usize,
) -> io::Result<()> {
    let mut buffer = vec![0u8; 64 << 10];
    let mut written = 0;
    while written < len {
        let piece = (len - written).min(buffer.len());
        pattern(seed, written, &mut buffer[..piece]);
        stream.write_all(&buffer[..piece]).await?;
        written += piece;
    }
    stream.shutdown().await
}

/// Reads to the end and checks that what came is `len` bytes of a pattern.
async fn read_pattern(
    mut stream: impl AsyncReadExt + Unpin,
    seed: u8,
    len: usize,
) -> io::Result<()> {
    let mut buffer = vec![0u8; 64 << 10];
    let mut expected = vec![0u8; 64 << 10];
    let mut read = 0;
    loop {
        let piece = stream.read(&mut buffer).await?;
        if piece == 0 {
            break;
        }
        pattern(seed, read, &mut expected[..piece]);
        assert!(
            buffer[..piece] == expected[..piece],
            "the bytes from {read} on are not the ones that were written"
        );
        read += piece;
    }
    assert_eq!(read, len, "the stream ended early or late");
    Ok(())
}

/// Moves `up` bytes from a kernel socket to a stream of the stack and `down` bytes back, and
/// checks both.
async fn exchange(kernel: KernelStream, stream: TcpStream, up: usize, down: usize) {
    let (kernel_read, kernel_write) = kernel.into_split();
    let (stack_read, stack_write) = stream.into_split();
    let tasks = [
        tokio::spawn(write_pattern(kernel_write, 1, up)),
        tokio::spawn(read_pattern(stack_read, 1, up)),
        tokio::spawn(write_pattern(stack_write, 2, down)),
        tokio::spawn(read_pattern(kernel_read, 2, down)),
    ];
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(120), task)
            .await
            .expect("the exchange finishes in time")
            .unwrap()
            .unwrap();
    }
}

/// A connection the kernel opens to the stack, and one the stack opens to the kernel, each
/// carrying `size` bytes each way.
async fn both_ways(subnet: u8, v6: bool, offload: bool, faults: Faults, size: usize) -> Net {
    let late = faults.late.clone();
    let net = Net::new(subnet, v6, offload, faults).await;
    // The kernel dials, the stack listens.
    let listener = net
        .stack
        .tcp_listen(Local::Port(7000), ListenOptions::default())
        .unwrap();
    let (kernel, incoming) = tokio::join!(net.kernel_connect(7000), listener.accept());
    let (kernel, incoming) = (kernel.unwrap(), incoming.unwrap());
    assert_eq!(
        (incoming.peer_addr(), incoming.local_addr()),
        (kernel.local_addr().unwrap(), kernel.peer_addr().unwrap())
    );
    exchange(kernel, incoming.accept().await.unwrap(), size, size).await;
    // The stack dials, the kernel listens.
    let (kernel_listener, addr) = net.kernel_listener().await;
    let (stream, accepted) = tokio::join!(
        net.stack.tcp_connect(None, addr, TcpOptions::default()),
        kernel_listener.accept()
    );
    let (stream, (kernel, from)) = (stream.unwrap(), accepted.unwrap());
    assert_eq!(from, stream.local_addr().unwrap());
    exchange(kernel, stream, size, size).await;
    // The kernel sends what it sends on every interface, to groups nobody here has joined, and
    // Windows announces its NetBIOS names to the broadcast address of the subnet, to port 137
    // where the stack has no socket. It may send data again that the stack has already, when
    // its timer runs out before the acknowledgment reaches it, as macOS does on a busy
    // machine. A BSD kernel sends its FIN again with every segment until the FIN is
    // acknowledged, and on macOS such a segment may come out of the interface after later
    // ones, older than their timestamps allow: everything these take of the sequence space
    // has arrived before. On Linux a device with several queues may hand the segments of a
    // connection to more than one of them, and as the queues are read at once, the segments
    // may arrive out of order; the stack takes acknowledgments that come late. On a busy
    // machine Windows hands the device its segments in an order further from the one it made
    // them in: a segment without data may come after more than a hundred data segments that
    // it made later, and a segment may come after one stamped more than a tick later. The
    // stack turns away the first as out of the window when its sequence number lies before
    // the last acknowledgment the stack sent, and the second when its timestamp is older than
    // one it has taken (RFC 7323), as Linux does. There are no more of those than segments
    // that came late in one of these two ways. The kernel may also say something more to a
    // connection that the stack has already closed: NetBSD sends a window update after it has
    // acknowledged the stack's last FIN, which the stack, whose connection ended with that
    // acknowledgment, answers with a reset. Nothing else is dropped: the link loses nothing,
    // and nothing arrives outside the windows the stack offered.
    let late = late.count.load(Ordering::Relaxed);
    let others = |(reason, count): &(tcpip::DropReason, u64)| match reason {
        tcpip::DropReason::NotLocal
        | tcpip::DropReason::NoSocket
        | tcpip::DropReason::Duplicate
        | tcpip::DropReason::NoConnection => false,
        tcpip::DropReason::OutOfWindow => *count > late,
        _ => true,
    };
    let dropped: Vec<_> = net.stack.stats().drops().filter(others).collect();
    assert!(
        dropped.is_empty(),
        "{dropped:?}, with {late} segments that came after segments made later"
    );
    net
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn data_flows_both_ways() {
    for v6 in [false, true] {
        both_ways(1, v6, false, Faults::default(), 16 << 20).await;
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn data_flows_both_ways_in_segments() {
    for v6 in [false, true] {
        both_ways(2, v6, true, Faults::default(), 64 << 20).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn data_gets_through_a_device_that_loses_packets() {
    for (subnet, offload) in [(3, false), (4, cfg!(target_os = "linux"))] {
        let faults = Faults {
            lose_out: Some(97),
            lose_in: Some(89),
            ..Faults::default()
        };
        let net = Net::new(subnet, false, offload, faults.clone()).await;
        let listener = net
            .stack
            .tcp_listen(Local::Port(7000), ListenOptions::default())
            .unwrap();
        let (kernel, incoming) = tokio::join!(net.kernel_connect(7000), listener.accept());
        let stream = incoming.unwrap().accept().await.unwrap();
        // Where segments of 64 KiB cross the device, it takes more data for as many of
        // them to be lost.
        let size = if offload { 64 << 20 } else { 2 << 20 };
        exchange(kernel.unwrap(), stream, size, size).await;
        let counted = (
            faults.counted.0.load(Ordering::Relaxed),
            faults.counted.1.load(Ordering::Relaxed),
        );
        assert!(
            counted.0 > 89 && counted.1 > 97,
            "{counted:?} frames came in and packets went out: too few for any to be lost"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn many_connections_at_once() {
    let net = Net::new(5, false, false, Faults::default()).await;
    let listener = net
        .stack
        .tcp_listen(Local::Port(7000), ListenOptions::default())
        .unwrap();
    let accepting = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..200 {
            let stream = listener.accept().await.unwrap().accept().await.unwrap();
            tasks.push(tokio::spawn(async move {
                let (read, write) = stream.into_split();
                let (read, wrote) = tokio::join!(
                    read_pattern(read, 5, 100_000),
                    write_pattern(write, 6, 50_000)
                );
                read.and(wrote)
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    });
    let mut clients = Vec::new();
    for _ in 0..200 {
        let kernel = net.kernel_connect(7000).await.unwrap();
        clients.push(tokio::spawn(async move {
            let (read, write) = kernel.into_split();
            let (wrote, read) = tokio::join!(
                write_pattern(write, 5, 100_000),
                read_pattern(read, 6, 50_000)
            );
            wrote.and(read)
        }));
    }
    for client in clients {
        tokio::time::timeout(Duration::from_secs(120), client)
            .await
            .expect("every connection finishes")
            .unwrap()
            .unwrap();
    }
    accepting.await.unwrap();
    // Every connection has closed in both directions; those that closed first linger.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(net.stack.memory_used(), 0);
}

/// How many segments the kernel has put aside so far because they came before the ones in
/// front of them: what Linux counts as `TCPOFOQueue`.
#[cfg(target_os = "linux")]
fn out_of_order() -> u64 {
    let counters = std::fs::read_to_string("/proc/net/netstat").unwrap();
    let mut lines = counters.lines().filter(|line| line.starts_with("TcpExt:"));
    let (names, values) = (lines.next().unwrap(), lines.next().unwrap());
    let at = names
        .split_whitespace()
        .position(|name| name == "TCPOFOQueue")
        .unwrap();
    values.split_whitespace().nth(at).unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn several_tasks_write_to_the_device_at_once() {
    for (subnet, offload) in [(16, false), (17, cfg!(target_os = "linux"))] {
        #[cfg(target_os = "linux")]
        let before = out_of_order();
        let net = Net::with_writers(subnet, false, offload, Faults::default(), 4).await;
        let listener = net
            .stack
            .tcp_listen(Local::Port(7000), ListenOptions::default())
            .unwrap();
        // The stack writes 4 MiB to each of 32 connections and reads 1 MiB from each.
        let mut exchanges = Vec::new();
        for _ in 0..32 {
            let (kernel, incoming) = tokio::join!(net.kernel_connect(7000), listener.accept());
            let stream = incoming.unwrap().accept().await.unwrap();
            exchanges.push(tokio::spawn(exchange(
                kernel.unwrap(),
                stream,
                1 << 20,
                4 << 20,
            )));
        }
        for exchange in exchanges {
            exchange.await.unwrap();
        }
        // The device loses nothing: what the stack writes to it from four tasks reaches the
        // kernel in the order in which each connection sent it.
        #[cfg(target_os = "linux")]
        assert_eq!(
            out_of_order(),
            before,
            "segments reached the kernel before the ones in front of them"
        );
        drop(net);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn each_end_may_close_first() {
    let net = Net::new(6, false, false, Faults::default()).await;
    let listener = net
        .stack
        .tcp_listen(Local::Port(7000), ListenOptions::default())
        .unwrap();
    // The stack finishes first; the kernel reads the end, writes on, and finishes.
    let (kernel, incoming) = tokio::join!(net.kernel_connect(7000), listener.accept());
    let (mut kernel, stream) = (kernel.unwrap(), incoming.unwrap().accept().await.unwrap());
    stream.send("from the stack".into()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut text = String::new();
    kernel.read_to_string(&mut text).await.unwrap();
    assert_eq!(text, "from the stack");
    kernel.write_all(b"from the kernel").await.unwrap();
    kernel.shutdown().await.unwrap();
    assert_eq!(
        &stream.recv().await.unwrap().unwrap()[..],
        b"from the kernel"
    );
    assert_eq!(stream.recv().await.unwrap(), None);
    assert_eq!(
        stream.info().state,
        State::TimeWait,
        "the end that finished first lingers"
    );
    // The kernel finishes first.
    let (kernel, incoming) = tokio::join!(net.kernel_connect(7000), listener.accept());
    let (mut kernel, stream) = (kernel.unwrap(), incoming.unwrap().accept().await.unwrap());
    kernel.shutdown().await.unwrap();
    assert_eq!(stream.recv().await.unwrap(), None);
    assert_eq!(stream.info().state, State::CloseWait);
    stream.send("after the kernel's end".into()).await.unwrap();
    stream.shutdown().await.unwrap();
    text.clear();
    kernel.read_to_string(&mut text).await.unwrap();
    assert_eq!(text, "after the kernel's end");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        stream.info().state,
        State::Closed,
        "the end that finished last is done at once"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn resets_arrive_at_both_ends() {
    let net = Net::new(7, false, false, Faults::default()).await;
    let listener = net
        .stack
        .tcp_listen(Local::Port(7000), ListenOptions::default())
        .unwrap();
    // The kernel resets: a socket that is closed with a linger time of zero.
    let (kernel, incoming) = tokio::join!(net.kernel_connect(7000), listener.accept());
    let (kernel, stream) = (kernel.unwrap(), incoming.unwrap().accept().await.unwrap());
    socket2::SockRef::from(&kernel)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(kernel);
    assert_eq!(stream.recv().await.err(), Some(Error::ConnectionReset));
    // The stack resets.
    let (kernel, incoming) = tokio::join!(net.kernel_connect(7000), listener.accept());
    let (mut kernel, stream) = (kernel.unwrap(), incoming.unwrap().accept().await.unwrap());
    stream.abort();
    let mut buffer = [0u8; 16];
    assert_eq!(
        kernel
            .read(&mut buffer)
            .await
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::ConnectionReset)
    );
    // Nobody listens: each end is refused by the other.
    assert_eq!(
        net.kernel_connect(7001)
            .await
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::ConnectionRefused)
    );
    let closed = SocketAddr::new(net.kernel, 9);
    assert_eq!(
        net.stack
            .tcp_connect(None, closed, TcpOptions::default())
            .await
            .err(),
        Some(Error::ConnectionRefused)
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn a_reader_that_stops_reading_stops_the_writer() {
    let net = Net::new(8, false, false, Faults::default()).await;
    // The kernel does not read: the stack fills the kernel's buffers and its own, then waits.
    let (kernel_listener, addr) = net.kernel_listener().await;
    let (stream, accepted) = tokio::join!(
        net.stack.tcp_connect(None, addr, TcpOptions::default()),
        kernel_listener.accept()
    );
    let (stream, (kernel, _)) = (stream.unwrap(), accepted.unwrap());
    let (stack_read, stack_write) = stream.into_split();
    let size = 32 << 20;
    let writing = tokio::spawn(write_pattern(stack_write, 3, size));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!writing.is_finished());
    let info = stack_read.stream().info();
    assert!(
        info.peer_window < info.mss,
        "the kernel's window has no room for a segment: {info:?}"
    );
    assert!(info.send_queued > 0);
    // The kernel reads: everything arrives.
    tokio::time::timeout(Duration::from_secs(120), read_pattern(kernel, 3, size))
        .await
        .expect("the transfer finishes")
        .unwrap();
    writing.await.unwrap().unwrap();

    // The other way round: the stack does not read.
    let listener = net
        .stack
        .tcp_listen(Local::Port(7000), ListenOptions::default())
        .unwrap();
    let (kernel, incoming) = tokio::join!(net.kernel_connect(7000), listener.accept());
    let (kernel, stream) = (kernel.unwrap(), incoming.unwrap().accept().await.unwrap());
    let writing = tokio::spawn(write_pattern(kernel, 4, size));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!writing.is_finished());
    // The stack's window has no room for a segment. A kernel that avoids sending small
    // segments (RFC 9293, section 3.8.6.2.1) leaves less than one in it rather than filling it
    // to the last byte.
    let info = stream.info();
    assert!(
        info.window < info.mss,
        "the stack's window has room for a segment: {info:?}"
    );
    assert!(
        net.stack.memory_used() <= 8 << 20,
        "{} bytes are held for a reader that does not read",
        net.stack.memory_used()
    );
    tokio::time::timeout(Duration::from_secs(120), read_pattern(stream, 4, size))
        .await
        .expect("the transfer finishes")
        .unwrap();
    writing.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn keepalives_are_answered_by_the_kernel() {
    let net = Net::new(9, false, false, Faults::default()).await;
    let (kernel_listener, addr) = net.kernel_listener().await;
    let options = TcpOptions {
        keepalive: Some(Keepalive {
            idle: Duration::from_millis(300),
            interval: Duration::from_millis(100),
            probes: 3,
        }),
        ..TcpOptions::default()
    };
    let (stream, accepted) = tokio::join!(
        net.stack.tcp_connect(None, addr, options),
        kernel_listener.accept()
    );
    let (stream, (mut kernel, _)) = (stream.unwrap(), accepted.unwrap());
    // Idle for ten times as long as it takes for the probes to give up on a peer that is gone.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(stream.info().state, State::Established);
    stream.send("still here".into()).await.unwrap();
    let mut buffer = [0u8; 10];
    kernel.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"still here");
}

/// What is to happen within five seconds.
async fn soon<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .unwrap_or_else(|_| panic!("{what} takes too long"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn datagrams_cross_between_the_kernel_and_the_stack() {
    for (subnet, v6, offload) in [
        (10, false, false),
        (11, true, false),
        (12, false, cfg!(target_os = "linux")),
    ] {
        let net = Net::new(subnet, v6, offload, Faults::default()).await;
        let socket = net
            .stack
            .udp_bind(Local::Port(7000), UdpOptions::default())
            .unwrap();
        let ours = SocketAddr::new(net.ours, 7000);
        let kernel = net.kernel_udp().await;
        let kernel_addr = kernel.local_addr().unwrap();
        let mut buffer = vec![0u8; 65_536];
        // Nothing, a little, what just fits a packet, and what goes in fragments both ways: in
        // up to fourteen, as FreeBSD reassembles no packet of more than sixteen unless told to.
        let fits = 1500 - if v6 { 48 } else { 28 };
        for len in [0, 1, 1000, fits, fits + 1, 9000, 20_000] {
            let mut data = vec![0u8; len];
            pattern(len as u8, 0, &mut data);
            kernel.send_to(&data, ours).await.unwrap();
            let datagram = soon("a datagram from the kernel", socket.recv())
                .await
                .unwrap();
            assert_eq!(
                (datagram.src, datagram.dst, datagram.payload.len()),
                (kernel_addr, ours, len)
            );
            assert!(
                datagram.payload[..] == data[..],
                "a datagram of {len} bytes arrived changed"
            );
            socket
                .send(&[datagram.reply(datagram.payload.clone())])
                .await
                .unwrap();
            let (read, from) = soon("a datagram from the stack", kernel.recv_from(&mut buffer))
                .await
                .unwrap();
            assert_eq!((read, from), (len, ours));
            assert!(
                buffer[..read] == data[..],
                "a datagram of {len} bytes came back changed"
            );
        }
        // Many at once from the stack, as one segment where the device takes segments.
        let mut data = vec![0u8; 20 * 1200];
        pattern(7, 0, &mut data);
        let several = Datagram {
            segment_size: Some(1200),
            ..Datagram::to(kernel_addr, data.clone().into())
        };
        socket.send(&[several]).await.unwrap();
        for index in 0..20 {
            let (read, _) = soon("a datagram of a segment", kernel.recv_from(&mut buffer))
                .await
                .unwrap();
            assert!(
                buffer[..read] == data[index * 1200..(index + 1) * 1200],
                "datagram {index} of the segment"
            );
        }
        // Nobody is bound where the kernel sends: its socket hears that from the stack.
        kernel
            .connect(SocketAddr::new(net.ours, 7001))
            .await
            .unwrap();
        kernel.send(b"anyone?").await.unwrap();
        let error = soon("the refusal", kernel.recv(&mut buffer))
            .await
            .unwrap_err();
        // Windows tells a UDP socket of an ICMP port unreachable with WSAECONNRESET.
        let refused = if cfg!(windows) {
            io::ErrorKind::ConnectionReset
        } else {
            io::ErrorKind::ConnectionRefused
        };
        assert_eq!(error.kind(), refused);
        // And the other way round.
        let client = net
            .stack
            .udp_bind(Local::Port(0), UdpOptions::default())
            .unwrap();
        let closed = SocketAddr::new(net.kernel, 9);
        client.connect(closed);
        client.send_to("anyone?".into(), closed).await.unwrap();
        assert_eq!(
            soon("the refusal", client.recv()).await,
            Err(Error::ConnectionRefused)
        );
        drop((socket, client));
        assert_eq!(net.stack.memory_used(), 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn echo_requests_are_answered_both_ways() {
    for (subnet, v6) in [(13, false), (14, true)] {
        let net = Net::new(subnet, v6, false, Faults::default()).await;
        // The stack asks the kernel: without data, with a little, and with more than a packet
        // holds.
        let socket = net.stack.icmp_bind(None).unwrap();
        for (seq, len) in [(1u16, 0usize), (2, 56), (3, 4000)] {
            let mut data = vec![0u8; len];
            pattern(seq as u8, 0, &mut data);
            socket
                .send(net.kernel, seq, data.clone().into())
                .await
                .unwrap();
            let reply = soon("the answer of the kernel", socket.recv())
                .await
                .unwrap();
            assert_eq!(
                (reply.from, reply.seq, reply.answer, reply.payload.len()),
                (net.kernel, seq, Answer::Echo, len)
            );
            assert!(reply.payload[..] == data[..]);
        }
        // The kernel asks the stack, with requests that arrive in fragments.
        #[cfg(target_os = "linux")]
        {
            let ours = net.ours.to_string();
            let ping = tokio::task::spawn_blocking(move || {
                std::process::Command::new("ping")
                    .args(["-c", "3", "-i", "0.2", "-W", "2", "-s", "3000", &ours])
                    .output()
            });
            let output = ping.await.unwrap().expect("ping runs");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
        assert_eq!(net.stack.memory_used(), 0);
    }
}

/// The kernel on one end of an Ethernet and the stack on the other, as two hosts of one
/// link: they find each other's hardware addresses by ARP and neighbor discovery, the stack
/// looks whether its addresses are free before it uses them, and the kernel makes an address
/// from the prefix the stack advertises.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "creates interfaces: run as root with --ignored"]
async fn the_kernel_and_the_stack_are_two_hosts_on_an_ethernet() {
    use tcpip::wire::ethernet::Address;
    use tcpip::{AddressStatus, RouterAdvertisements};

    let name = "tcpiptap0";
    let builder = xtun::Tap::builder()
        .name(name)
        .address("10.88.20.1/24".parse().unwrap())
        .address("fd88:14::1/64".parse().unwrap())
        .offload(false);
    let (device, queues) = builder
        .build()
        .expect("an interface: these tests run as root");
    let clock = Clock::real();
    let stack = Stack::builder([20; 32])
        .clock(clock.clone())
        .build(clock.now());
    let advertised = RouterAdvertisements {
        prefixes: vec!["fd88:15::/64".parse().unwrap()],
        ..RouterAdvertisements::default()
    };
    let own = Address([2, 0, 0, 0x88, 0, 2]);
    let interface = stack
        .add_interface(
            Interface::ethernet(own)
                .mtu(device.mtu().unwrap() as usize)
                .ports(queues.len())
                .router_advertisements(advertised),
        )
        .unwrap();
    let mut tasks = Vec::new();
    for (index, queue) in queues.into_iter().enumerate() {
        let (reader, writer) = queue.split().unwrap();
        tasks.push(tokio::spawn(tcpip::drive(
            interface.port(index),
            reader,
            writer,
        )));
    }
    let (ours_v4, ours_v6): (IpAddr, IpAddr) =
        ("10.88.20.2".parse().unwrap(), "fd88:14::2".parse().unwrap());
    interface
        .add_address("10.88.20.2/24".parse().unwrap())
        .unwrap();
    interface
        .add_address("fd88:14::2/64".parse().unwrap())
        .unwrap();
    // The stack asks for its addresses first: nobody claims them, and after a few seconds
    // they are its own.
    assert_eq!(
        interface.address_status(ours_v4),
        Some(AddressStatus::Tentative)
    );
    for _ in 0..150 {
        if interface.address_status(ours_v4) == Some(AddressStatus::Assigned)
            && interface.address_status(ours_v6) == Some(AddressStatus::Assigned)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        (
            interface.address_status(ours_v4),
            interface.address_status(ours_v6)
        ),
        (Some(AddressStatus::Assigned), Some(AddressStatus::Assigned))
    );
    // An address the kernel has is not taken into use.
    interface
        .add_address("10.88.20.1/24".parse().unwrap())
        .unwrap();
    for _ in 0..150 {
        if interface.address_status("10.88.20.1".parse().unwrap()) != Some(AddressStatus::Tentative)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        interface.address_status("10.88.20.1".parse().unwrap()),
        Some(AddressStatus::Duplicate)
    );
    // Streams both ways, over IPv4 and IPv6: each side has to find the other on the link.
    let listener = stack
        .tcp_listen(Local::Port(7000), ListenOptions::default())
        .unwrap();
    for (ours, kernel) in [(ours_v4, "10.88.20.1"), (ours_v6, "fd88:14::1")] {
        let kernel: IpAddr = kernel.parse().unwrap();
        let socket = if kernel.is_ipv4() {
            tokio::net::TcpSocket::new_v4().unwrap()
        } else {
            tokio::net::TcpSocket::new_v6().unwrap()
        };
        socket.bind(SocketAddr::new(kernel, 0)).unwrap();
        let (dialed, incoming) = tokio::join!(
            socket.connect(SocketAddr::new(ours, 7000)),
            listener.accept()
        );
        exchange(
            dialed.unwrap(),
            incoming.unwrap().accept().await.unwrap(),
            4 << 20,
            4 << 20,
        )
        .await;
        let kernel_listener = KernelListener::bind(SocketAddr::new(kernel, 0))
            .await
            .unwrap();
        let addr = kernel_listener.local_addr().unwrap();
        let (stream, accepted) = tokio::join!(
            stack.tcp_connect(None, addr, TcpOptions::default()),
            kernel_listener.accept()
        );
        exchange(accepted.unwrap().0, stream.unwrap(), 1 << 20, 1 << 20).await;
    }
    // Datagrams, with one that goes in fragments.
    let socket = stack
        .udp_bind(Local::Port(7000), UdpOptions::default())
        .unwrap();
    let kernel_udp = KernelUdp::bind("10.88.20.1:0").await.unwrap();
    let data = vec![7u8; 5000];
    kernel_udp
        .send_to(&data, SocketAddr::new(ours_v4, 7000))
        .await
        .unwrap();
    let datagram = soon("a datagram from the kernel", socket.recv())
        .await
        .unwrap();
    assert!(datagram.payload[..] == data[..] && datagram.link.is_some());
    socket
        .send(&[datagram.reply(datagram.payload.clone())])
        .await
        .unwrap();
    let mut buffer = vec![0u8; 65_536];
    let (read, _) = soon(
        "a datagram from the stack",
        kernel_udp.recv_from(&mut buffer),
    )
    .await
    .unwrap();
    assert_eq!(read, 5000);
    // The kernel takes the stack's advertisement: it has an address in the advertised
    // prefix, and it answers when the stack asks it there.
    let mut made = String::new();
    for _ in 0..100 {
        let output = std::process::Command::new("ip")
            .args(["-6", "addr", "show", "dev", name])
            .output()
            .expect("ip runs");
        made = String::from_utf8_lossy(&output.stdout).into_owned();
        if made.contains("fd88:15:") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        made.contains("fd88:15:"),
        "the kernel made no address from the advertised prefix:\n{made}"
    );
    let pings = stack.icmp_bind(None).unwrap();
    pings
        .send("fd88:14::1".parse().unwrap(), 1, "over the ethernet".into())
        .await
        .unwrap();
    let reply = soon("the answer of the kernel", pings.recv())
        .await
        .unwrap();
    assert_eq!(
        (reply.answer, &reply.payload[..]),
        (Answer::Echo, &b"over the ethernet"[..])
    );
    let ping = tokio::task::spawn_blocking(move || {
        std::process::Command::new("ping")
            .args(["-c", "2", "-i", "0.2", "-W", "2", "10.88.20.2"])
            .output()
    });
    let output = ping.await.unwrap().expect("ping runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    for task in tasks {
        task.abort();
    }
    drop(device);
}
