//! Two stacks, each driven by a task of its own on real time, with channels for a link:
//! streams as tokio sees them.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tcpip::drive::{Read, Write};
use tcpip::{
    Clock, Instant, Interface, ListenOptions, Local, Port, Received, Route, Stack, TcpOptions,
    Transmit,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

/// The receiving end of a link: packets from a channel.
struct FromChannel(UnboundedReceiver<Vec<u8>>);

/// The sending end of a link: packets into a channel, of which it loses every `lose`th.
struct ToChannel {
    channel: UnboundedSender<Vec<u8>>,
    lose: Option<u64>,
    sent: u64,
    /// Who checks the order of what this end sends, and which of the ends it checks this is.
    order: Option<(Arc<Order>, usize)>,
}

/// Watches the segments that several sending ends of a link put on it: on a link that loses
/// nothing, every segment of a connection starts where the ones before it have ended, or
/// before that when it is sent again.
#[derive(Default)]
struct Order {
    /// For each pair of ports, where the segments so far have ended.
    ends: Mutex<HashMap<(u16, u16), u32>>,
    /// How many segments started beyond that.
    gaps: AtomicU64,
    /// How many packets each sending end carried.
    carried: [AtomicU64; 8],
}

impl Order {
    /// Sees an IPv4 packet on its way out of the sending end `from`.
    fn see(&self, from: usize, packet: &[u8]) {
        self.carried[from].fetch_add(1, Ordering::Relaxed);
        let header = usize::from(packet[0] & 0x0f) * 4;
        if packet[9] != 6 {
            return;
        }
        let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        let tcp = &packet[header..total];
        let ports = (
            u16::from_be_bytes([tcp[0], tcp[1]]),
            u16::from_be_bytes([tcp[2], tcp[3]]),
        );
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        // The sequence space a segment takes: its data, and one for each of SYN and FIN.
        let len = tcp.len() - usize::from(tcp[12] >> 4) * 4
            + usize::from(tcp[13] & 0x02 != 0)
            + usize::from(tcp[13] & 0x01 != 0);
        if len == 0 {
            return;
        }
        let end = seq.wrapping_add(len as u32);
        let mut ends = self.ends.lock().unwrap();
        match ends.get_mut(&ports) {
            None => {
                ends.insert(ports, end);
            }
            Some(so_far) => {
                if (seq.wrapping_sub(*so_far) as i32) > 0 {
                    self.gaps.fetch_add(1, Ordering::Relaxed);
                }
                if (end.wrapping_sub(*so_far) as i32) > 0 {
                    *so_far = end;
                }
            }
        }
    }
}

impl Read for FromChannel {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        port: &Port,
        clock: &Clock,
    ) -> Poll<io::Result<usize>> {
        let mut packets = Vec::new();
        match self.0.poll_recv_many(cx, &mut packets, 64) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(0) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Ready(count) => {
                port.input(
                    clock.now(),
                    packets.iter().map(|packet| Received::borrowed(packet)),
                );
                Poll::Ready(Ok(count))
            }
        }
    }
}

impl Write for ToChannel {
    fn poll_writable(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()> {
        for packet in packets {
            self.sent += 1;
            if self
                .lose
                .is_some_and(|every| self.sent.is_multiple_of(every))
            {
                continue;
            }
            let mut bytes = packet.head.to_vec();
            for piece in packet.body {
                bytes.extend_from_slice(piece);
            }
            if let Some((order, from)) = &self.order {
                order.see(*from, &bytes);
            }
            self.channel
                .send(bytes)
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        }
        Ok(())
    }
}

/// A stack on the machine's clock with the address `10.9.0.<host>/24`.
fn host(host: u8) -> (Stack, Interface) {
    let clock = Clock::real();
    let stack = Stack::builder([host; 32])
        .clock(clock.clone())
        .build(clock.now());
    let interface = stack.add_interface(Interface::ip()).unwrap();
    interface
        .add_address(format!("10.9.0.{host}/24").parse().unwrap())
        .unwrap();
    stack
        .add_route("0.0.0.0/0".parse().unwrap(), Route::through(&interface))
        .unwrap();
    (stack, interface)
}

/// Two stacks joined by channels, each driven by a task. Every `lose`th packet is lost in
/// each direction.
fn pair(lose: Option<u64>) -> (Stack, Stack) {
    let (client, client_interface) = host(1);
    let (server, server_interface) = host(2);
    let (up, up_out) = unbounded_channel();
    let (down, down_out) = unbounded_channel();
    tokio::spawn(tcpip::drive(
        client_interface.port(0),
        FromChannel(down_out),
        ToChannel {
            channel: up,
            lose,
            sent: 0,
            order: None,
        },
    ));
    tokio::spawn(tcpip::drive(
        server_interface.port(0),
        FromChannel(up_out),
        ToChannel {
            channel: down,
            lose,
            sent: 0,
            order: None,
        },
    ));
    (client, server)
}

/// Two stacks joined by channels that lose nothing. The packets of each are written to its
/// channel by four tasks at once: the one that drives its port, and three that only write.
/// What they write is watched by the `Order` that is returned; the ends of the client are
/// the first four it counts for, those of the server the last four.
fn pair_with_writers() -> (Stack, Stack, Arc<Order>) {
    let (client, client_interface) = host(1);
    let (server, server_interface) = host(2);
    let (up, up_out) = unbounded_channel();
    let (down, down_out) = unbounded_channel();
    let order = Arc::new(Order::default());
    let ends = [
        (client_interface, down_out, up),
        (server_interface, up_out, down),
    ];
    for (side, (interface, from, to)) in ends.into_iter().enumerate() {
        let end = |number: usize| ToChannel {
            channel: to.clone(),
            lose: None,
            sent: 0,
            order: Some((order.clone(), side * 4 + number)),
        };
        for number in 1..4 {
            tokio::spawn(tcpip::output(interface.port(0), end(number)));
        }
        tokio::spawn(tcpip::drive(interface.port(0), FromChannel(from), end(0)));
    }
    (client, server, order)
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u32).wrapping_mul(2_654_435_761).to_be_bytes()[1] ^ seed)
        .collect()
}

/// Starts a server that reads what a client writes and writes it back. It listens by the time
/// the call returns.
fn echo(server: &Stack) {
    let listener = server
        .tcp_listen(Local::Port(7), ListenOptions::default())
        .unwrap();
    tokio::spawn(async move {
        loop {
            let mut stream = listener.accept().await?.accept().await?;
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 16 << 10];
                loop {
                    let read = stream.read(&mut buffer).await?;
                    if read == 0 {
                        return stream.shutdown().await.map_err(io::Error::from);
                    }
                    stream.write_all(&buffer[..read]).await?;
                }
            });
        }
        #[allow(unreachable_code)]
        io::Result::Ok(())
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_read_and_write_as_tokio_expects() {
    let (client, server) = pair(None);
    echo(&server);
    let stream = client
        .tcp_connect(None, "10.9.0.2:7".parse().unwrap(), TcpOptions::default())
        .await
        .unwrap();
    let (mut read, mut write) = stream.into_split();
    let sent = pattern(3, 4 << 20);
    let writing = {
        let sent = sent.clone();
        tokio::spawn(async move {
            write.write_all(&sent).await?;
            write.shutdown().await
        })
    };
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), read.read_to_end(&mut received))
        .await
        .expect("the echo comes back in time")
        .unwrap();
    writing.await.unwrap().unwrap();
    assert!(
        received == sent,
        "{} of {} bytes came back",
        received.len(),
        sent.len()
    );
    let info = read.stream().info();
    let dropped = |stack: &Stack| stack.stats().drops().collect::<Vec<_>>();
    assert_eq!(
        (info.bytes_sent, info.bytes_received),
        (4 << 20, 4 << 20),
        "the client dropped {:?}, the server {:?}",
        dropped(&client),
        dropped(&server)
    );
    // Nothing is lost between two channels. On a machine that is busy, the task of the
    // other end may be late by more than a probe or even a timeout waits, and what it had
    // not acknowledged by then goes again: a small part of the whole at most.
    assert!(info.bytes_retransmitted < (4 << 20) / 10, "{info:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_streams_at_once() {
    let (client, server) = pair(None);
    echo(&server);
    let mut tasks = Vec::new();
    for index in 0..200u32 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let mut stream = client
                .tcp_connect(None, "10.9.0.2:7".parse().unwrap(), TcpOptions::default())
                .await
                .unwrap();
            let sent = pattern(index as u8, 20_000 + index as usize * 37);
            stream.write_all(&sent).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert!(received == sent, "stream {index}");
        }));
    }
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("every stream finishes in time")
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn several_tasks_write_the_packets_of_a_port_in_order() {
    let (client, server, order) = pair_with_writers();
    echo(&server);
    let mut tasks = Vec::new();
    for index in 0..100u32 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let stream = client
                .tcp_connect(None, "10.9.0.2:7".parse().unwrap(), TcpOptions::default())
                .await
                .unwrap();
            let (mut read, mut write) = stream.into_split();
            let sent = pattern(index as u8, 300_000 + index as usize * 37);
            let writing = {
                let sent = sent.clone();
                tokio::spawn(async move {
                    write.write_all(&sent).await?;
                    write.shutdown().await
                })
            };
            let mut received = Vec::new();
            read.read_to_end(&mut received).await.unwrap();
            writing.await.unwrap().unwrap();
            assert!(received == sent, "stream {index}");
        }));
    }
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(120), task)
            .await
            .expect("every stream finishes in time")
            .unwrap();
    }
    // Both directions of a hundred connections were seen, and no segment of any of them
    // reached its channel before one that the connection had sent earlier.
    assert_eq!(order.ends.lock().unwrap().len(), 200);
    assert_eq!(
        order.gaps.load(Ordering::Relaxed),
        0,
        "segments left in another order than their connections sent them in"
    );
    // The packets did go through several tasks on each side.
    let carried: Vec<u64> = order
        .carried
        .iter()
        .map(|count| count.load(Ordering::Relaxed))
        .collect();
    for side in carried.chunks(4) {
        assert!(
            side.iter().filter(|count| **count > 0).count() > 1,
            "{carried:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timers_run_on_real_time() {
    // Every twentieth packet is lost: what is lost comes again when the timer of the
    // connection runs out, which the driving task sleeps for.
    let (client, server) = pair(Some(20));
    echo(&server);
    let mut stream = client
        .tcp_connect(None, "10.9.0.2:7".parse().unwrap(), TcpOptions::default())
        .await
        .unwrap();
    let sent = pattern(9, 200_000);
    let (mut read, mut write) = tokio::io::split(&mut stream);
    let writing = async {
        write.write_all(&sent).await?;
        write.shutdown().await
    };
    let mut received = Vec::new();
    let reading = read.read_to_end(&mut received);
    let (wrote, got) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(writing, reading)
    })
    .await
    .expect("the echo comes back in time");
    wrote.unwrap();
    got.unwrap();
    assert!(received == sent);
    drop((read, write));
    assert!(stream.info().bytes_retransmitted > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timer_set_by_a_socket_call_wakes_the_driving_task() {
    // The peer never answers: only the retransmission timer, set by the call that opens the
    // connection, can end it. The task that drives the port has nothing else to wake it.
    let clock = Clock::real();
    let stack = Stack::builder([3; 32])
        .clock(clock.clone())
        .build(clock.now());
    let interface = stack.add_interface(Interface::ip()).unwrap();
    interface
        .add_address("10.9.0.1/24".parse().unwrap())
        .unwrap();
    let (nowhere, mut swallowed) = unbounded_channel();
    let (_never, nothing) = unbounded_channel();
    tokio::spawn(tcpip::drive(
        interface.port(0),
        FromChannel(nothing),
        ToChannel {
            channel: nowhere,
            lose: None,
            sent: 0,
            order: None,
        },
    ));
    // Let the driving task go to sleep with no timer to wait for.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = std::time::Instant::now();
    let connecting =
        tokio::spawn(stack.tcp_connect(None, "10.9.0.2:9".parse().unwrap(), TcpOptions::default()));
    // The SYN, and after a second the SYN again.
    for _ in 0..2 {
        let syn = tokio::time::timeout(Duration::from_secs(5), swallowed.recv())
            .await
            .expect("a SYN in time")
            .unwrap();
        assert_eq!(syn[9], 6);
    }
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(990) && waited < Duration::from_secs(3),
        "{waited:?}"
    );
    connecting.abort();
    let _ = Instant::ZERO;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tasks_of_a_port_end_once_its_interface_is_removed() {
    let (_stack, interface) = host(1);
    let (to, _swallowed) = unbounded_channel();
    let (_never, nothing) = unbounded_channel();
    let end = || ToChannel {
        channel: to.clone(),
        lose: None,
        sent: 0,
        order: None,
    };
    let driving = tokio::spawn(tcpip::drive(interface.port(0), FromChannel(nothing), end()));
    let writing = tokio::spawn(tcpip::output(interface.port(0), end()));
    // Both wait for something to do, with nothing to wake them but the removal.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!driving.is_finished() && !writing.is_finished());
    interface.remove().unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        (driving.await, writing.await)
    })
    .await
    .expect("both end in time");
    assert!(matches!(ended, (Ok(Ok(())), Ok(Ok(())))), "{ended:?}");
}
