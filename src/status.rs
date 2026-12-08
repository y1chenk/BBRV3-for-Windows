use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

pub(crate) fn query(addr: SocketAddr) -> io::Result<serde_json::Value> {
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the metrics endpoint must be a loopback address with a nonzero port",
        ));
    }
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write!(
        stream,
        "GET /metrics HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut input = BufReader::new(stream);
    let mut line = String::new();
    let mut size = None;
    input.by_ref().take(8192).read_line(&mut line)?;
    if line.split_whitespace().nth(1) != Some("200") {
        return Err(io::Error::other("metrics endpoint returned an HTTP error"));
    }
    let mut budget = 16 * 1024usize;
    loop {
        line.clear();
        let n = input.by_ref().take(budget as u64).read_line(&mut line)?;
        if n == 0 || n >= budget {
            return Err(io::Error::other("invalid HTTP headers"));
        }
        budget -= n;
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("Content-Length")
        {
            size = Some(value.trim().parse::<usize>().map_err(io::Error::other)?);
        }
    }
    let size = size
        .filter(|&n| n <= 16 * 1024 * 1024)
        .ok_or_else(|| io::Error::other("invalid metrics body size"))?;
    let mut reply = vec![0; size];
    input.read_exact(&mut reply)?;
    serde_json::from_slice(&reply).map_err(io::Error::other)
}
