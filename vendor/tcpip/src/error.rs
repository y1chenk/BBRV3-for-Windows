//! What the calls of the stack fail with.

use std::fmt;

/// Why a call on the stack or one of its sockets failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The peer reset the connection.
    ConnectionReset,
    /// The peer refused the connection.
    ConnectionRefused,
    /// The peer did not answer in time.
    TimedOut,
    /// No route leads to the destination, or a router said so.
    NetworkUnreachable,
    /// The destination does not answer on its link, or a router said so.
    HostUnreachable,
    /// Nothing listens on the port at the destination.
    PortUnreachable,
    /// The address or port is in use.
    AddressInUse,
    /// The address is not one the stack can use here.
    AddressNotAvailable,
    /// The connection or socket is closed.
    Closed,
    /// The memory limit of the stack is reached.
    MemoryLimit,
    /// The call would have to wait: what a `try_` method says in place of waiting.
    WouldBlock,
    /// The message is longer than what can be sent.
    MessageTooLong,
    /// An argument has a value the call cannot work with.
    InvalidInput,
    /// The stack has as many of these as it may have.
    LimitReached,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::ConnectionReset => "the peer reset the connection",
            Error::ConnectionRefused => "the peer refused the connection",
            Error::TimedOut => "the peer did not answer in time",
            Error::NetworkUnreachable => "the network is unreachable",
            Error::HostUnreachable => "the host is unreachable",
            Error::PortUnreachable => "the port is unreachable",
            Error::AddressInUse => "the address is in use",
            Error::AddressNotAvailable => "the address is not available",
            Error::Closed => "the connection is closed",
            Error::MemoryLimit => "the memory limit of the stack is reached",
            Error::WouldBlock => "the call would have to wait",
            Error::MessageTooLong => "the message is too long",
            Error::InvalidInput => "an argument has a value the call cannot work with",
            Error::LimitReached => "the stack has as many of these as it may have",
        })
    }
}

impl std::error::Error for Error {}

impl From<Error> for std::io::Error {
    fn from(error: Error) -> std::io::Error {
        use std::io::ErrorKind;
        let kind = match error {
            Error::ConnectionReset => ErrorKind::ConnectionReset,
            Error::ConnectionRefused => ErrorKind::ConnectionRefused,
            Error::TimedOut => ErrorKind::TimedOut,
            Error::NetworkUnreachable => ErrorKind::NetworkUnreachable,
            Error::HostUnreachable => ErrorKind::HostUnreachable,
            Error::PortUnreachable => ErrorKind::ConnectionRefused,
            Error::AddressInUse => ErrorKind::AddrInUse,
            Error::AddressNotAvailable => ErrorKind::AddrNotAvailable,
            Error::Closed => ErrorKind::NotConnected,
            Error::MemoryLimit => ErrorKind::OutOfMemory,
            Error::WouldBlock => ErrorKind::WouldBlock,
            Error::MessageTooLong | Error::InvalidInput => ErrorKind::InvalidInput,
            Error::LimitReached => ErrorKind::QuotaExceeded,
        };
        std::io::Error::new(kind, error)
    }
}

/// What a call on the stack gives.
pub type Result<T> = std::result::Result<T, Error>;
