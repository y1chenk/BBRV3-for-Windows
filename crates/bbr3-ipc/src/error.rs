use thiserror::Error;

#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum IpcError {
    #[error("IPC protocol magic invalid: 0x{found:08X}")]
    InvalidMagic { found: u32 },
    #[error("IPC protocol version mismatch: client v{client}, server v{server}")]
    ProtocolVersionMismatch { client: u32, server: u32 },
    #[error("IPC frame size {bytes} exceeds maximum {max} bytes")]
    FrameTooLarge { bytes: u32, max: u32 },
    #[error("invalid rule target: {0}")]
    InvalidTarget(String),
    #[error("invalid port specification: {0}")]
    InvalidPortSpec(String),
    #[error("invalid domain name: {0}")]
    InvalidDomain(String),
    #[error("configuration version conflict: expected v{expected}, current is v{actual}")]
    ConfigVersionConflict { expected: u64, actual: u64 },
    #[error("permission denied for operation '{operation}': administrator authorization required")]
    PermissionDenied { operation: String },
    #[error("validation failed on '{field}': {reason}")]
    ValidationFailed { field: String, reason: String },
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("I/O error: {0}")]
    Io(String),
}
