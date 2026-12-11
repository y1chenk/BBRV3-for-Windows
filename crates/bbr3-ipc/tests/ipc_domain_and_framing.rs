use bbr3_ipc::{
    error::IpcError,
    protocol::{
        IPC_MAGIC, IPC_MAX_FRAME_BYTES, IPC_PROTOCOL_VERSION, IpcEnvelope, IpcRequest,
        decode_frame, encode_frame,
    },
    rules::{PortSpec, RuleId, RuleTarget, ValidTargetIp, ValidTargetPrefix},
    schema::{ConfigVersion, builtin_field_schemas},
};
use std::io::Cursor;
use std::num::NonZeroU32;

#[test]
fn target_parser_accepts_public_unicast_and_rejects_illegal_addresses() {
    assert!(ValidTargetIp::parse("203.0.113.10".parse().expect("valid ip")).is_ok());
    assert!(ValidTargetIp::parse("2001:db8::10".parse().expect("valid ipv6")).is_ok());
    assert!(ValidTargetIp::parse("127.0.0.1".parse().expect("loopback")).is_err());
    assert!(ValidTargetIp::parse("0.0.0.0".parse().expect("unspec")).is_err());
    assert!(ValidTargetIp::parse("224.0.0.1".parse().expect("mcast")).is_err());
    assert!(ValidTargetIp::parse("255.255.255.255".parse().expect("bcast")).is_err());
    assert!(ValidTargetIp::parse("::1".parse().expect("v6 loopback")).is_err());
    assert!(ValidTargetIp::parse("fe80::1".parse().expect("link local")).is_err());
}

#[test]
fn cidr_and_auto_target_canonicalize_bounds_and_rfc1123_domains() {
    let cidr = ValidTargetPrefix::parse_str("198.51.100.42/24").expect("valid cidr");
    assert_eq!(cidr.network().to_string(), "198.51.100.0");
    assert_eq!(cidr.prefix_len(), 24);
    assert!(cidr.contains("198.51.100.1".parse().expect("ip")));
    assert!(!cidr.contains("198.51.101.1".parse().expect("ip")));
    let (lo, hi) = cidr.ip_bounds();
    assert_eq!(lo.to_string(), "198.51.100.0");
    assert_eq!(hi.to_string(), "198.51.100.255");

    let domain = RuleTarget::parse_auto("Example.COM").expect("valid domain");
    assert_eq!(domain.display_target(), "example.com");

    assert!(RuleTarget::parse_auto("-bad.example.com").is_err());
    assert!(RuleTarget::parse_auto("bad space.com").is_err());
    assert!(ValidTargetPrefix::parse_str("127.0.0.0/8").is_err());
}

#[test]
fn port_spec_enforces_ordered_nonzero_ranges_and_formats_display() {
    let any = PortSpec::parse_str("*").expect("any");
    assert!(any.matches(80));
    assert!(any.matches(443));

    let single = PortSpec::parse_str("443").expect("443");
    assert_eq!(single.display_tcp(), "443 / TCP");
    assert!(single.matches(443));
    assert!(!single.matches(8443));

    let range = PortSpec::parse_str("8000 - 8100").expect("range");
    assert_eq!(range.display_tcp(), "8000 – 8100 / TCP");
    assert!(range.matches(8000));
    assert!(range.matches(8050));
    assert!(range.matches(8100));
    assert!(!range.matches(8101));

    assert!(PortSpec::parse_str("0").is_err());
    assert!(PortSpec::parse_str("8100-8000").is_err());
}

#[test]
fn ipc_framing_roundtrips_enforces_4mib_cap_and_separates_admin_permissions() {
    let read_req = IpcRequest::GetOverviewSnapshot;
    assert!(!read_req.requires_admin());

    let write_req = IpcRequest::DeleteRule {
        expected_version: ConfigVersion(3),
        id: RuleId(NonZeroU32::new(1).expect("nonzero")),
    };
    assert!(write_req.requires_admin());

    let env = IpcEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id: 42,
        session_token: None,
        payload: read_req,
    };
    let bytes = encode_frame(&env).expect("frame encoded");
    let decoded: IpcEnvelope<IpcRequest> =
        decode_frame(&mut Cursor::new(&bytes)).expect("frame decoded");
    assert_eq!(decoded.request_id, 42);
    assert_eq!(decoded.protocol_version, IPC_PROTOCOL_VERSION);

    let mut oversized = Vec::new();
    oversized.extend_from_slice(&IPC_MAGIC.to_le_bytes());
    oversized.extend_from_slice(&IPC_PROTOCOL_VERSION.to_le_bytes());
    oversized.extend_from_slice(&(IPC_MAX_FRAME_BYTES + 1).to_le_bytes());
    let err = decode_frame::<IpcRequest>(&mut Cursor::new(&oversized)).expect_err("must reject");
    assert!(matches!(err, IpcError::FrameTooLarge { .. }));
}

#[test]
fn builtin_schema_catalog_covers_core_sections_without_duplicate_paths() {
    let schemas = builtin_field_schemas();
    assert!(schemas.len() >= 55);
    let mut seen = std::collections::BTreeSet::new();
    for field in &schemas {
        assert!(
            seen.insert(field.path.as_str()),
            "duplicate schema path: {}",
            field.path
        );
        assert_ne!(field.title_zh_tw, "");
        assert_ne!(field.title_zh_cn, "");
        assert_ne!(field.title_en, "");
    }
    assert!(seen.contains("backend.kind"));
    assert!(seen.contains("rtt_gate_ms"));
    assert!(seen.contains("xdp.poll_mode"));
    assert!(seen.contains("runtime.workers"));
    assert!(seen.contains("pacer.spin_window_us"));
}
