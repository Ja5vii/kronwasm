use kron_format::{decode_kron, encode_kron, FormatError, ProtocolKind};
use net_replay::EgressPolicy;
use runtime_engine::{build_demo_kron, replay_kron, ResourceLimits};
use telemetry::{diff_kron, DiagnosticProvider, HeuristicDiagnosticProvider};

#[test]
fn roundtrip_replay_and_corruption_detection() {
    let ok_payload = build_demo_kron(42, ProtocolKind::Http1_1, false, 15).unwrap();
    let mut bytes = encode_kron(&ok_payload, 3).unwrap();

    let decoded = decode_kron(&bytes).unwrap();
    let report =
        replay_kron(&decoded, EgressPolicy::StrictBlock, ResourceLimits::default()).unwrap();
    assert!(report.memory_hash_matches);
    assert_eq!(report.egress_blocks, 0);

    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    let err = decode_kron(&bytes).unwrap_err();
    assert!(matches!(
        err,
        FormatError::CrcMismatch { .. } | FormatError::Sha256Mismatch | FormatError::Zstd(_)
    ));
}

#[test]
fn diff_cites_network_divergence_advisory() {
    let ok = build_demo_kron(42, ProtocolKind::Http1_1, false, 15).unwrap();
    let fail = build_demo_kron(42, ProtocolKind::Http2, true, 15).unwrap();

    let d = diff_kron(&ok, &fail);
    assert_eq!(d.first_divergent_exchange_seq, Some(1));

    let diag = HeuristicDiagnosticProvider.diagnose(&ok, &fail, &d);
    assert!(diag.advisory_only);
    assert!(!diag.citations.is_empty());
}

#[test]
fn replay_enforces_network_exchange_limit() {
    let ok = build_demo_kron(42, ProtocolKind::Http1_1, false, 15).unwrap();
    let limits = ResourceLimits {
        max_network_exchanges: 0,
        ..ResourceLimits::default()
    };
    let err = replay_kron(&ok, EgressPolicy::StrictBlock, limits).unwrap_err();
    assert!(matches!(
        runtime_engine::RuntimeError::NetworkLimitExceeded { .. },
        _
    ));
    let _ = err;
}