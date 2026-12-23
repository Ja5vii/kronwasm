// SPDX-License-Identifier: Apache-2.0
use kron_format::{Snapshot, Fault, diff};
use net_replay::{FaultPlan, Scripted};
use runtime_engine::{Limits, record, replay};

const GUEST: &str = include_str!("../../../examples/demo/guest.wat");
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn run(plan: FaultPlan) -> Snapshot {
    let wasm = wat::parse_str(GUEST).unwrap();
    let upstream = Box::new(Scripted([OK.to_vec()].into()));
    record(&wasm, b"", Limits::default(), upstream, plan).unwrap().0
}

#[test]
fn record_then_replay_is_identical() {
    let c = run(FaultPlan::default());
    assert_eq!(c.final_state.outcome, "ok:0");
    let (decoded, _) = Snapshot::decode(&c.encode(None)).unwrap();
    replay(&decoded).unwrap();
}

#[test]
fn injected_fault_is_reproducible_and_visible_in_diff() {
    let plan = FaultPlan { fail_per_mille: 1000, kind: Some(Fault::Unavailable), ..Default::default() };
    let (good, bad) = (run(FaultPlan::default()), run(plan));
    assert_eq!(bad.final_state.outcome, "ok:1");
    replay(&bad).unwrap();
    assert!(diff(&good, &bad).iter().any(|i| i.kind == "outcome"));
}

#[test]
fn tampered_recording_diverges() {
    let mut c = run(FaultPlan::default());
    c.network[0].request[0] ^= 1;
    assert!(replay(&c).unwrap_err().contains("divergence"));
}

#[test]
fn cpu_limit_stops_infinite_loop_deterministically() {
    let wasm = wat::parse_str(r#"(module (memory (export "memory") 1)
        (func (export "run") (result i32) (loop $l br $l) i32.const 0))"#).unwrap();
    let limits = Limits { fuel: 10_000, ..Default::default() };
    let (c, _) = record(&wasm, b"", limits, Box::new(Scripted(Default::default())), FaultPlan::default()).unwrap();
    assert!(c.final_state.outcome.starts_with("trap:"));
    replay(&c).unwrap();
}

#[test]
fn memory_limit_is_enforced() {
    let wasm = wat::parse_str(r#"(module (memory (export "memory") 2)
        (func (export "run") (result i32) i32.const 0))"#).unwrap();
    let limits = Limits { memory: 65536, ..Default::default() };
    assert!(record(&wasm, b"", limits, Box::new(Scripted(Default::default())), FaultPlan::default()).is_err());
}
