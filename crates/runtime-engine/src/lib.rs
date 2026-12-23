// SPDX-License-Identifier: Apache-2.0
//! Ejecución determinista: grabar = ejecutar con upstream; reproducir = reejecutar y comparar.
#![forbid(unsafe_code)]

mod host;

use kron_format::{Snapshot, FinalState, Manifest, MAX_MEMORY};
use host::Host;
use net_replay::{FaultPlan, Mode, Upstream, VirtualNet};
use std::time::Instant;
use telemetry::Metrics;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimitsBuilder};

pub const ABI_VERSION: u32 = 1;
pub const ENGINE_ID: &str = "wasmi-0.40.0/fuel/no-float";
pub const MAX_FUEL: u64 = 1_000_000_000;
pub const MAX_MODULE: usize = 16 << 20;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub fuel: u64,
    pub memory: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { fuel: 10_000_000, memory: 16 << 20 }
    }
}

struct Run {
    final_state: FinalState,
    network: Vec<kron_format::Exchange>,
    logs: Vec<Vec<u8>>,
    fatal: Option<String>,
    consumed: bool,
    metrics: Metrics,
}

fn execute(wasm: &[u8], input: &[u8], limits: Limits, mode: Mode) -> Result<Run, String> {
    // Los límites pueden venir de un archivo no confiable.
    if limits.fuel > MAX_FUEL || limits.memory > MAX_MEMORY || wasm.len() > MAX_MODULE || input.len() > MAX_MODULE {
        return Err("limits exceed host ceiling".into());
    }
    let started = Instant::now();
    let mut config = Config::default();
    config.consume_fuel(true);
    config.floats(false);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, wasm).map_err(|e| format!("invalid module: {e}"))?;
    let state = Host {
        limits: StoreLimitsBuilder::new()
            .memory_size(limits.memory as usize)
            .memories(1)
            .tables(4)
            .table_elements(10_000)
            .instances(1)
            .build(),
        net: VirtualNet::new(mode),
        input: input.to_vec(),
        logs: Vec::new(),
        log_bytes: 0,
        calls: 0,
        fuel_limit: limits.fuel,
        checkpoints: Vec::new(),
        fatal: None,
    };
    let mut store = Store::new(&engine, state);
    store.limiter(|h| &mut h.limits);
    store.set_fuel(limits.fuel).map_err(|e| e.to_string())?;
    let mut linker = Linker::<Host>::new(&engine);
    host::link(&mut linker)?;
    let instance = linker
        .instantiate(&mut store, &module)
        .and_then(|pre| pre.start(&mut store))
        .map_err(|e| format!("instantiation failed: {e}"))?;
    let run = instance
        .get_typed_func::<(), i32>(&store, "run")
        .map_err(|e| format!("guest must export `run: () -> i32`: {e}"))?;
    let outcome = match run.call(&mut store, ()) {
        Ok(code) => format!("ok:{code}"),
        Err(e) => format!("trap:{e}"),
    };
    let fuel_used = limits.fuel - store.get_fuel().map_err(|e| e.to_string())?;
    let memory = instance
        .get_memory(&store, "memory")
        .ok_or("guest must export `memory`")?
        .data(&store)
        .to_vec();
    let host = store.into_data();
    let metrics = Metrics {
        exchanges: host.net.trace.len() as u64,
        faults: host.net.trace.iter().filter(|x| x.fault != kron_format::Fault::None).count() as u64,
        fuel_used,
        memory_bytes: memory.len() as u64,
        wall: started.elapsed(),
    };
    let consumed = host.net.fully_consumed();
    Ok(Run {
        final_state: FinalState { outcome, fuel_used, memory, checkpoints: host.checkpoints },
        network: host.net.trace,
        logs: host.logs,
        fatal: host.fatal,
        consumed,
        metrics,
    })
}

pub fn record(wasm: &[u8], input: &[u8], limits: Limits, upstream: Box<dyn Upstream>, plan: FaultPlan) -> Result<(Snapshot, Metrics), String> {
    let fault_plan = format!("{plan:?}");
    let run = execute(wasm, input, limits, Mode::Record { upstream, plan })?;
    if let Some(why) = run.fatal {
        return Err(format!("recording aborted: {why}"));
    }
    let snapshot = Snapshot {
        manifest: Manifest {
            abi_version: ABI_VERSION,
            engine: ENGINE_ID.into(),
            fuel_limit: limits.fuel,
            max_memory: limits.memory,
            fault_plan,
        },
        module: wasm.to_vec(),
        input: input.to_vec(),
        network: run.network,
        logs: run.logs,
        final_state: run.final_state,
    };
    Ok((snapshot, run.metrics))
}

/// Nunca recibe un `Upstream`: el egress es imposible por construcción.
pub fn replay(c: &Snapshot) -> Result<Metrics, String> {
    let m = &c.manifest;
    if m.abi_version != ABI_VERSION || m.engine != ENGINE_ID {
        return Err(format!("incompatible snapshot: abi {} engine {}", m.abi_version, m.engine));
    }
    let limits = Limits { fuel: m.fuel_limit, memory: m.max_memory };
    let run = execute(&c.module, &c.input, limits, Mode::Replay { expected: c.network.clone() })?;
    if let Some(why) = run.fatal {
        return Err(why);
    }
    let (got, want) = (&run.final_state, &c.final_state);
    let mismatch = if got.outcome != want.outcome {
        Some("outcome")
    } else if got.checkpoints != want.checkpoints {
        Some("checkpoints")
    } else if got.memory != want.memory {
        Some("final memory")
    } else if got.fuel_used != want.fuel_used {
        Some("fuel")
    } else if run.logs != c.logs {
        Some("logs")
    } else if !run.consumed {
        Some("unconsumed exchanges")
    } else {
        None
    };
    match mismatch {
        Some(what) => Err(format!("divergence: {what}")),
        None => Ok(run.metrics),
    }
}
