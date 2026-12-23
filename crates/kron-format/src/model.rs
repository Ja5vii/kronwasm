// SPDX-License-Identifier: Apache-2.0
//! Modelo de datos de un snapshot.

/// Granularidad del almacenamiento disperso de memoria.
pub const CHUNK: usize = 4096;
/// Techo absoluto de memoria lineal que se acepta al decodificar.
pub const MAX_MEMORY: u64 = 64 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub abi_version: u32,
    pub engine: String,
    pub fuel_limit: u64,
    pub max_memory: u64,
    /// Plan de fallos usado al grabar (informativo).
    pub fault_plan: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol { Tcp = 0, Http1 = 1, Http2 = 2 }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault { None = 0, Reset = 1, Unavailable = 2, Truncated = 3 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    pub protocol: Protocol,
    /// Stream HTTP/2 lógico (impar); 0 en otros protocolos.
    pub stream_id: u32,
    pub authority: String,
    pub request: Vec<u8>,
    /// Bytes entregados al guest, ya con el fallo aplicado.
    pub response: Vec<u8>,
    pub fault: Fault,
    pub latency_ms: u32,
}

/// Frontera observable tras cada intercambio de red.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub exchange: u32,
    pub fuel_used: u64,
    pub memory_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalState {
    /// `ok:<i32>` o `trap:<mensaje>`.
    pub outcome: String,
    pub fuel_used: u64,
    pub memory: Vec<u8>,
    pub checkpoints: Vec<Checkpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub manifest: Manifest,
    pub module: Vec<u8>,
    pub input: Vec<u8>,
    pub network: Vec<Exchange>,
    pub logs: Vec<Vec<u8>>,
    pub final_state: FinalState,
}
