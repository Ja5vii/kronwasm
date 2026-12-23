// SPDX-License-Identifier: Apache-2.0
//! Red virtual. En modo replay no existe ningún `Upstream`: no hay camino a la red.
#![forbid(unsafe_code)]

mod tcp;

use kron_format::{Exchange, Fault, Protocol};
use std::collections::{BTreeMap, VecDeque};
pub use tcp::TcpUpstream;

pub const MAX_MESSAGE: usize = 1 << 20;
pub const MAX_EXCHANGES: usize = 64;
const MAX_SOCKETS: usize = 64;

/// Origen de respuestas durante la grabación.
pub trait Upstream {
    fn exchange(&mut self, protocol: Protocol, authority: &str, request: &[u8]) -> Result<Vec<u8>, String>;
}

/// Respuestas guionizadas en orden; no toca la red.
pub struct Scripted(pub VecDeque<Vec<u8>>);

impl Upstream for Scripted {
    fn exchange(&mut self, _: Protocol, authority: &str, _: &[u8]) -> Result<Vec<u8>, String> {
        self.0.pop_front().ok_or_else(|| format!("no scripted response for {authority}"))
    }
}

#[derive(Debug, Clone, Default)]
pub struct FaultPlan {
    pub seed: u64,
    pub latency_ms: u32,
    pub jitter_ms: u32,
    pub fail_per_mille: u16,
    pub kind: Option<Fault>,
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

impl FaultPlan {
    /// Función pura de (seed, secuencia): mismo plan, mismo resultado.
    pub fn apply(&self, seq: usize, response: Vec<u8>) -> (Vec<u8>, Fault, u32) {
        let a = splitmix(self.seed ^ (seq as u64).wrapping_mul(2));
        let b = splitmix(a);
        let span = 2 * u64::from(self.jitter_ms) + 1;
        let latency = (u64::from(self.latency_ms) + a % span).saturating_sub(u64::from(self.jitter_ms));
        let latency = u32::try_from(latency).unwrap_or(u32::MAX);
        let fault = if b % 1000 < u64::from(self.fail_per_mille) {
            self.kind.unwrap_or(Fault::Reset)
        } else {
            Fault::None
        };
        let response = match fault {
            Fault::None => response,
            Fault::Reset => Vec::new(),
            Fault::Unavailable => b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec(),
            Fault::Truncated => response[..response.len() / 2].to_vec(),
        };
        (response, fault, latency)
    }
}

pub enum Mode {
    Record { upstream: Box<dyn Upstream>, plan: FaultPlan },
    Replay { expected: Vec<Exchange> },
}

#[derive(Debug)]
pub enum NetError {
    /// Error que el guest recibe como código.
    Guest(i32),
    /// Aborta la ejecución: divergencia, límite o fallo del upstream.
    Fatal(String),
}

pub const E_INVALID: i32 = -1;
pub const E_RESET: i32 = -2;

struct Socket {
    protocol: Protocol,
    authority: String,
    outbox: Vec<u8>,
    inbox: VecDeque<u8>,
    reset: bool,
}

pub struct VirtualNet {
    mode: Mode,
    sockets: BTreeMap<i32, Socket>,
    opened: usize,
    next_stream: u32,
    pub trace: Vec<Exchange>,
    pub clock_ms: u64,
}

impl VirtualNet {
    pub fn new(mode: Mode) -> Self {
        Self { mode, sockets: BTreeMap::new(), opened: 0, next_stream: 1, trace: Vec::new(), clock_ms: 0 }
    }

    pub fn open(&mut self, protocol: i32, authority: &[u8]) -> Result<i32, NetError> {
        let protocol = match protocol {
            0 => Protocol::Tcp,
            1 => Protocol::Http1,
            2 => Protocol::Http2,
            _ => return Err(NetError::Guest(E_INVALID)),
        };
        let authority = std::str::from_utf8(authority).map_err(|_| NetError::Guest(E_INVALID))?;
        if self.opened >= MAX_SOCKETS || authority.len() > 255 {
            return Err(NetError::Guest(E_INVALID));
        }
        self.opened += 1;
        let fd = self.opened as i32;
        self.sockets.insert(fd, Socket {
            protocol, authority: authority.to_string(), outbox: Vec::new(), inbox: VecDeque::new(), reset: false,
        });
        Ok(fd)
    }

    pub fn send(&mut self, fd: i32, data: &[u8]) -> Result<i32, NetError> {
        let s = self.sockets.get_mut(&fd).ok_or(NetError::Guest(E_INVALID))?;
        if s.reset {
            return Err(NetError::Guest(E_RESET));
        }
        if data.len() > MAX_MESSAGE - s.outbox.len() {
            return Err(NetError::Guest(E_INVALID));
        }
        s.outbox.extend_from_slice(data);
        Ok(data.len() as i32)
    }

    /// El primer `recv` tras `send` completa un intercambio.
    pub fn recv(&mut self, fd: i32, cap: usize) -> Result<Vec<u8>, NetError> {
        let s = self.sockets.get_mut(&fd).ok_or(NetError::Guest(E_INVALID))?;
        if !s.outbox.is_empty() {
            let seq = self.trace.len();
            if seq >= MAX_EXCHANGES {
                return Err(NetError::Fatal("exchange limit".into()));
            }
            let request = std::mem::take(&mut s.outbox);
            let stream_id = if s.protocol == Protocol::Http2 {
                let id = self.next_stream;
                self.next_stream += 2;
                id
            } else {
                0
            };
            let exchange = match &mut self.mode {
                Mode::Record { upstream, plan } => {
                    let raw = upstream
                        .exchange(s.protocol, &s.authority, &request)
                        .map_err(NetError::Fatal)?;
                    if raw.len() > MAX_MESSAGE {
                        return Err(NetError::Fatal("response too large".into()));
                    }
                    let (response, fault, latency_ms) = plan.apply(seq, raw);
                    Exchange { protocol: s.protocol, stream_id, authority: s.authority.clone(), request, response, fault, latency_ms }
                }
                Mode::Replay { expected } => {
                    let e = expected.get(seq).ok_or_else(|| {
                        NetError::Fatal(format!("divergence: unexpected exchange #{seq} to {}", s.authority))
                    })?;
                    if e.protocol != s.protocol || e.authority != s.authority || e.stream_id != stream_id || e.request != request {
                        return Err(NetError::Fatal(format!("divergence: exchange #{seq} does not match recording")));
                    }
                    e.clone()
                }
            };
            self.clock_ms = self.clock_ms.saturating_add(u64::from(exchange.latency_ms));
            s.reset = exchange.fault == Fault::Reset;
            s.inbox.extend(&exchange.response);
            self.trace.push(exchange);
        }
        if s.reset {
            return Err(NetError::Guest(E_RESET));
        }
        let n = cap.min(s.inbox.len());
        Ok(s.inbox.drain(..n).collect())
    }

    pub fn close(&mut self, fd: i32) -> i32 {
        if self.sockets.remove(&fd).is_some() { 0 } else { E_INVALID }
    }

    /// En replay, todos los intercambios grabados deben haberse consumido.
    pub fn fully_consumed(&self) -> bool {
        match &self.mode {
            Mode::Replay { expected } => expected.len() == self.trace.len(),
            Mode::Record { .. } => true,
        }
    }
}
