// SPDX-License-Identifier: Apache-2.0
//! Contenedor `.kron` v1. Especificación: docs/FORMAT.md
#![forbid(unsafe_code)]

mod codec;
mod diff;
mod model;

use codec::{Dec, Enc};
pub use diff::{DiffItem, diff, json_string, to_json};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
pub use ed25519_dalek::SigningKey;
pub use model::*;
use sha2::{Digest, Sha256};
use std::io::Read;

const MAGIC: &[u8; 8] = b"KRONWASM";
pub const MAJOR: u16 = 1;
pub const MINOR: u16 = 0;
pub const MAX_FILE: usize = 128 << 20;
const DOMAIN: &[u8] = b"kronwasm/v1/signature\0";
const CRITICAL: u16 = 1;
const ZSTD: u16 = 2;
const ZSTD_LEVEL: i32 = 3;
/// Límite total de bytes descomprimidos (anti bomba de compresión).
const MAX_RAW: u64 = 128 << 20;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Corrupt(&'static str),
    Unsupported(&'static str),
    BadSignature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Corrupt(w) => write!(f, "corrupt snapshot: {w}"),
            Error::Unsupported(w) => write!(f, "unsupported snapshot: {w}"),
            Error::BadSignature => write!(f, "invalid signature"),
        }
    }
}
impl std::error::Error for Error {}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn signed_message(digest: &[u8; 32]) -> Vec<u8> {
    [DOMAIN, digest.as_slice()].concat()
}

fn section(out: &mut Enc, kind: u16, payload: &[u8]) {
    // Comprimir desde memoria hacia memoria solo falla por falta de recursos.
    let stored = zstd::bulk::compress(payload, ZSTD_LEVEL).expect("zstd compression");
    out.u16(kind);
    out.u16(CRITICAL | ZSTD);
    out.u64(payload.len() as u64);
    out.u64(stored.len() as u64);
    out.u32(crc32fast::hash(&stored));
    out.0.extend_from_slice(&sha256(payload));
    out.0.extend_from_slice(&stored);
}

fn decompress(stored: &[u8], raw_len: u64) -> Result<Vec<u8>, Error> {
    let bad = |_| Error::Corrupt("zstd stream");
    let decoder = zstd::stream::read::Decoder::new(stored).map_err(bad)?;
    let mut raw = Vec::new();
    decoder.take(raw_len + 1).read_to_end(&mut raw).map_err(bad)?;
    if raw.len() as u64 != raw_len {
        return Err(Error::Corrupt("section length"));
    }
    Ok(raw)
}

impl Snapshot {
    pub fn encode(&self, key: Option<&SigningKey>) -> Vec<u8> {
        let mut manifest = Enc::default();
        let m = &self.manifest;
        manifest.u32(m.abi_version);
        manifest.bytes(m.engine.as_bytes());
        manifest.u64(m.fuel_limit);
        manifest.u64(m.max_memory);
        manifest.bytes(m.fault_plan.as_bytes());

        let mut net = Enc::default();
        net.u32(self.network.len() as u32);
        for x in &self.network {
            net.u8(x.protocol as u8);
            net.u32(x.stream_id);
            net.bytes(x.authority.as_bytes());
            net.bytes(&x.request);
            net.bytes(&x.response);
            net.u8(x.fault as u8);
            net.u32(x.latency_ms);
        }

        let mut logs = Enc::default();
        logs.u32(self.logs.len() as u32);
        for l in &self.logs {
            logs.bytes(l);
        }

        let f = &self.final_state;
        let mut fin = Enc::default();
        fin.bytes(f.outcome.as_bytes());
        fin.u64(f.fuel_used);
        fin.u64(f.memory.len() as u64);
        let chunks: Vec<(usize, &[u8])> = f
            .memory
            .chunks(CHUNK)
            .enumerate()
            .filter(|(_, c)| c.iter().any(|&b| b != 0))
            .collect();
        fin.u32(chunks.len() as u32);
        for (index, chunk) in chunks {
            fin.u32(index as u32);
            fin.bytes(chunk);
        }
        fin.u32(f.checkpoints.len() as u32);
        for c in &f.checkpoints {
            fin.u32(c.exchange);
            fin.u64(c.fuel_used);
            fin.0.extend_from_slice(&c.memory_sha256);
        }

        let mut out = Enc::default();
        out.0.extend_from_slice(MAGIC);
        out.u16(MAJOR);
        out.u16(MINOR);
        out.u32(6);
        section(&mut out, 1, &manifest.0);
        section(&mut out, 2, &self.module);
        section(&mut out, 3, &self.input);
        section(&mut out, 4, &net.0);
        section(&mut out, 5, &logs.0);
        section(&mut out, 6, &fin.0);

        let digest = sha256(&out.0);
        out.0.extend_from_slice(&digest);
        match key {
            Some(k) => {
                out.u8(1);
                out.0.extend_from_slice(&k.verifying_key().to_bytes());
                out.0.extend_from_slice(&k.sign(&signed_message(&digest)).to_bytes());
            }
            None => out.u8(0),
        }
        out.0
    }

    /// Devuelve el snapshot y, si está firmada, la clave pública **ya verificada**.
    /// La confianza en esa clave la decide el llamante.
    pub fn decode(data: &[u8]) -> Result<(Snapshot, Option<[u8; 32]>), Error> {
        if data.len() > MAX_FILE {
            return Err(Error::Unsupported("file too large"));
        }
        let mut d = Dec(data);
        if d.take(8)? != MAGIC {
            return Err(Error::Corrupt("magic"));
        }
        if d.u16()? != MAJOR {
            return Err(Error::Unsupported("major version"));
        }
        let _minor = d.u16()?;
        let count = d.u32()?;
        if count > 64 {
            return Err(Error::Corrupt("section count"));
        }
        let mut found: [Option<Vec<u8>>; 6] = Default::default();
        let mut previous = 0u16;
        let mut budget = MAX_RAW;
        for _ in 0..count {
            let kind = d.u16()?;
            let flags = d.u16()?;
            let raw_len = d.u64()?;
            let len = usize::try_from(d.u64()?).map_err(|_| Error::Corrupt("length"))?;
            let crc = d.u32()?;
            let hash: [u8; 32] = d.array()?;
            let stored = d.take(len)?;
            if kind <= previous {
                return Err(Error::Corrupt("section order"));
            }
            previous = kind;
            // CRC32: detección barata antes de descomprimir.
            if crc32fast::hash(stored) != crc {
                return Err(Error::Corrupt("section crc32"));
            }
            let Some(slot) = found.get_mut(usize::from(kind) - 1) else {
                if flags & CRITICAL != 0 {
                    return Err(Error::Unsupported("unknown critical section"));
                }
                continue;
            };
            if flags & ZSTD == 0 {
                return Err(Error::Unsupported("section encoding"));
            }
            budget = budget.checked_sub(raw_len).ok_or(Error::Unsupported("decompressed size"))?;
            let payload = decompress(stored, raw_len)?;
            if sha256(&payload) != hash {
                return Err(Error::Corrupt("section sha256"));
            }
            *slot = Some(payload);
        }
        let body_len = data.len() - d.0.len();
        let digest: [u8; 32] = d.array()?;
        if sha256(&data[..body_len]) != digest {
            return Err(Error::Corrupt("file checksum"));
        }
        let signer = match d.u8()? {
            0 => None,
            1 => {
                let public: [u8; 32] = d.array()?;
                let signature = Signature::from_bytes(&d.array::<64>()?);
                VerifyingKey::from_bytes(&public)
                    .and_then(|k| k.verify_strict(&signed_message(&digest), &signature))
                    .map_err(|_| Error::BadSignature)?;
                Some(public)
            }
            _ => return Err(Error::Corrupt("signature flag")),
        };
        d.finish()?;

        let get = |i: usize| found[i].as_deref().ok_or(Error::Corrupt("missing section"));

        let mut r = Dec(get(0)?);
        let manifest = Manifest {
            abi_version: r.u32()?,
            engine: r.string()?,
            fuel_limit: r.u64()?,
            max_memory: r.u64()?,
            fault_plan: r.string()?,
        };
        r.finish()?;

        let mut r = Dec(get(3)?);
        let mut network = Vec::new();
        for _ in 0..r.u32()? {
            network.push(Exchange {
                protocol: match r.u8()? {
                    0 => Protocol::Tcp,
                    1 => Protocol::Http1,
                    2 => Protocol::Http2,
                    _ => return Err(Error::Corrupt("protocol")),
                },
                stream_id: r.u32()?,
                authority: r.string()?,
                request: r.bytes()?,
                response: r.bytes()?,
                fault: match r.u8()? {
                    0 => Fault::None,
                    1 => Fault::Reset,
                    2 => Fault::Unavailable,
                    3 => Fault::Truncated,
                    _ => return Err(Error::Corrupt("fault")),
                },
                latency_ms: r.u32()?,
            });
        }
        r.finish()?;

        let mut r = Dec(get(4)?);
        let mut logs = Vec::new();
        for _ in 0..r.u32()? {
            logs.push(r.bytes()?);
        }
        r.finish()?;

        let mut r = Dec(get(5)?);
        let outcome = r.string()?;
        let fuel_used = r.u64()?;
        let mem_len = r.u64()?;
        if mem_len > MAX_MEMORY {
            return Err(Error::Unsupported("memory image too large"));
        }
        let mut memory = vec![0u8; mem_len as usize];
        let mut next = 0usize;
        for _ in 0..r.u32()? {
            let index = r.u32()? as usize;
            let chunk = r.bytes()?;
            let start = index.checked_mul(CHUNK).ok_or(Error::Corrupt("chunk"))?;
            let end = start.checked_add(chunk.len()).ok_or(Error::Corrupt("chunk"))?;
            if index < next || chunk.len() > CHUNK || end > memory.len() {
                return Err(Error::Corrupt("chunk"));
            }
            memory[start..end].copy_from_slice(&chunk);
            next = index + 1;
        }
        let mut checkpoints = Vec::new();
        for _ in 0..r.u32()? {
            checkpoints.push(Checkpoint {
                exchange: r.u32()?,
                fuel_used: r.u64()?,
                memory_sha256: r.array()?,
            });
        }
        r.finish()?;

        // kind 0 no existe: `previous` empieza en 0 y exige kind > previous.
        let snapshot = Snapshot {
            manifest,
            module: get(1)?.to_vec(),
            input: get(2)?.to_vec(),
            network,
            logs,
            final_state: FinalState { outcome, fuel_used, memory, checkpoints },
        };
        Ok((snapshot, signer))
    }
}
