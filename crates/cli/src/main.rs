// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use kron_format::{Snapshot, Fault, MAX_FILE, SigningKey, diff, hex, to_json};
use diagnose::{Analyzer, External, Heuristic};
use net_replay::{FaultPlan, Scripted, TcpUpstream, Upstream};
use runtime_engine::{Limits, record, replay};
use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage:
  kw keygen FILE
  kw record --module M.wasm|M.wat --out F.kron [--input F] [--key F]
             [--response F]... | [--from-kron F] | [--allow-host HOST:PORT]...
             [--seed N] [--latency-ms N] [--jitter-ms N]
             [--fail-per-mille N] [--fail-kind reset|503|truncate]
             [--fuel N] [--max-memory-mib N]
  kw inspect F
  kw verify F [--trusted-key HEX]
  kw replay F [--trusted-key HEX] [--metrics]
  kw diff A B [--json]
  kw diagnose A B [--analyzer PROGRAM]";

struct Args {
    positional: Vec<String>,
    flags: Vec<(String, String)>,
}

impl Args {
    fn parse(raw: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut a = Args { positional: vec![], flags: vec![] };
        let mut it = raw;
        while let Some(x) = it.next() {
            match x.strip_prefix("--") {
                Some(n @ ("json" | "metrics")) => a.flags.push((n.into(), String::new())),
                Some(n) => {
                    let v = it.next().ok_or(format!("--{n} needs a value"))?;
                    a.flags.push((n.into(), v));
                }
                None => a.positional.push(x),
            }
        }
        Ok(a)
    }
    /// Una opción mal escrita no debe ignorarse (p. ej. `--trusted-key`).
    fn allow(&self, names: &[&str]) -> Result<(), String> {
        match self.flags.iter().find(|(n, _)| !names.contains(&n.as_str())) {
            Some((n, _)) => Err(format!("unknown option --{n}")),
            None => Ok(()),
        }
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.flags.iter().filter(move |(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.flags.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        self.get(name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("bad --{name}")))
    }
    fn pos(&self, i: usize) -> Result<&str, String> {
        self.positional.get(i).map(String::as_str).ok_or_else(|| USAGE.into())
    }
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE as u64 + 1).read_to_end(&mut data))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(data)
}

fn load(path: &str, trusted: Option<&str>) -> Result<(Snapshot, Option<[u8; 32]>), String> {
    let (snapshot, signer) = Snapshot::decode(&read(path)?).map_err(|e| format!("{path}: {e}"))?;
    if let Some(want) = trusted
        && signer.map(|k| hex(&k)).as_deref() != Some(want)
    {
        return Err(format!("{path}: not signed by the trusted key"));
    }
    Ok((snapshot, signer))
}

fn write_new(path: &str, data: &[u8], secret: bool) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    options.open(path).and_then(|mut f| f.write_all(data)).map_err(|e| format!("{path}: {e}"))
}

fn signing_key(path: &str) -> Result<SigningKey, String> {
    let text = String::from_utf8(read(path)?).map_err(|_| "bad key file")?;
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad key file".into());
    }
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(SigningKey::from_bytes(&key))
}

fn cmd_record(a: &Args) -> Result<(), String> {
    a.allow(&["module", "out", "input", "key", "response", "from-kron", "allow-host", "seed",
        "latency-ms", "jitter-ms", "fail-per-mille", "fail-kind", "fuel", "max-memory-mib"])?;
    let sources = [a.get("response"), a.get("from-kron"), a.get("allow-host")];
    if sources.iter().flatten().count() > 1 {
        return Err("choose only one of --response, --from-kron, --allow-host".into());
    }
    let source = a.get("from-kron").map(|p| load(p, None)).transpose()?.map(|x| x.0);
    let (wasm, input) = match (&source, a.get("module")) {
        (_, Some(path)) => {
            let bytes = read(path)?;
            let wasm = wat::parse_bytes(&bytes).map_err(|e| e.to_string())?.into_owned();
            (wasm, a.get("input").map(read).transpose()?.unwrap_or_default())
        }
        (Some(c), None) => (c.module.clone(), c.input.clone()),
        (None, None) => return Err("--module is required".into()),
    };
    let upstream: Box<dyn Upstream> = if a.get("allow-host").is_some() {
        Box::new(TcpUpstream { allow: a.all("allow-host").map(String::from).collect() })
    } else if let Some(c) = &source {
        Box::new(Scripted(c.network.iter().map(|x| x.response.clone()).collect()))
    } else {
        Box::new(Scripted(a.all("response").map(read).collect::<Result<_, _>>()?))
    };
    let plan = FaultPlan {
        seed: a.num("seed", 0)?,
        latency_ms: a.num("latency-ms", 0)?,
        jitter_ms: a.num("jitter-ms", 0)?,
        fail_per_mille: a.num("fail-per-mille", 0)?,
        kind: match a.get("fail-kind") {
            None => None,
            Some("reset") => Some(Fault::Reset),
            Some("503") => Some(Fault::Unavailable),
            Some("truncate") => Some(Fault::Truncated),
            Some(_) => return Err("bad --fail-kind".into()),
        },
    };
    let d = Limits::default();
    let mib: u64 = a.num("max-memory-mib", d.memory >> 20)?;
    let limits = Limits { fuel: a.num("fuel", d.fuel)?, memory: mib.saturating_mul(1 << 20) };
    let key = a.get("key").map(signing_key).transpose()?;
    let (snapshot, metrics) = record(&wasm, &input, limits, upstream, plan)?;
    let out = a.get("out").ok_or("--out is required")?;
    write_new(out, &snapshot.encode(key.as_ref()), false)?;
    println!("recorded {out}: {}", snapshot.final_state.outcome);
    eprint!("{}", metrics.render());
    Ok(())
}

fn run() -> Result<(), String> {
    let mut raw = std::env::args().skip(1);
    let command = raw.next().ok_or(USAGE)?;
    let a = Args::parse(raw)?;
    match command.as_str() {
        "keygen" => {
            a.allow(&[])?;
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
            write_new(a.pos(0)?, hex(&seed).as_bytes(), true)?;
            println!("{}", hex(&SigningKey::from_bytes(&seed).verifying_key().to_bytes()));
        }
        "record" => cmd_record(&a)?,
        "inspect" => {
            a.allow(&[])?;
            let (c, signer) = load(a.pos(0)?, None)?;
            println!("{:?}\nsigner: {}", c.manifest, signer.map_or("none".into(), |k| hex(&k)));
            println!("module: {} bytes, memory: {} bytes, outcome: {:?}", c.module.len(), c.final_state.memory.len(), c.final_state.outcome);
            for (i, x) in c.network.iter().enumerate() {
                println!("#{i} {:?} {:?} req={} resp={} fault={:?} latency={}ms",
                    x.protocol, x.authority, x.request.len(), x.response.len(), x.fault, x.latency_ms);
            }
        }
        "verify" => {
            a.allow(&["trusted-key"])?;
            let (_, signer) = load(a.pos(0)?, a.get("trusted-key"))?;
            match (signer, a.get("trusted-key")) {
                (Some(_), Some(_)) => println!("OK: integrity and trusted signature"),
                (Some(k), None) => println!("OK: integrity; signed by {} (NOT checked against a trusted key)", hex(&k)),
                (None, _) => println!("OK: integrity only; UNSIGNED"),
            }
        }
        "replay" => {
            a.allow(&["trusted-key", "metrics"])?;
            let (c, _) = load(a.pos(0)?, a.get("trusted-key"))?;
            let metrics = replay(&c)?;
            println!("REPLAY OK: {} ({} exchanges, no egress)", c.final_state.outcome, metrics.exchanges);
            if a.get("metrics").is_some() {
                eprint!("{}", metrics.render());
            }
        }
        "diff" | "diagnose" => {
            a.allow(if command == "diff" { &["json"] } else { &["analyzer"] })?;
            let items = diff(&load(a.pos(0)?, None)?.0, &load(a.pos(1)?, None)?.0);
            if a.get("json").is_some() {
                println!("{}", to_json(&items));
            } else {
                for i in &items {
                    println!("{} [{}] exchange={:?} offset={:?} {:?}", i.id, i.kind, i.exchange, i.offset, i.detail);
                }
            }
            if command == "diagnose" {
                let analyzer: Box<dyn Analyzer> = match a.get("analyzer") {
                    Some(p) => Box::new(External { program: p.into(), timeout: Duration::from_secs(20) }),
                    None => Box::new(Heuristic),
                };
                println!("\nHYPOTHESES (assisted, unverified):");
                for h in analyzer.analyze(&items)? {
                    println!("- [{}] {} (evidence: {})", h.confidence, h.text, h.evidence.join(", "));
                }
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
