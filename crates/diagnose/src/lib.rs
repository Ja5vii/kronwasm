// SPDX-License-Identifier: Apache-2.0
//! Análisis asistido, opcional. Produce hipótesis; nunca participa en verify ni replay.
#![forbid(unsafe_code)]

use kron_format::{DiffItem, to_json};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Hypothesis {
    pub confidence: &'static str,
    /// Ids de `DiffItem`; obligatorios y validados.
    pub evidence: Vec<String>,
    pub text: String,
}

pub trait Analyzer {
    fn analyze(&self, diff: &[DiffItem]) -> Result<Vec<Hypothesis>, String>;
}

/// Reglas locales, sin modelo ni red.
pub struct Heuristic;

impl Analyzer for Heuristic {
    fn analyze(&self, diff: &[DiffItem]) -> Result<Vec<Hypothesis>, String> {
        fn matching(diff: &[DiffItem], f: impl Fn(&DiffItem) -> bool) -> Vec<String> {
            diff.iter().filter(|i| f(i)).map(|i| i.id.clone()).collect()
        }
        let mut out = Vec::new();
        let mut add = |confidence, evidence: Vec<String>, text: &str| {
            if !evidence.is_empty() {
                out.push(Hypothesis { confidence, evidence, text: text.into() });
            }
        };
        add("high", matching(diff, |i| i.kind == "module"), "The executed code changed between snapshots.");
        add("medium", matching(diff, |i| i.kind == "input"), "Different input may explain the divergence.");
        add("medium", matching(diff, |i| i.detail.starts_with("fault ")), "A network fault differs and may have triggered the change.");
        add("medium", matching(diff, |i| i.detail.starts_with("response ")), "A different upstream response may have changed guest behaviour.");
        add("low", matching(diff, |i| i.detail.starts_with("latency ")), "Latency differs; relevant only if the guest reads the clock.");
        Ok(out)
    }
}

/// Plugin: recibe `kw.diff/1` por stdin y responde líneas `confianza|E1,E2|texto`.
pub struct External {
    pub program: String,
    pub timeout: Duration,
}

impl Analyzer for External {
    fn analyze(&self, diff: &[DiffItem]) -> Result<Vec<Hypothesis>, String> {
        let io = |e: std::io::Error| e.to_string();
        let mut child = Command::new(&self.program).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(io)?;
        let mut stdin = child.stdin.take().ok_or("no stdin")?;
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let json = to_json(diff);
        std::thread::spawn(move || stdin.write_all(json.as_bytes()));
        let reader = std::thread::spawn(move || {
            let mut s = String::new();
            stdout.take(64 * 1024).read_to_string(&mut s).map(|_| s)
        });
        let deadline = Instant::now() + self.timeout;
        while child.try_wait().map_err(io)?.is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err("analyzer timed out".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let text = reader.join().map_err(|_| "reader panicked")?.map_err(io)?;
        Ok(parse(&text, diff))
    }
}

/// Descarta toda hipótesis sin evidencia o que cite ids inexistentes.
fn parse(text: &str, diff: &[DiffItem]) -> Vec<Hypothesis> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '|');
            let confidence = match parts.next()? {
                "high" => "high",
                "medium" => "medium",
                "low" => "low",
                _ => return None,
            };
            let evidence: Vec<String> = parts.next()?.split(',').map(str::to_string).collect();
            let text: String = parts.next()?.chars().filter(|c| !c.is_control()).collect();
            evidence
                .iter()
                .all(|e| diff.iter().any(|i| &i.id == e))
                .then_some(Hypothesis { confidence, evidence, text })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invented_citations_are_dropped() {
        let diff = [DiffItem { id: "E1".into(), kind: "outcome", offset: None, exchange: None, detail: String::new() }];
        let got = parse("high|E1|real\nhigh|E9|invented\nhigh||empty", &diff);
        assert_eq!(got.len(), 1);
    }
}
