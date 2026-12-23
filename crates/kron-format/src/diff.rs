// SPDX-License-Identifier: Apache-2.0
//! Diff estructural determinista. Cada elemento tiene un id citable (E1, E2, ...).
use crate::Snapshot;

const MAX_RANGES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffItem {
    pub id: String,
    /// module | input | outcome | network | checkpoint | memory | log
    pub kind: &'static str,
    pub offset: Option<u64>,
    pub exchange: Option<u32>,
    pub detail: String,
}

fn first_line(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == b'\r' || c == b'\n').unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end.min(120)]).into_owned()
}

fn first_difference(a: &[u8], b: &[u8]) -> u64 {
    a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len())) as u64
}

pub fn diff(a: &Snapshot, b: &Snapshot) -> Vec<DiffItem> {
    let mut out: Vec<DiffItem> = Vec::new();
    let mut push = |kind, offset, exchange, detail: String| {
        let id = format!("E{}", out.len() + 1);
        out.push(DiffItem { id, kind, offset, exchange, detail });
    };
    if a.module != b.module {
        push("module", Some(first_difference(&a.module, &b.module)), None, "module bytes differ".into());
    }
    if a.input != b.input {
        push("input", Some(first_difference(&a.input, &b.input)), None, "input differs".into());
    }
    for i in 0..a.network.len().max(b.network.len()) {
        let n = Some(i as u32);
        match (a.network.get(i), b.network.get(i)) {
            (Some(x), Some(y)) => {
                if x.protocol != y.protocol || x.authority != y.authority {
                    push("network", None, n, format!("target {:?} {} -> {:?} {}", x.protocol, x.authority, y.protocol, y.authority));
                }
                if x.request != y.request {
                    push("network", Some(first_difference(&x.request, &y.request)), n, "request bytes differ".into());
                }
                if x.fault != y.fault {
                    push("network", None, n, format!("fault {:?} -> {:?}", x.fault, y.fault));
                }
                if x.response != y.response {
                    push("network", Some(first_difference(&x.response, &y.response)), n,
                        format!("response `{}` -> `{}`", first_line(&x.response), first_line(&y.response)));
                }
                if x.latency_ms != y.latency_ms {
                    push("network", None, n, format!("latency {}ms -> {}ms", x.latency_ms, y.latency_ms));
                }
            }
            (Some(_), None) => push("network", None, n, "exchange only in left".into()),
            (None, Some(_)) => push("network", None, n, "exchange only in right".into()),
            (None, None) => {}
        }
    }
    let (fa, fb) = (&a.final_state, &b.final_state);
    if fa.outcome != fb.outcome {
        push("outcome", None, None, format!("{} -> {}", fa.outcome, fb.outcome));
    }
    if let Some((x, _)) = fa.checkpoints.iter().zip(&fb.checkpoints).find(|(x, y)| x != y) {
        push("checkpoint", None, Some(x.exchange), "first divergent host boundary".into());
    }
    let len = fa.memory.len().max(fb.memory.len());
    let at = |m: &[u8], i: usize| m.get(i).copied();
    let (mut i, mut ranges) = (0, 0);
    while i < len && ranges < MAX_RANGES {
        if at(&fa.memory, i) == at(&fb.memory, i) {
            i += 1;
            continue;
        }
        let start = i;
        while i < len && at(&fa.memory, i) != at(&fb.memory, i) {
            i += 1;
        }
        push("memory", Some(start as u64), None, format!("{} bytes differ", i - start));
        ranges += 1;
    }
    if a.logs != b.logs {
        push("log", None, None, "guest logs differ".into());
    }
    out
}

pub fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Ver docs/schemas/diff.schema.json
pub fn to_json(items: &[DiffItem]) -> String {
    let num = |v: Option<u64>| v.map_or("null".to_string(), |n| n.to_string());
    let body: Vec<String> = items
        .iter()
        .map(|i| format!(
            "{{\"id\":{},\"kind\":{},\"offset\":{},\"exchange\":{},\"detail\":{}}}",
            json_string(&i.id), json_string(i.kind), num(i.offset),
            num(i.exchange.map(u64::from)), json_string(&i.detail)
        ))
        .collect();
    format!("{{\"schema\":\"kw.diff/1\",\"items\":[{}]}}", body.join(","))
}
