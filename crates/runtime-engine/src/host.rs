// SPDX-License-Identifier: Apache-2.0
//! ABI `kw_v1` (docs/ABI.md). Sin WASI: el guest solo ve estas funciones.
use kron_format::{Checkpoint, sha256};
use net_replay::{NetError, VirtualNet};
use std::ops::Range;
use wasmi::{AsContextMut, Caller, Error, Extern, Linker, StoreLimits};

const MAX_HOST_CALLS: u32 = 4096;
const MAX_LOG_BYTES: usize = 64 * 1024;

pub(crate) struct Host {
    pub limits: StoreLimits,
    pub net: VirtualNet,
    pub input: Vec<u8>,
    pub logs: Vec<Vec<u8>>,
    pub log_bytes: usize,
    pub calls: u32,
    pub fuel_limit: u64,
    pub checkpoints: Vec<Checkpoint>,
    pub fatal: Option<String>,
}

fn split<'a>(caller: &'a mut Caller<'_, Host>) -> Result<(&'a mut [u8], &'a mut Host), Error> {
    let memory = caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| Error::new("guest must export `memory`"))?;
    let (data, host) = memory.data_and_store_mut(caller.as_context_mut());
    host.calls += 1;
    if host.calls > MAX_HOST_CALLS {
        return Err(Error::new("host call limit"));
    }
    Ok((data, host))
}

fn range(ptr: i32, len: i32, size: usize) -> Result<Range<usize>, Error> {
    let start = ptr as u32 as usize;
    let end = start.checked_add(len as u32 as usize).filter(|&e| e <= size);
    end.map(|end| start..end).ok_or_else(|| Error::new("out of bounds host access"))
}

fn settle(host: &mut Host, result: Result<i32, NetError>) -> Result<i32, Error> {
    match result {
        Ok(v) => Ok(v),
        Err(NetError::Guest(code)) => Ok(code),
        Err(NetError::Fatal(why)) => {
            host.fatal = Some(why.clone());
            Err(Error::new(why))
        }
    }
}

fn e(error: impl std::fmt::Display) -> String {
    error.to_string()
}

pub(crate) fn link(linker: &mut Linker<Host>) -> Result<(), String> {
    const M: &str = "kw_v1";

    linker.func_wrap(M, "sock_open", |mut c: Caller<'_, Host>, proto: i32, ptr: i32, len: i32| -> Result<i32, Error> {
        let (mem, host) = split(&mut c)?;
        let r = range(ptr, len, mem.len())?;
        let result = host.net.open(proto, &mem[r]);
        settle(host, result)
    }).map_err(e)?;

    linker.func_wrap(M, "sock_send", |mut c: Caller<'_, Host>, fd: i32, ptr: i32, len: i32| -> Result<i32, Error> {
        let (mem, host) = split(&mut c)?;
        let r = range(ptr, len, mem.len())?;
        let result = host.net.send(fd, &mem[r]);
        settle(host, result)
    }).map_err(e)?;

    linker.func_wrap(M, "sock_recv", |mut c: Caller<'_, Host>, fd: i32, ptr: i32, cap: i32| -> Result<i32, Error> {
        let fuel_left = c.get_fuel()?;
        let (mem, host) = split(&mut c)?;
        let r = range(ptr, cap, mem.len())?;
        let before = host.net.trace.len();
        let result = host.net.recv(fd, r.len()).map(|data| {
            mem[r.start..r.start + data.len()].copy_from_slice(&data);
            data.len() as i32
        });
        if host.net.trace.len() > before {
            host.checkpoints.push(Checkpoint {
                exchange: before as u32,
                fuel_used: host.fuel_limit - fuel_left,
                memory_sha256: sha256(mem),
            });
        }
        settle(host, result)
    }).map_err(e)?;

    linker.func_wrap(M, "sock_close", |mut c: Caller<'_, Host>, fd: i32| -> Result<i32, Error> {
        let (_, host) = split(&mut c)?;
        Ok(host.net.close(fd))
    }).map_err(e)?;

    linker.func_wrap(M, "now_ms", |c: Caller<'_, Host>| -> i64 { c.data().net.clock_ms as i64 }).map_err(e)?;

    linker.func_wrap(M, "input_len", |c: Caller<'_, Host>| -> i32 { c.data().input.len() as i32 }).map_err(e)?;

    linker.func_wrap(M, "input_read", |mut c: Caller<'_, Host>, ptr: i32| -> Result<(), Error> {
        let (mem, host) = split(&mut c)?;
        let r = range(ptr, host.input.len() as i32, mem.len())?;
        mem[r].copy_from_slice(&host.input);
        Ok(())
    }).map_err(e)?;

    linker.func_wrap(M, "log", |mut c: Caller<'_, Host>, ptr: i32, len: i32| -> Result<(), Error> {
        let (mem, host) = split(&mut c)?;
        let r = range(ptr, len, mem.len())?;
        if r.len() > MAX_LOG_BYTES - host.log_bytes {
            return Err(Error::new("log limit"));
        }
        host.log_bytes += r.len();
        host.logs.push(mem[r].to_vec());
        Ok(())
    }).map_err(e)?;
    Ok(())
}
