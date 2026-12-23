// SPDX-License-Identifier: Apache-2.0
//! Único código del workspace que abre sockets reales; solo se construye al grabar.
use crate::{MAX_MESSAGE, Upstream};
use kron_format::Protocol;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// TCP / HTTP/1.1 en claro, con lista de destinos permitidos.
/// Lee hasta EOF: las peticiones HTTP deben enviar `Connection: close`.
pub struct TcpUpstream {
    pub allow: Vec<String>,
}

impl Upstream for TcpUpstream {
    fn exchange(&mut self, protocol: Protocol, authority: &str, request: &[u8]) -> Result<Vec<u8>, String> {
        if protocol == Protocol::Http2 {
            return Err("live HTTP/2 is not supported; use scripted responses".into());
        }
        if !self.allow.iter().any(|a| a == authority) {
            return Err(format!("egress denied: {authority} is not in --allow-host"));
        }
        let timeout = Duration::from_secs(5);
        let io = |e: std::io::Error| e.to_string();
        let addr = authority.to_socket_addrs().map_err(io)?.next().ok_or("no address")?;
        let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(io)?;
        stream.set_read_timeout(Some(timeout)).map_err(io)?;
        stream.set_write_timeout(Some(timeout)).map_err(io)?;
        stream.write_all(request).map_err(io)?;
        let mut response = Vec::new();
        stream.take(MAX_MESSAGE as u64 + 1).read_to_end(&mut response).map_err(io)?;
        Ok(response)
    }
}
