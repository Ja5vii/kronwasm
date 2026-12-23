// SPDX-License-Identifier: Apache-2.0
//! Métricas mínimas en formato de texto Prometheus. No forman parte de el snapshot.
#![forbid(unsafe_code)]
use std::time::Duration;

#[derive(Debug, Default, Clone)]
pub struct Metrics {
    pub exchanges: u64,
    pub faults: u64,
    pub fuel_used: u64,
    pub memory_bytes: u64,
    pub wall: Duration,
}

impl Metrics {
    pub fn render(&self) -> String {
        format!(
            "kw_net_exchanges_total {}\nkw_net_faults_total {}\nkw_fuel_used {}\nkw_memory_bytes {}\nkw_wall_seconds {:.6}\n",
            self.exchanges, self.faults, self.fuel_used, self.memory_bytes, self.wall.as_secs_f64()
        )
    }
}
