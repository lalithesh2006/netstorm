use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::anomaly::NetworkAnomaly;
use crate::dns::DnsSummary;
use crate::error::NetstormError;
use crate::metrics::TrafficSummary;
use crate::model::TelemetryEvent;
use crate::topology::TopologySnapshot;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionBundle {
    pub schema_version: String,
    pub tool_version: String,
    pub session_name: String,
    pub collection_mode: String,
    pub topology: TopologySnapshot,
    pub traffic: TrafficSummary,
    pub dns: DnsSummary,
    pub anomalies: Vec<NetworkAnomaly>,
    pub timeline: Vec<TelemetryEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDiff {
    pub session_a: String,
    pub session_b: String,
    pub delta_processes: i64,
    pub delta_endpoints: i64,
    pub delta_rx_bytes: i64,
    pub delta_tx_bytes: i64,
    pub delta_anomalies: i64,
    pub new_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
}

impl SessionBundle {
    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json).with_context(|| format!("failed to save `{}`", path.display()))?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Err(NetstormError::SessionNotFound(path.to_path_buf()).into());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read `{}`", path.display()))?;
        let bundle: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse session `{}`", path.display()))?;
        Ok(bundle)
    }

    pub fn diff(&self, other: &Self) -> SessionDiff {
        let a_nodes: std::collections::HashSet<&str> =
            self.topology.nodes.iter().map(|n| n.id.as_str()).collect();
        let b_nodes: std::collections::HashSet<&str> =
            other.topology.nodes.iter().map(|n| n.id.as_str()).collect();

        let mut new_nodes: Vec<String> = b_nodes
            .difference(&a_nodes)
            .copied().map(str::to_string)
            .collect();
        let mut removed_nodes: Vec<String> = a_nodes
            .difference(&b_nodes)
            .copied().map(str::to_string)
            .collect();
        new_nodes.sort();
        removed_nodes.sort();

        SessionDiff {
            session_a: self.session_name.clone(),
            session_b: other.session_name.clone(),
            delta_processes: other.traffic.active_processes as i64
                - self.traffic.active_processes as i64,
            delta_endpoints: other.traffic.observed_endpoints as i64
                - self.traffic.observed_endpoints as i64,
            delta_rx_bytes: other.traffic.total_rx_bytes as i64
                - self.traffic.total_rx_bytes as i64,
            delta_tx_bytes: other.traffic.total_tx_bytes as i64
                - self.traffic.total_tx_bytes as i64,
            delta_anomalies: other.anomalies.len() as i64 - self.anomalies.len() as i64,
            new_nodes,
            removed_nodes,
        }
    }
}
