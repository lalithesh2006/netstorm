use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::error::NetstormError;

pub const DEFAULT_CONFIG_FILE: &str = "netstorm.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetstormConfig {
    pub application: ApplicationConfig,
    #[serde(default)]
    pub collector: CollectorConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub visualization: VisualizationConfig,
    #[serde(default)]
    pub alerts: AlertsConfig,
    #[serde(default)]
    pub storage: StorageConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationConfig {
    pub name: String,
    #[serde(default = "default_mode")]
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorConfig {
    #[serde(default = "default_true")]
    pub ebpf_enabled: bool,
    #[serde(default = "default_true")]
    pub process_discovery: bool,
    #[serde(default = "default_true")]
    pub dns_observation: bool,
    #[serde(default)]
    pub capture_payloads: bool,
    #[serde(default)]
    pub interface: Option<String>,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            ebpf_enabled: true,
            process_discovery: true,
            dns_observation: true,
            capture_payloads: false,
            interface: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsConfig {
    #[serde(default = "default_max_eps")]
    pub max_events_per_second: usize,
    #[serde(default = "default_buffer_cap")]
    pub event_buffer_capacity: usize,
    #[serde(default = "default_retention_mins")]
    pub history_retention_minutes: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_events_per_second: default_max_eps(),
            event_buffer_capacity: default_buffer_cap(),
            history_retention_minutes: default_retention_mins(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualizationConfig {
    #[serde(default = "default_true")]
    pub show_processes: bool,
    #[serde(default = "default_true")]
    pub show_external_endpoints: bool,
    #[serde(default = "default_true")]
    pub show_dns_edges: bool,
    #[serde(default)]
    pub show_idle_connections: bool,
}

impl Default for VisualizationConfig {
    fn default() -> Self {
        Self {
            show_processes: true,
            show_external_endpoints: true,
            show_dns_edges: true,
            show_idle_connections: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertsConfig {
    #[serde(default = "default_traffic_mult")]
    pub traffic_spike_multiplier: f64,
    #[serde(default = "default_conn_mult")]
    pub connection_surge_multiplier: f64,
    #[serde(default = "default_latency_ms")]
    pub latency_threshold_ms: f64,
    #[serde(default = "default_retrans_threshold")]
    pub retransmission_threshold: u64,
    #[serde(default = "default_idle_secs")]
    pub idle_connection_seconds: u64,
    #[serde(default = "default_dns_fail_threshold")]
    pub dns_failure_threshold: u64,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            traffic_spike_multiplier: default_traffic_mult(),
            connection_surge_multiplier: default_conn_mult(),
            latency_threshold_ms: default_latency_ms(),
            retransmission_threshold: default_retrans_threshold(),
            idle_connection_seconds: default_idle_secs(),
            dns_failure_threshold: default_dns_fail_threshold(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_storage_path")]
    pub path: String,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: default_storage_path(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_mode() -> String {
    "live".into()
}
fn default_max_eps() -> usize {
    50_000
}
fn default_buffer_cap() -> usize {
    10_000
}
fn default_retention_mins() -> u64 {
    60
}
fn default_traffic_mult() -> f64 {
    3.0
}
fn default_conn_mult() -> f64 {
    2.0
}
fn default_latency_ms() -> f64 {
    250.0
}
fn default_retrans_threshold() -> u64 {
    5
}
fn default_idle_secs() -> u64 {
    300
}
fn default_dns_fail_threshold() -> u64 {
    3
}
fn default_storage_path() -> String {
    "./session.netstorm".into()
}

impl Default for NetstormConfig {
    fn default() -> Self {
        Self {
            application: ApplicationConfig {
                name: "local-network".into(),
                mode: default_mode(),
            },
            collector: CollectorConfig::default(),
            limits: LimitsConfig::default(),
            visualization: VisualizationConfig::default(),
            alerts: AlertsConfig::default(),
            storage: StorageConfig::default(),
        }
    }
}

impl NetstormConfig {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Err(NetstormError::ConfigNotFound(path.to_path_buf()).into());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read `{}`", path.display()))?;
        let parsed: Self = toml::from_str(&raw).map_err(|e| NetstormError::InvalidConfig {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        Ok(parsed)
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self::default())
        }
    }

    pub fn write_starter(path: &Path, force: bool) -> Result<PathBuf> {
        if path.exists() && !force {
            anyhow::bail!("`{}` already exists; pass `--force` to overwrite", path.display());
        }
        let cfg = Self::default();
        let body = toml::to_string_pretty(&cfg)?;
        fs::write(path, body).with_context(|| format!("failed to write `{}`", path.display()))?;
        Ok(path.to_path_buf())
    }
}
