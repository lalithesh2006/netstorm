use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
    Dns,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConnectionState {
    Established,
    Listen,
    SynSent,
    SynRecv,
    FinWait,
    TimeWait,
    CloseWait,
    Closed,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Process,
    Service,
    Container,
    Host,
    DnsResolver,
    ExternalEndpoint,
    Database,
    ApiService,
    NetworkInterface,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Tcp,
    Udp,
    Dns,
    HttpSpan,
    InferredDependency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DnsStatus {
    NoError,
    NxDomain,
    ServFail,
    Timeout,
    Refused,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub timestamp_ms: u64,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub state: ConnectionState,
    pub pid: Option<u32>,
    pub process_name: String,
    pub container_id: Option<String>,
    pub inferred_service: Option<String>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub rtt_ms: Option<f64>,
    pub retransmissions: u64,
    pub duration_secs: u64,
    pub observed_directly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsEvent {
    pub timestamp_ms: u64,
    pub pid: Option<u32>,
    pub process_name: String,
    pub resolver: String,
    pub query_name: String,
    pub record_type: String,
    pub status: DnsStatus,
    pub resolved_ips: Vec<String>,
    pub latency_ms: f64,
    pub ttl_secs: u32,
    pub encrypted_transport: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSpanEvent {
    pub timestamp_ms: u64,
    pub source_service: String,
    pub target_service: String,
    pub operation: String,
    pub latency_ms: f64,
    pub error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub addresses: Vec<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TelemetryEvent {
    Connection(ConnectionRecord),
    Dns(DnsEvent),
    Span(ServiceSpanEvent),
}

impl TelemetryEvent {
    pub fn timestamp_ms(&self) -> u64 {
        match self {
            Self::Connection(c) => c.timestamp_ms,
            Self::Dns(d) => d.timestamp_ms,
            Self::Span(s) => s.timestamp_ms,
        }
    }
}

pub fn infer_service_from_port(port: u16) -> Option<&'static str> {
    match port {
        53 => Some("dns"),
        80 => Some("http"),
        443 => Some("https"),
        3000 | 3001 => Some("web-frontend"),
        5432 => Some("postgres"),
        6379 => Some("redis"),
        8000 | 8080 => Some("api-service"),
        9090 => Some("prometheus"),
        11434 => Some("ollama"),
        27017 => Some("mongodb"),
        6333 => Some("qdrant-vector-db"),
        _ => None,
    }
}

pub fn is_loopback_or_private(ip: &str) -> bool {
    ip.starts_with("127.")
        || ip == "::1"
        || ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("172.16.")
        || ip.starts_with("fe80:")
}

pub fn classify_endpoint_kind(dst_ip: &str, dst_port: u16, inferred: Option<&str>) -> NodeKind {
    if dst_port == 53 {
        return NodeKind::DnsResolver;
    }
    match inferred {
        Some("postgres" | "redis" | "mongodb" | "qdrant-vector-db") => NodeKind::Database,
        Some("api-service" | "ollama" | "web-frontend" | "prometheus") => NodeKind::ApiService,
        _ if is_loopback_or_private(dst_ip) => NodeKind::Service,
        _ => NodeKind::ExternalEndpoint,
    }
}
