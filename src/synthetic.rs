use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

use crate::error::NetstormError;
use crate::model::{
    ConnectionRecord, ConnectionState, DnsEvent, DnsStatus, Protocol, ServiceSpanEvent,
    TelemetryEvent,
};

pub const DEMO_SCENARIOS: &[(&str, &str)] = &[
    (
        "living-network",
        "Demo 01 — Browser, API server, database, Redis, and background workers live topology",
    ),
    (
        "traffic-explosion",
        "Demo 02 — Controlled HTTP traffic burst triggering throughput spikes and connection surges",
    ),
    (
        "dns-investigation",
        "Demo 03 — Valid and failing DNS lookups (NXDOMAIN/TIMEOUT) correlated to requesting processes",
    ),
    (
        "hidden-dependency",
        "Demo 04 — Microservices + Python RAG + Vector DB enriched with OpenTelemetry service spans",
    ),
    (
        "live-investigation",
        "Demo 05 — Artificial latency, service outage, restart, and traffic surge for full replay",
    ),
];

struct ConnDraft<'a> {
    ts: u64,
    proc_name: &'a str,
    pid: u32,
    dst_ip: &'a str,
    dst_port: u16,
    service: Option<&'a str>,
    bytes_tx: u64,
    bytes_rx: u64,
    rtt_ms: f64,
    state: ConnectionState,
    retransmissions: u64,
}

fn build_conn(d: ConnDraft<'_>) -> TelemetryEvent {
    TelemetryEvent::Connection(ConnectionRecord {
        timestamp_ms: d.ts,
        src_ip: "127.0.0.1".into(),
        src_port: 40000 + (d.pid % 20000) as u16,
        dst_ip: d.dst_ip.into(),
        dst_port: d.dst_port,
        protocol: Protocol::Tcp,
        state: d.state,
        pid: Some(d.pid),
        process_name: d.proc_name.into(),
        container_id: None,
        inferred_service: d.service.map(str::to_string),
        bytes_tx: d.bytes_tx,
        bytes_rx: d.bytes_rx,
        packets_tx: (d.bytes_tx / 1400).max(1),
        packets_rx: (d.bytes_rx / 1400).max(1),
        rtt_ms: Some(d.rtt_ms),
        retransmissions: d.retransmissions,
        duration_secs: 4,
        observed_directly: true,
    })
}

pub fn generate_scenario_events(
    scenario: &str,
    seed: u64,
    count_scale: usize,
) -> anyhow::Result<Vec<TelemetryEvent>> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let base_ts = 1_767_150_000_000u64;
    let steps = count_scale.max(20);
    let mut events = Vec::new();

    match scenario {
        "living-network" => {
            for i in 0..steps {
                let ts = base_ts + (i as u64) * 250;
                events.push(build_conn(ConnDraft {
                    ts,
                    proc_name: "node-server",
                    pid: 1042,
                    dst_ip: "127.0.0.1",
                    dst_port: 27017,
                    service: Some("mongodb"),
                    bytes_tx: rng.gen_range(1200..6400),
                    bytes_rx: rng.gen_range(2400..18000),
                    rtt_ms: rng.gen_range(2.5..9.0),
                    state: ConnectionState::Established,
                    retransmissions: 0,
                }));
                events.push(build_conn(ConnDraft {
                    ts: ts + 20,
                    proc_name: "node-server",
                    pid: 1042,
                    dst_ip: "127.0.0.1",
                    dst_port: 6379,
                    service: Some("redis"),
                    bytes_tx: rng.gen_range(400..1600),
                    bytes_rx: rng.gen_range(600..2800),
                    rtt_ms: rng.gen_range(0.6..2.4),
                    state: ConnectionState::Established,
                    retransmissions: 0,
                }));
                events.push(build_conn(ConnDraft {
                    ts: ts + 40,
                    proc_name: "python-worker",
                    pid: 2091,
                    dst_ip: "127.0.0.1",
                    dst_port: 11434,
                    service: Some("ollama"),
                    bytes_tx: rng.gen_range(1800..5200),
                    bytes_rx: rng.gen_range(6000..22000),
                    rtt_ms: rng.gen_range(11.0..28.0),
                    state: ConnectionState::Established,
                    retransmissions: 0,
                }));
                events.push(build_conn(ConnDraft {
                    ts: ts + 60,
                    proc_name: "chrome",
                    pid: 3120,
                    dst_ip: "104.18.32.7",
                    dst_port: 443,
                    service: Some("https"),
                    bytes_tx: rng.gen_range(900..4200),
                    bytes_rx: rng.gen_range(8000..45000),
                    rtt_ms: rng.gen_range(14.0..38.0),
                    state: ConnectionState::Established,
                    retransmissions: 0,
                }));
                if i.is_multiple_of(4) {
                    events.push(TelemetryEvent::Dns(DnsEvent {
                        timestamp_ms: ts + 80,
                        pid: Some(3120),
                        process_name: "chrome".into(),
                        resolver: "1.1.1.1".into(),
                        query_name: "api.github.com".into(),
                        record_type: "A".into(),
                        status: DnsStatus::NoError,
                        resolved_ips: vec!["140.82.121.6".into()],
                        latency_ms: rng.gen_range(4.0..16.0),
                        ttl_secs: 60,
                        encrypted_transport: false,
                    }));
                }
            }
        }

        "traffic-explosion" => {
            for i in 0..steps {
                let ts = base_ts + (i as u64) * 180;
                let in_burst = i >= steps / 2 && i < (steps * 4) / 5;
                let mult = if in_burst { 14 } else { 1 };
                let rtt = if in_burst {
                    rng.gen_range(260.0..410.0)
                } else {
                    rng.gen_range(4.0..14.0)
                };
                let retrans = if in_burst { rng.gen_range(4..9) } else { 0 };

                events.push(build_conn(ConnDraft {
                    ts,
                    proc_name: "loadgen",
                    pid: 4100,
                    dst_ip: "127.0.0.1",
                    dst_port: 8080,
                    service: Some("api-service"),
                    bytes_tx: rng.gen_range(2000..4000) * mult,
                    bytes_rx: rng.gen_range(5000..9000) * mult,
                    rtt_ms: rtt,
                    state: ConnectionState::Established,
                    retransmissions: retrans,
                }));
                if in_burst {
                    events.push(build_conn(ConnDraft {
                        ts: ts + 40,
                        proc_name: "api-service",
                        pid: 4102,
                        dst_ip: "127.0.0.1",
                        dst_port: 5432,
                        service: Some("postgres"),
                        bytes_tx: rng.gen_range(8000..18000),
                        bytes_rx: rng.gen_range(25000..70000),
                        rtt_ms: rng.gen_range(180.0..320.0),
                        state: ConnectionState::Established,
                        retransmissions: retrans,
                    }));
                }
            }
        }

        "dns-investigation" => {
            let valid_domains = ["registry.npmjs.org", "crates.io", "api.openai.com"];
            let broken_domains = ["db-primary.internal.invalid", "metrics-sink.local.fail"];
            for i in 0..steps {
                let ts = base_ts + (i as u64) * 200;
                let good = valid_domains[i % valid_domains.len()];
                events.push(TelemetryEvent::Dns(DnsEvent {
                    timestamp_ms: ts,
                    pid: Some(5010),
                    process_name: "cargo".into(),
                    resolver: "8.8.8.8".into(),
                    query_name: good.into(),
                    record_type: "A".into(),
                    status: DnsStatus::NoError,
                    resolved_ips: vec!["151.101.1.69".into()],
                    latency_ms: rng.gen_range(6.0..22.0),
                    ttl_secs: 120,
                    encrypted_transport: false,
                }));

                if i.is_multiple_of(3) {
                    let bad = broken_domains[i % broken_domains.len()];
                    let status = if i.is_multiple_of(6) {
                        DnsStatus::Timeout
                    } else {
                        DnsStatus::NxDomain
                    };
                    events.push(TelemetryEvent::Dns(DnsEvent {
                        timestamp_ms: ts + 50,
                        pid: Some(5022),
                        process_name: "worker-sync".into(),
                        resolver: "127.0.0.53".into(),
                        query_name: bad.into(),
                        record_type: "AAAA".into(),
                        status,
                        resolved_ips: Vec::new(),
                        latency_ms: if status == DnsStatus::Timeout {
                            2000.0
                        } else {
                            18.0
                        },
                        ttl_secs: 0,
                        encrypted_transport: false,
                    }));
                }
            }
        }

        "hidden-dependency" => {
            for i in 0..steps {
                let ts = base_ts + (i as u64) * 220;
                events.push(TelemetryEvent::Span(ServiceSpanEvent {
                    timestamp_ms: ts,
                    source_service: "api-gateway".into(),
                    target_service: "auth-service".into(),
                    operation: "POST /verify-token".into(),
                    latency_ms: rng.gen_range(4.0..15.0),
                    error: false,
                }));
                events.push(TelemetryEvent::Span(ServiceSpanEvent {
                    timestamp_ms: ts + 25,
                    source_service: "api-gateway".into(),
                    target_service: "python-rag-service".into(),
                    operation: "POST /retrieve".into(),
                    latency_ms: rng.gen_range(28.0..85.0),
                    error: false,
                }));
                events.push(TelemetryEvent::Span(ServiceSpanEvent {
                    timestamp_ms: ts + 45,
                    source_service: "python-rag-service".into(),
                    target_service: "qdrant-vector-db".into(),
                    operation: "SEARCH /collections/docs".into(),
                    latency_ms: rng.gen_range(12.0..42.0),
                    error: false,
                }));
                events.push(TelemetryEvent::Span(ServiceSpanEvent {
                    timestamp_ms: ts + 70,
                    source_service: "python-rag-service".into(),
                    target_service: "ollama-llm".into(),
                    operation: "POST /api/generate".into(),
                    latency_ms: rng.gen_range(95.0..280.0),
                    error: false,
                }));
                events.push(build_conn(ConnDraft {
                    ts: ts + 90,
                    proc_name: "api-gateway",
                    pid: 6100,
                    dst_ip: "127.0.0.1",
                    dst_port: 6379,
                    service: Some("redis"),
                    bytes_tx: 1200,
                    bytes_rx: 2400,
                    rtt_ms: 1.2,
                    state: ConnectionState::Established,
                    retransmissions: 0,
                }));
                events.push(build_conn(ConnDraft {
                    ts: ts + 110,
                    proc_name: "api-gateway",
                    pid: 6100,
                    dst_ip: "127.0.0.1",
                    dst_port: 27017,
                    service: Some("mongodb"),
                    bytes_tx: 3200,
                    bytes_rx: 9600,
                    rtt_ms: 4.5,
                    state: ConnectionState::Established,
                    retransmissions: 0,
                }));
            }
        }

        "live-investigation" => {
            for i in 0..steps {
                let ts = base_ts + (i as u64) * 200;
                let phase = (i * 4) / steps;
                let (state, rtt, bytes, retrans) = match phase {
                    0 => (ConnectionState::Established, rng.gen_range(6.0..15.0), 3200, 0),
                    1 => (ConnectionState::Established, rng.gen_range(290.0..440.0), 5400, 6),
                    2 => (ConnectionState::Failed, 0.0, 0, 8),
                    _ => (ConnectionState::Established, rng.gen_range(12.0..28.0), 28000, 1),
                };

                events.push(build_conn(ConnDraft {
                    ts,
                    proc_name: "backend-api",
                    pid: 7001,
                    dst_ip: "127.0.0.1",
                    dst_port: 5432,
                    service: Some("postgres"),
                    bytes_tx: bytes,
                    bytes_rx: bytes * 2,
                    rtt_ms: rtt,
                    state,
                    retransmissions: retrans,
                }));
                events.push(build_conn(ConnDraft {
                    ts: ts + 30,
                    proc_name: "backend-api",
                    pid: 7001,
                    dst_ip: "127.0.0.1",
                    dst_port: 6379,
                    service: Some("redis"),
                    bytes_tx: 1400,
                    bytes_rx: 2200,
                    rtt_ms: 1.5,
                    state: ConnectionState::Established,
                    retransmissions: 0,
                }));
                if phase == 2 {
                    events.push(TelemetryEvent::Dns(DnsEvent {
                        timestamp_ms: ts + 60,
                        pid: Some(7001),
                        process_name: "backend-api".into(),
                        resolver: "127.0.0.53".into(),
                        query_name: "postgres-failover.local".into(),
                        record_type: "A".into(),
                        status: DnsStatus::NxDomain,
                        resolved_ips: Vec::new(),
                        latency_ms: 24.0,
                        ttl_secs: 0,
                        encrypted_transport: false,
                    }));
                }
            }
        }

        other => return Err(NetstormError::UnknownScenario(other.to_string()).into()),
    }

    Ok(events)
}
