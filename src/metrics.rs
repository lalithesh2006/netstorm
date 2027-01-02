use std::fmt::Write;
use std::collections::{BTreeMap, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::model::{ConnectionRecord, ConnectionState, Protocol, TelemetryEvent};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowThroughput {
    pub window_seconds: u64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub events_per_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTrafficStats {
    pub process_name: String,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub connections: u64,
    pub failed_connections: u64,
    pub retransmissions: u64,
    pub avg_rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CollectorHealth {
    pub events_processed: u64,
    pub events_dropped: u64,
    pub buffer_capacity: usize,
    pub buffer_high_watermark: usize,
    pub avg_processing_us: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSummary {
    pub active_processes: usize,
    pub observed_endpoints: usize,
    pub tcp_connections: u64,
    pub udp_flows: u64,
    pub dns_events: u64,
    pub span_events: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_retransmissions: u64,
    pub avg_tcp_rtt_ms: Option<f64>,
    pub tcp_states: BTreeMap<String, u64>,
    pub windows: Vec<WindowThroughput>,
    pub top_contributors: Vec<ProcessTrafficStats>,
    pub collector_health: CollectorHealth,
}

struct SamplePoint {
    ts_ms: u64,
    rx: u64,
    tx: u64,
}

pub struct MetricsEngine {
    samples: VecDeque<SamplePoint>,
    max_window_ms: u64,
    latest_ts_ms: u64,
    tcp_connections: u64,
    udp_flows: u64,
    dns_events: u64,
    span_events: u64,
    total_rx_bytes: u64,
    total_tx_bytes: u64,
    total_retransmissions: u64,
    rtt_sum: f64,
    rtt_count: u64,
    tcp_states: BTreeMap<String, u64>,
    endpoints: HashMap<String, u64>,
    processes: HashMap<String, ProcessTrafficStats>,
    proc_rtt_counts: HashMap<String, u64>,
}

impl Default for MetricsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsEngine {
    pub fn new() -> Self {
        Self {
            samples: VecDeque::new(),
            max_window_ms: 300_000,
            latest_ts_ms: 0,
            tcp_connections: 0,
            udp_flows: 0,
            dns_events: 0,
            span_events: 0,
            total_rx_bytes: 0,
            total_tx_bytes: 0,
            total_retransmissions: 0,
            rtt_sum: 0.0,
            rtt_count: 0,
            tcp_states: BTreeMap::new(),
            endpoints: HashMap::new(),
            processes: HashMap::new(),
            proc_rtt_counts: HashMap::new(),
        }
    }

    pub fn ingest(&mut self, ev: &TelemetryEvent) {
        let ts = ev.timestamp_ms();
        self.latest_ts_ms = self.latest_ts_ms.max(ts);

        match ev {
            TelemetryEvent::Connection(c) => self.ingest_conn(c),
            TelemetryEvent::Dns(_) => {
                self.dns_events += 1;
                self.push_sample(ts, 64, 64);
            }
            TelemetryEvent::Span(_) => {
                self.span_events += 1;
                self.push_sample(ts, 256, 256);
            }
        }
    }

    fn push_sample(&mut self, ts_ms: u64, rx: u64, tx: u64) {
        self.samples.push_back(SamplePoint { ts_ms, rx, tx });
        let cutoff = self.latest_ts_ms.saturating_sub(self.max_window_ms);
        while self.samples.front().is_some_and(|s| s.ts_ms < cutoff) {
            self.samples.pop_front();
        }
    }

    fn ingest_conn(&mut self, c: &ConnectionRecord) {
        match c.protocol {
            Protocol::Tcp => self.tcp_connections += 1,
            Protocol::Udp => self.udp_flows += 1,
            Protocol::Dns => self.dns_events += 1,
            Protocol::Http => self.span_events += 1,
        }

        self.total_rx_bytes += c.bytes_rx;
        self.total_tx_bytes += c.bytes_tx;
        self.total_retransmissions += c.retransmissions;
        self.push_sample(c.timestamp_ms, c.bytes_rx, c.bytes_tx);

        *self.tcp_states.entry(format!("{:?}", c.state)).or_insert(0) += 1;
        *self
            .endpoints
            .entry(format!("{}:{}", c.dst_ip, c.dst_port))
            .or_insert(0) += 1;

        if let Some(rtt) = c.rtt_ms {
            self.rtt_sum += rtt;
            self.rtt_count += 1;
        }

        let entry = self
            .processes
            .entry(c.process_name.clone())
            .or_insert_with(|| ProcessTrafficStats {
                process_name: c.process_name.clone(),
                bytes_tx: 0,
                bytes_rx: 0,
                connections: 0,
                failed_connections: 0,
                retransmissions: 0,
                avg_rtt_ms: None,
            });
        entry.bytes_tx += c.bytes_tx;
        entry.bytes_rx += c.bytes_rx;
        entry.connections += 1;
        if c.state == ConnectionState::Failed {
            entry.failed_connections += 1;
        }
        entry.retransmissions += c.retransmissions;
        if let Some(rtt) = c.rtt_ms {
            let cnt = self.proc_rtt_counts.entry(c.process_name.clone()).or_insert(0);
            *cnt += 1;
            let prev = entry.avg_rtt_ms.unwrap_or(0.0);
            entry.avg_rtt_ms = Some(prev + (rtt - prev) / (*cnt as f64));
        }
    }

    pub fn window_throughput(&self, window_secs: u64) -> WindowThroughput {
        let cutoff = self.latest_ts_ms.saturating_sub(window_secs * 1000);
        let mut rx = 0u64;
        let mut tx = 0u64;
        let mut count = 0u64;
        for s in self.samples.iter().rev() {
            if s.ts_ms < cutoff {
                break;
            }
            rx += s.rx;
            tx += s.tx;
            count += 1;
        }
        let denom = window_secs.max(1) as f64;
        WindowThroughput {
            window_seconds: window_secs,
            rx_bytes_per_sec: rx as f64 / denom,
            tx_bytes_per_sec: tx as f64 / denom,
            events_per_sec: count as f64 / denom,
        }
    }

    pub fn summary(&self, health: CollectorHealth) -> TrafficSummary {
        let mut top: Vec<ProcessTrafficStats> = self.processes.values().cloned().collect();
        top.sort_by(|a, b| (b.bytes_rx + b.bytes_tx).cmp(&(a.bytes_rx + a.bytes_tx)));
        top.truncate(10);

        let avg_tcp_rtt_ms = if self.rtt_count > 0 {
            Some(self.rtt_sum / self.rtt_count as f64)
        } else {
            None
        };

        TrafficSummary {
            active_processes: self.processes.len(),
            observed_endpoints: self.endpoints.len(),
            tcp_connections: self.tcp_connections,
            udp_flows: self.udp_flows,
            dns_events: self.dns_events,
            span_events: self.span_events,
            total_rx_bytes: self.total_rx_bytes,
            total_tx_bytes: self.total_tx_bytes,
            total_retransmissions: self.total_retransmissions,
            avg_tcp_rtt_ms,
            tcp_states: self.tcp_states.clone(),
            windows: vec![
                self.window_throughput(1),
                self.window_throughput(10),
                self.window_throughput(60),
                self.window_throughput(300),
            ],
            top_contributors: top,
            collector_health: health,
        }
    }

    pub fn render_prometheus(&self, health: &CollectorHealth) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# TYPE netstorm_events_processed_total counter");
        let _ = writeln!(out, "netstorm_events_processed_total {}", health.events_processed);
        let _ = writeln!(out, "# TYPE netstorm_events_dropped_total counter");
        let _ = writeln!(out, "netstorm_events_dropped_total {}", health.events_dropped);
        let _ = writeln!(out, "# TYPE netstorm_bytes_rx_total counter");
        let _ = writeln!(out, "netstorm_bytes_rx_total {}", self.total_rx_bytes);
        let _ = writeln!(out, "# TYPE netstorm_bytes_tx_total counter");
        let _ = writeln!(out, "netstorm_bytes_tx_total {}", self.total_tx_bytes);
        let _ = writeln!(out, "# TYPE netstorm_tcp_retransmissions_total counter");
        let _ = writeln!(out, "netstorm_tcp_retransmissions_total {}", self.total_retransmissions);
        for p in self.processes.values() {
            let _ = writeln!(
                out,
                "netstorm_process_bytes_total{{process=\"{}\"}} {}",
                p.process_name.replace('"', ""),
                p.bytes_rx + p.bytes_tx
            );
        }
        out
    }
}
