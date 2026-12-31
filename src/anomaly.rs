use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::config::AlertsConfig;
use crate::model::{ConnectionRecord, ConnectionState, DnsEvent, DnsStatus, ServiceSpanEvent, TelemetryEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AlertSeverity {
    Info,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAnomaly {
    pub rule_id: String,
    pub severity: AlertSeverity,
    pub timestamp_ms: u64,
    pub subject: String,
    pub observed: String,
    pub metric_trigger: String,
    pub explanation: String,
}

pub struct AnomalyEngine {
    cfg: AlertsConfig,
    anomalies: Vec<NetworkAnomaly>,
    proc_baseline_bytes: HashMap<String, (f64, u64)>,
    proc_conn_counts: HashMap<String, u64>,
    proc_failed_counts: HashMap<String, u64>,
    dns_fail_counts: HashMap<String, u64>,
    seen_endpoints: HashSet<String>,
    emitted_keys: HashSet<String>,
}

impl AnomalyEngine {
    pub fn new(cfg: AlertsConfig) -> Self {
        Self {
            cfg,
            anomalies: Vec::new(),
            proc_baseline_bytes: HashMap::new(),
            proc_conn_counts: HashMap::new(),
            proc_failed_counts: HashMap::new(),
            dns_fail_counts: HashMap::new(),
            seen_endpoints: HashSet::new(),
            emitted_keys: HashSet::new(),
        }
    }

    pub fn evaluate(&mut self, event: &TelemetryEvent) {
        match event {
            TelemetryEvent::Connection(c) => self.eval_connection(c),
            TelemetryEvent::Dns(d) => self.eval_dns(d),
            TelemetryEvent::Span(s) => self.eval_span(s),
        }
    }

    fn emit_once(&mut self, dedup_key: String, anomaly: NetworkAnomaly) {
        if self.emitted_keys.insert(dedup_key) {
            self.anomalies.push(anomaly);
        }
    }

    fn eval_connection(&mut self, c: &ConnectionRecord) {
        let ep = format!("{}:{}", c.dst_ip, c.dst_port);
        if self.seen_endpoints.insert(ep.clone()) && self.seen_endpoints.len() <= 12 {
            self.emit_once(
                format!("new-ep:{ep}"),
                NetworkAnomaly {
                    rule_id: "NET-NEW-ENDPOINT".into(),
                    severity: AlertSeverity::Info,
                    timestamp_ms: c.timestamp_ms,
                    subject: format!("{} -> {}", c.process_name, ep),
                    observed: format!("First observed connection to endpoint {ep}"),
                    metric_trigger: "endpoint_discovery = true".into(),
                    explanation: "Endpoint was not previously observed in this session.".into(),
                },
            );
        }

        let bytes = (c.bytes_tx + c.bytes_rx) as f64;
        let (avg, count) = self
            .proc_baseline_bytes
            .entry(c.process_name.clone())
            .or_insert((bytes, 0));
        if *count >= 4 && *avg > 512.0 && bytes > (*avg * self.cfg.traffic_spike_multiplier) {
            let ratio = bytes / (*avg).max(1.0);
            self.emit_once(
                format!("spike:{}:{}", c.process_name, c.timestamp_ms / 2000),
                NetworkAnomaly {
                    rule_id: "NET-TRAFFIC-SPIKE".into(),
                    severity: AlertSeverity::Warning,
                    timestamp_ms: c.timestamp_ms,
                    subject: c.process_name.clone(),
                    observed: format!("Sudden traffic burst of {bytes:.0} bytes"),
                    metric_trigger: format!(
                        "bytes ({bytes:.0}) > {:.1}x baseline ({:.0})",
                        self.cfg.traffic_spike_multiplier, *avg
                    ),
                    explanation: format!(
                        "Observed transfer is {ratio:.1}x higher than the process rolling baseline."
                    ),
                },
            );
        }
        *count += 1;
        *avg += (bytes - *avg) / (*count as f64);

        let conns = self
            .proc_conn_counts
            .entry(c.process_name.clone())
            .or_insert(0);
        *conns += 1;
        let surge_limit = (self.cfg.connection_surge_multiplier * 12.0) as u64;
        if *conns == surge_limit {
            self.emit_once(
                format!("surge:{}", c.process_name),
                NetworkAnomaly {
                    rule_id: "NET-CONN-SURGE".into(),
                    severity: AlertSeverity::Warning,
                    timestamp_ms: c.timestamp_ms,
                    subject: c.process_name.clone(),
                    observed: format!("Connection count reached {conns} in session"),
                    metric_trigger: format!("connections ({conns}) >= surge threshold ({surge_limit})"),
                    explanation: "Process opened significantly more connections than expected baseline.".into(),
                },
            );
        }

        if c.state == ConnectionState::Failed {
            let fails = self
                .proc_failed_counts
                .entry(c.process_name.clone())
                .or_insert(0);
            *fails += 1;
            if *fails >= 2 {
                self.emit_once(
                    format!("fail:{}:{}", c.process_name, ep),
                    NetworkAnomaly {
                        rule_id: "NET-CONN-FAILURE".into(),
                        severity: AlertSeverity::Warning,
                        timestamp_ms: c.timestamp_ms,
                        subject: format!("{} -> {}", c.process_name, ep),
                        observed: format!("Repeated connection failures ({fails} observed)"),
                        metric_trigger: format!("failed_connections = {fails}"),
                        explanation: "Target service may be unreachable, restarting, or refusing sockets.".into(),
                    },
                );
            }
        }

        if let Some(rtt) = c.rtt_ms.filter(|&r| r > self.cfg.latency_threshold_ms) {
            self.emit_once(
                format!("rtt:{}:{}", c.process_name, ep),
                NetworkAnomaly {
                    rule_id: "NET-LATENCY-DEGRADATION".into(),
                    severity: AlertSeverity::Warning,
                    timestamp_ms: c.timestamp_ms,
                    subject: format!("{} -> {}", c.process_name, ep),
                    observed: format!("Elevated TCP RTT of {rtt:.1} ms"),
                    metric_trigger: format!(
                        "rtt_ms ({rtt:.1}) > threshold ({:.1} ms)",
                        self.cfg.latency_threshold_ms
                    ),
                    explanation: "Observed round-trip latency exceeded configured threshold.".into(),
                },
            );
        }

        if c.retransmissions >= self.cfg.retransmission_threshold {
            self.emit_once(
                format!("retrans:{}:{}", c.process_name, ep),
                NetworkAnomaly {
                    rule_id: "NET-RETRANS-SPIKE".into(),
                    severity: AlertSeverity::Warning,
                    timestamp_ms: c.timestamp_ms,
                    subject: format!("{} -> {}", c.process_name, ep),
                    observed: format!("{} TCP retransmissions recorded", c.retransmissions),
                    metric_trigger: format!(
                        "retransmissions ({}) >= {}",
                        c.retransmissions, self.cfg.retransmission_threshold
                    ),
                    explanation: "Elevated retransmissions suggest packet loss or downstream congestion.".into(),
                },
            );
        }

        if c.duration_secs >= self.cfg.idle_connection_seconds
            && c.bytes_tx == 0
            && c.bytes_rx == 0
            && c.state == ConnectionState::Established
        {
            self.emit_once(
                format!("idle:{}:{}", c.process_name, ep),
                NetworkAnomaly {
                    rule_id: "NET-IDLE-CONNECTION".into(),
                    severity: AlertSeverity::Info,
                    timestamp_ms: c.timestamp_ms,
                    subject: format!("{} -> {}", c.process_name, ep),
                    observed: format!("Long-lived idle connection ({}s without bytes)", c.duration_secs),
                    metric_trigger: format!(
                        "duration ({}s) >= {}s and bytes = 0",
                        c.duration_secs, self.cfg.idle_connection_seconds
                    ),
                    explanation: "Connection remained open with zero recent traffic.".into(),
                },
            );
        }
    }

    fn eval_dns(&mut self, d: &DnsEvent) {
        if d.status == DnsStatus::NoError {
            return;
        }
        let fails = self.dns_fail_counts.entry(d.query_name.clone()).or_insert(0);
        *fails += 1;
        if *fails >= self.cfg.dns_failure_threshold {
            self.emit_once(
                format!("dns-fail:{}", d.query_name),
                NetworkAnomaly {
                    rule_id: "NET-DNS-FAILURE".into(),
                    severity: AlertSeverity::Warning,
                    timestamp_ms: d.timestamp_ms,
                    subject: format!("{} -> {}", d.process_name, d.query_name),
                    observed: format!("Repeated DNS {:?} failures ({fails}x)", d.status),
                    metric_trigger: format!(
                        "dns_failures ({fails}) >= {}",
                        self.cfg.dns_failure_threshold
                    ),
                    explanation: "Repeated lookup failures indicate misconfigured hostnames or unreachable resolvers.".into(),
                },
            );
        }
    }

    fn eval_span(&mut self, s: &ServiceSpanEvent) {
        if s.latency_ms > self.cfg.latency_threshold_ms || s.error {
            self.emit_once(
                format!("span:{}:{}:{}", s.source_service, s.target_service, s.error),
                NetworkAnomaly {
                    rule_id: "NET-SERVICE-DEGRADATION".into(),
                    severity: AlertSeverity::Warning,
                    timestamp_ms: s.timestamp_ms,
                    subject: format!("{} -> {}", s.source_service, s.target_service),
                    observed: format!(
                        "Application span `{}` took {:.1} ms (error={})",
                        s.operation, s.latency_ms, s.error
                    ),
                    metric_trigger: format!("span_latency_ms = {:.1}", s.latency_ms),
                    explanation: "OpenTelemetry span indicates application-level delay or failure.".into(),
                },
            );
        }
    }

    pub fn anomalies(&self) -> &[NetworkAnomaly] {
        &self.anomalies
    }
}
