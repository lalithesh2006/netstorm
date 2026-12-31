use std::collections::HashMap;

use petgraph::graph::{DiGraph, EdgeIndex, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};

use crate::model::{
    classify_endpoint_kind, ConnectionRecord, ConnectionState, DnsEvent, DnsStatus, EdgeKind,
    NodeKind, Protocol, ServiceSpanEvent, TelemetryEvent,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub ip: Option<String>,
    pub pid: Option<u32>,
    pub active_connections: usize,
    pub total_bytes_tx: u64,
    pub total_bytes_rx: u64,
    pub error_count: u64,
    pub healthy: bool,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub source_id: String,
    pub target_id: String,
    pub kind: EdgeKind,
    pub protocol: Protocol,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub connection_count: u64,
    pub active_connections: usize,
    pub total_bytes: u64,
    pub avg_latency_ms: Option<f64>,
    pub error_count: u64,
    pub retransmissions: u64,
    pub state: ConnectionState,
    pub observed_directly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologySnapshot {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

pub struct TopologyGraph {
    graph: DiGraph<TopologyNode, TopologyEdge>,
    node_index: HashMap<String, NodeIndex>,
    edge_index: HashMap<(String, String, EdgeKind), EdgeIndex>,
}

impl Default for TopologyGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl TopologyGraph {
    pub fn new() -> Self {
        Self {
            graph: DiGraph::new(),
            node_index: HashMap::new(),
            edge_index: HashMap::new(),
        }
    }

    fn upsert_node(
        &mut self,
        id: &str,
        label: &str,
        kind: NodeKind,
        ip: Option<String>,
        pid: Option<u32>,
        ts: u64,
    ) -> NodeIndex {
        if let Some(&idx) = self.node_index.get(id) {
            let node = &mut self.graph[idx];
            node.last_seen_ms = node.last_seen_ms.max(ts);
            if node.ip.is_none() {
                node.ip = ip;
            }
            if node.pid.is_none() {
                node.pid = pid;
            }
            return idx;
        }
        let node = TopologyNode {
            id: id.to_string(),
            label: label.to_string(),
            kind,
            ip,
            pid,
            active_connections: 0,
            total_bytes_tx: 0,
            total_bytes_rx: 0,
            error_count: 0,
            healthy: true,
            last_seen_ms: ts,
        };
        let idx = self.graph.add_node(node);
        self.node_index.insert(id.to_string(), idx);
        idx
    }

    pub fn ingest(&mut self, event: &TelemetryEvent) {
        match event {
            TelemetryEvent::Connection(c) => self.ingest_connection(c),
            TelemetryEvent::Dns(d) => self.ingest_dns(d),
            TelemetryEvent::Span(s) => self.ingest_span(s),
        }
    }

    fn ingest_connection(&mut self, c: &ConnectionRecord) {
        let src_id = format!("proc:{}", c.process_name);
        let src_idx = self.upsert_node(
            &src_id,
            &c.process_name,
            NodeKind::Process,
            Some(c.src_ip.clone()),
            c.pid,
            c.timestamp_ms,
        );

        let dst_label = c
            .inferred_service
            .as_ref()
            .map_or_else(|| format!("{}:{}", c.dst_ip, c.dst_port), |s| format!("{s} ({})", c.dst_ip));
        let dst_id = format!("ep:{}:{}", c.dst_ip, c.dst_port);
        let dst_kind = classify_endpoint_kind(&c.dst_ip, c.dst_port, c.inferred_service.as_deref());
        let dst_idx = self.upsert_node(
            &dst_id,
            &dst_label,
            dst_kind,
            Some(c.dst_ip.clone()),
            None,
            c.timestamp_ms,
        );

        let bytes_total = c.bytes_tx + c.bytes_rx;
        let is_err = c.state == ConnectionState::Failed || c.retransmissions > 0;
        let is_active = matches!(
            c.state,
            ConnectionState::Established | ConnectionState::SynSent | ConnectionState::Listen
        );

        self.graph[src_idx].total_bytes_tx += c.bytes_tx;
        self.graph[src_idx].total_bytes_rx += c.bytes_rx;
        if is_active {
            self.graph[src_idx].active_connections += 1;
            self.graph[dst_idx].active_connections += 1;
        }
        self.graph[dst_idx].total_bytes_rx += c.bytes_tx;
        self.graph[dst_idx].total_bytes_tx += c.bytes_rx;
        if is_err {
            self.graph[dst_idx].error_count += 1;
            if c.state == ConnectionState::Failed {
                self.graph[dst_idx].healthy = false;
            }
        } else if is_active {
            self.graph[dst_idx].healthy = true;
        }

        let edge_kind = match c.protocol {
            Protocol::Udp => EdgeKind::Udp,
            Protocol::Dns => EdgeKind::Dns,
            Protocol::Http => EdgeKind::HttpSpan,
            Protocol::Tcp => EdgeKind::Tcp,
        };

        let key = (src_id.clone(), dst_id.clone(), edge_kind);
        if let Some(&eidx) = self.edge_index.get(&key) {
            let e = &mut self.graph[eidx];
            e.last_seen_ms = e.last_seen_ms.max(c.timestamp_ms);
            e.connection_count += 1;
            if is_active {
                e.active_connections += 1;
            }
            e.total_bytes += bytes_total;
            e.retransmissions += c.retransmissions;
            e.state = c.state;
            if is_err {
                e.error_count += 1;
            }
            if let Some(rtt) = c.rtt_ms {
                e.avg_latency_ms = Some(e.avg_latency_ms.map_or(rtt, |prev| prev * 0.7 + rtt * 0.3));
            }
        } else {
            let edge = TopologyEdge {
                source_id: src_id,
                target_id: dst_id,
                kind: edge_kind,
                protocol: c.protocol,
                first_seen_ms: c.timestamp_ms,
                last_seen_ms: c.timestamp_ms,
                connection_count: 1,
                active_connections: usize::from(is_active),
                total_bytes: bytes_total,
                avg_latency_ms: c.rtt_ms,
                error_count: u64::from(is_err),
                retransmissions: c.retransmissions,
                state: c.state,
                observed_directly: c.observed_directly,
            };
            let eidx = self.graph.add_edge(src_idx, dst_idx, edge);
            self.edge_index.insert(key, eidx);
        }
    }

    fn ingest_dns(&mut self, d: &DnsEvent) {
        let src_id = format!("proc:{}", d.process_name);
        let src_idx = self.upsert_node(
            &src_id,
            &d.process_name,
            NodeKind::Process,
            None,
            d.pid,
            d.timestamp_ms,
        );
        let dns_id = format!("dns:{}", d.resolver);
        let dns_label = format!("DNS ({})", d.resolver);
        let dns_idx = self.upsert_node(
            &dns_id,
            &dns_label,
            NodeKind::DnsResolver,
            Some(d.resolver.clone()),
            None,
            d.timestamp_ms,
        );

        let is_err = d.status != DnsStatus::NoError;
        if is_err {
            self.graph[dns_idx].error_count += 1;
        }

        let key = (src_id.clone(), dns_id.clone(), EdgeKind::Dns);
        if let Some(&eidx) = self.edge_index.get(&key) {
            let e = &mut self.graph[eidx];
            e.last_seen_ms = e.last_seen_ms.max(d.timestamp_ms);
            e.connection_count += 1;
            if is_err {
                e.error_count += 1;
            }
            e.avg_latency_ms = Some(
                e.avg_latency_ms
                    .map_or(d.latency_ms, |prev| prev * 0.7 + d.latency_ms * 0.3),
            );
        } else {
            let edge = TopologyEdge {
                source_id: src_id,
                target_id: dns_id,
                kind: EdgeKind::Dns,
                protocol: Protocol::Dns,
                first_seen_ms: d.timestamp_ms,
                last_seen_ms: d.timestamp_ms,
                connection_count: 1,
                active_connections: 1,
                total_bytes: 128,
                avg_latency_ms: Some(d.latency_ms),
                error_count: u64::from(is_err),
                retransmissions: 0,
                state: if is_err {
                    ConnectionState::Failed
                } else {
                    ConnectionState::Established
                },
                observed_directly: !d.encrypted_transport,
            };
            let eidx = self.graph.add_edge(src_idx, dns_idx, edge);
            self.edge_index.insert(key, eidx);
        }
    }

    fn ingest_span(&mut self, s: &ServiceSpanEvent) {
        let src_id = format!("svc:{}", s.source_service);
        let dst_id = format!("svc:{}", s.target_service);
        let src_idx = self.upsert_node(
            &src_id,
            &s.source_service,
            NodeKind::ApiService,
            None,
            None,
            s.timestamp_ms,
        );
        let dst_kind = if s.target_service.contains("db")
            || s.target_service.contains("redis")
            || s.target_service.contains("mongo")
            || s.target_service.contains("postgres")
        {
            NodeKind::Database
        } else {
            NodeKind::ApiService
        };
        let dst_idx = self.upsert_node(
            &dst_id,
            &s.target_service,
            dst_kind,
            None,
            None,
            s.timestamp_ms,
        );

        if s.error {
            self.graph[dst_idx].error_count += 1;
            self.graph[dst_idx].healthy = false;
        }

        let key = (src_id.clone(), dst_id.clone(), EdgeKind::HttpSpan);
        if let Some(&eidx) = self.edge_index.get(&key) {
            let e = &mut self.graph[eidx];
            e.last_seen_ms = e.last_seen_ms.max(s.timestamp_ms);
            e.connection_count += 1;
            if s.error {
                e.error_count += 1;
            }
            e.avg_latency_ms = Some(
                e.avg_latency_ms
                    .map_or(s.latency_ms, |prev| prev * 0.7 + s.latency_ms * 0.3),
            );
        } else {
            let edge = TopologyEdge {
                source_id: src_id,
                target_id: dst_id,
                kind: EdgeKind::HttpSpan,
                protocol: Protocol::Http,
                first_seen_ms: s.timestamp_ms,
                last_seen_ms: s.timestamp_ms,
                connection_count: 1,
                active_connections: 1,
                total_bytes: 512,
                avg_latency_ms: Some(s.latency_ms),
                error_count: u64::from(s.error),
                retransmissions: 0,
                state: if s.error {
                    ConnectionState::Failed
                } else {
                    ConnectionState::Established
                },
                observed_directly: true,
            };
            let eidx = self.graph.add_edge(src_idx, dst_idx, edge);
            self.edge_index.insert(key, eidx);
        }
    }

    pub fn node_count(&self) -> usize {
        self.graph.node_count()
    }

    pub fn edge_count(&self) -> usize {
        self.graph.edge_count()
    }

    pub fn snapshot(&self) -> TopologySnapshot {
        let mut nodes: Vec<TopologyNode> = self.graph.node_weights().cloned().collect();
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        let mut edges: Vec<TopologyEdge> = self
            .graph
            .edge_references()
            .map(|e| e.weight().clone())
            .collect();
        edges.sort_by(|a, b| {
            a.source_id
                .cmp(&b.source_id)
                .then_with(|| a.target_id.cmp(&b.target_id))
        });
        TopologySnapshot { nodes, edges }
    }
}
