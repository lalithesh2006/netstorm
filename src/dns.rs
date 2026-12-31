use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::model::{DnsEvent, DnsStatus};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedDnsEntry {
    pub hostname: String,
    pub ips: Vec<String>,
    pub expires_at_ms: u64,
    pub query_count: u64,
    pub failure_count: u64,
    pub last_status: DnsStatus,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsSummary {
    pub total_queries: u64,
    pub failed_queries: u64,
    pub timeout_queries: u64,
    pub encrypted_events: u64,
    pub avg_latency_ms: f64,
    pub top_domains: Vec<CachedDnsEntry>,
}

#[derive(Default)]
pub struct DnsAnalyzer {
    total_queries: u64,
    failed_queries: u64,
    timeout_queries: u64,
    encrypted_events: u64,
    latency_sum_ms: f64,
    cache: HashMap<String, CachedDnsEntry>,
}

impl DnsAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, ev: &DnsEvent) {
        self.total_queries += 1;
        self.latency_sum_ms += ev.latency_ms;
        if ev.status != DnsStatus::NoError {
            self.failed_queries += 1;
        }
        if ev.status == DnsStatus::Timeout {
            self.timeout_queries += 1;
        }
        if ev.encrypted_transport {
            self.encrypted_events += 1;
        }

        let expires = ev.timestamp_ms.saturating_add(u64::from(ev.ttl_secs) * 1000);
        let entry = self
            .cache
            .entry(ev.query_name.clone())
            .or_insert_with(|| CachedDnsEntry {
                hostname: ev.query_name.clone(),
                ips: ev.resolved_ips.clone(),
                expires_at_ms: expires,
                query_count: 0,
                failure_count: 0,
                last_status: ev.status,
                avg_latency_ms: ev.latency_ms,
            });

        entry.query_count += 1;
        if ev.status != DnsStatus::NoError {
            entry.failure_count += 1;
        } else if !ev.resolved_ips.is_empty() {
            entry.ips = ev.resolved_ips.clone();
            entry.expires_at_ms = expires;
        }
        entry.last_status = ev.status;
        entry.avg_latency_ms = entry.avg_latency_ms * 0.7 + ev.latency_ms * 0.3;
    }

    pub fn failure_count_for(&self, domain: &str) -> u64 {
        self.cache.get(domain).map_or(0, |e| e.failure_count)
    }

    pub fn summary(&self) -> DnsSummary {
        let mut domains: Vec<CachedDnsEntry> = self.cache.values().cloned().collect();
        domains.sort_by(|a, b| {
            b.failure_count
                .cmp(&a.failure_count)
                .then_with(|| b.query_count.cmp(&a.query_count))
        });
        domains.truncate(20);

        let avg_latency_ms = if self.total_queries > 0 {
            self.latency_sum_ms / self.total_queries as f64
        } else {
            0.0
        };

        DnsSummary {
            total_queries: self.total_queries,
            failed_queries: self.failed_queries,
            timeout_queries: self.timeout_queries,
            encrypted_events: self.encrypted_events,
            avg_latency_ms,
            top_domains: domains,
        }
    }
}
