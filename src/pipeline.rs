use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;

use crate::anomaly::AnomalyEngine;
use crate::config::NetstormConfig;
use crate::dns::DnsAnalyzer;
use crate::metrics::{CollectorHealth, MetricsEngine};
use crate::model::TelemetryEvent;
use crate::storage::SessionBundle;
use crate::topology::TopologyGraph;

pub struct PipelineProducer {
    tx: mpsc::Sender<TelemetryEvent>,
    capacity: usize,
    dropped: Arc<AtomicU64>,
    high_watermark: Arc<AtomicUsize>,
}

impl PipelineProducer {
    pub fn try_publish(&self, event: TelemetryEvent) -> bool {
        let queued = self.capacity.saturating_sub(self.tx.capacity());
        self.high_watermark.fetch_max(queued, Ordering::Relaxed);
        match self.tx.try_send(event) {
            Ok(()) => true,
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

pub struct EventPipeline {
    rx: mpsc::Receiver<TelemetryEvent>,
    capacity: usize,
    dropped: Arc<AtomicU64>,
    high_watermark: Arc<AtomicUsize>,
    pub topology: TopologyGraph,
    pub dns: DnsAnalyzer,
    pub metrics: MetricsEngine,
    pub anomalies: AnomalyEngine,
    pub timeline: Vec<TelemetryEvent>,
    processed: u64,
    processing_us_total: f64,
}

impl EventPipeline {
    pub fn new(config: &NetstormConfig) -> (PipelineProducer, Self) {
        let capacity = config.limits.event_buffer_capacity.max(16);
        let (tx, rx) = mpsc::channel(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let high_watermark = Arc::new(AtomicUsize::new(0));

        let producer = PipelineProducer {
            tx,
            capacity,
            dropped: Arc::clone(&dropped),
            high_watermark: Arc::clone(&high_watermark),
        };

        let pipeline = Self {
            rx,
            capacity,
            dropped,
            high_watermark,
            topology: TopologyGraph::new(),
            dns: DnsAnalyzer::new(),
            metrics: MetricsEngine::new(),
            anomalies: AnomalyEngine::new(config.alerts.clone()),
            timeline: Vec::new(),
            processed: 0,
            processing_us_total: 0.0,
        };

        (producer, pipeline)
    }

    pub async fn drain_all(&mut self, keep_timeline: bool) {
        while let Some(ev) = self.rx.recv().await {
            let start = Instant::now();
            self.topology.ingest(&ev);
            if let TelemetryEvent::Dns(ref d) = ev {
                self.dns.record(d);
            }
            self.metrics.ingest(&ev);
            self.anomalies.evaluate(&ev);
            if keep_timeline && self.timeline.len() < 10_000 {
                self.timeline.push(ev);
            }
            self.processed += 1;
            self.processing_us_total += start.elapsed().as_secs_f64() * 1_000_000.0;
        }
    }

    pub fn health(&self) -> CollectorHealth {
        let avg_processing_us = if self.processed > 0 {
            self.processing_us_total / self.processed as f64
        } else {
            0.0
        };
        CollectorHealth {
            events_processed: self.processed,
            events_dropped: self.dropped.load(Ordering::Relaxed),
            buffer_capacity: self.capacity,
            buffer_high_watermark: self.high_watermark.load(Ordering::Relaxed),
            avg_processing_us,
        }
    }

    pub fn into_bundle(self, session_name: String, collection_mode: String) -> SessionBundle {
        let health = self.health();
        let traffic = self.metrics.summary(health);
        let topology = self.topology.snapshot();
        let dns = self.dns.summary();
        let anomalies = self.anomalies.anomalies().to_vec();

        SessionBundle {
            schema_version: "1.0".into(),
            tool_version: env!("CARGO_PKG_VERSION").into(),
            session_name,
            collection_mode,
            topology,
            traffic,
            dns,
            anomalies,
            timeline: self.timeline,
        }
    }
}
