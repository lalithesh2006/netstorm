use std::process::Command;

use assert_cmd::Command as AssertCommand;
use proptest::prelude::*;
use tempfile::TempDir;

use netstorm::config::NetstormConfig;
use netstorm::model::{ConnectionRecord, ConnectionState, Protocol, TelemetryEvent};
use netstorm::pipeline::EventPipeline;
use netstorm::storage::SessionBundle;
use netstorm::synthetic::generate_scenario_events;

fn netstorm_cmd() -> AssertCommand {
    AssertCommand::from_std(Command::new(env!("CARGO_BIN_EXE_netstorm")))
}

#[tokio::test]
async fn test_bounded_pipeline_accounts_for_backpressure_drops() {
    let mut cfg = NetstormConfig::default();
    cfg.limits.event_buffer_capacity = 16;

    let (producer, mut pipeline) = EventPipeline::new(&cfg);
    let events = generate_scenario_events("living-network", 7, 30).unwrap();
    let total = events.len();

    for ev in events {
        producer.try_publish(ev);
    }
    let dropped = producer.dropped_count();
    drop(producer);

    pipeline.drain_all(false).await;
    let health = pipeline.health();

    assert!(dropped > 0);
    assert_eq!(health.events_processed + health.events_dropped, total as u64);
}

#[tokio::test]
async fn test_traffic_explosion_and_dns_anomalies_trigger_alerts() {
    let cfg = NetstormConfig::default();

    let (p1, mut pipe1) = EventPipeline::new(&cfg);
    for ev in generate_scenario_events("traffic-explosion", 42, 40).unwrap() {
        p1.try_publish(ev);
    }
    drop(p1);
    pipe1.drain_all(true).await;
    let b1 = pipe1.into_bundle("burst".into(), "demo".into());
    assert!(b1.anomalies.iter().any(|a| a.rule_id == "NET-TRAFFIC-SPIKE"));
    assert!(b1.anomalies.iter().any(|a| a.rule_id == "NET-LATENCY-DEGRADATION"));

    let (p2, mut pipe2) = EventPipeline::new(&cfg);
    for ev in generate_scenario_events("dns-investigation", 42, 40).unwrap() {
        p2.try_publish(ev);
    }
    drop(p2);
    pipe2.drain_all(true).await;
    let b2 = pipe2.into_bundle("dns".into(), "demo".into());
    assert!(b2.dns.failed_queries > 0);
    assert!(b2.anomalies.iter().any(|a| a.rule_id == "NET-DNS-FAILURE"));
}

#[tokio::test]
async fn test_connection_aggregation_keeps_graph_nodes_stable() {
    let cfg = NetstormConfig::default();
    let (producer, mut pipeline) = EventPipeline::new(&cfg);

    for i in 0..50u64 {
        producer.try_publish(TelemetryEvent::Connection(ConnectionRecord {
            timestamp_ms: 1000 + i * 10,
            src_ip: "127.0.0.1".into(),
            src_port: 50000 + (i as u16),
            dst_ip: "127.0.0.1".into(),
            dst_port: 5432,
            protocol: Protocol::Tcp,
            state: ConnectionState::Established,
            pid: Some(1234),
            process_name: "api-server".into(),
            container_id: None,
            inferred_service: Some("postgres".into()),
            bytes_tx: 512,
            bytes_rx: 1024,
            packets_tx: 1,
            packets_rx: 1,
            rtt_ms: Some(4.2),
            retransmissions: 0,
            duration_secs: 1,
            observed_directly: true,
        }));
    }
    drop(producer);
    pipeline.drain_all(false).await;

    assert_eq!(pipeline.topology.node_count(), 2);
    assert_eq!(pipeline.topology.edge_count(), 1);
}

#[test]
fn test_cli_doctor_record_replay_and_diff() {
    let tmp = TempDir::new().unwrap();

    netstorm_cmd().current_dir(tmp.path()).arg("doctor").assert().success();
    netstorm_cmd().current_dir(tmp.path()).arg("init").assert().success();
    assert!(tmp.path().join("netstorm.toml").exists());

    netstorm_cmd()
        .current_dir(tmp.path())
        .args(["record", "--scenario", "living-network", "--output", "a.netstorm"])
        .assert()
        .success();

    netstorm_cmd()
        .current_dir(tmp.path())
        .args(["record", "--scenario", "hidden-dependency", "--output", "b.netstorm"])
        .assert()
        .success();

    netstorm_cmd()
        .current_dir(tmp.path())
        .args(["replay", "a.netstorm", "--html", "map.html"])
        .assert()
        .success();
    let html = std::fs::read_to_string(tmp.path().join("map.html")).unwrap();
    assert!(html.contains("NETSTORM"));
    assert!(html.contains("<canvas"));

    netstorm_cmd()
        .current_dir(tmp.path())
        .args(["diff", "a.netstorm", "b.netstorm"])
        .assert()
        .success();

    let a = SessionBundle::load(&tmp.path().join("a.netstorm")).unwrap();
    let b = SessionBundle::load(&tmp.path().join("b.netstorm")).unwrap();
    let d = a.diff(&b);
    assert!(!d.new_nodes.is_empty());
}

proptest! {
    #[test]
    fn prop_synthetic_events_always_preserve_monotonic_timestamps(seed in 1u64..500u64) {
        let events = generate_scenario_events("live-investigation", seed, 25).unwrap();
        prop_assert!(!events.is_empty());
        for pair in events.windows(2) {
            prop_assert!(pair[1].timestamp_ms() >= pair[0].timestamp_ms());
        }
    }
}
