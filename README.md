# NETSTORM

## SEE YOUR NETWORK BREATHE.

[![CI](https://github.com/lalithesh2006/netstorm/actions/workflows/ci.yml/badge.svg)](https://github.com/lalithesh2006/netstorm/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg)](https://www.rust-lang.org/)

A Rust-powered, local-first real-time network observability and topology intelligence workbench.

> **Every Connection Tells a Story. Understand the network without guessing.**

---

## Core Engineering Pillars

- **Live Network Discovery (`src/collector.rs`):** Reads active TCP/UDP sockets, listening ports, interfaces, and process-to-socket attribution directly from OS interfaces (`/proc/net/*` + `/proc/<pid>/fd` on Linux, `netstat -ano` + `tasklist` on Windows) while distinguishing observed facts from inferred service tags.
- **Capability Diagnostics (`netstorm doctor`):** Detects Linux kernel version, BTF availability (`/sys/kernel/btf/vmlinux`), and `CAP_BPF` privileges at runtime rather than assuming universal kernel support.
- **Bounded Async Pipeline (`src/pipeline.rs`):** Backpressure-aware `tokio::sync::mpsc::channel` pipeline with explicit dropped-event accounting, buffer high-watermark telemetry, and per-event processing latency tracking.
- **Live Topology Graph (`src/topology.rs`):** `petgraph::DiGraph` modeling processes, services, databases, DNS resolvers, and external endpoints with connection aggregation so high-churn sockets never overwhelm the graph.
- **Traffic, DNS & Service Dependency Intelligence (`src/metrics.rs`, `src/dns.rs`):** Bounded time-window throughput (`1s`, `10s`, `60s`, `300s`), TTL-aware DNS failure explorer, OpenTelemetry span ingestion, and Prometheus metric export.
- **Explainable Anomaly Engine (`src/anomaly.rs`):** Rule-based detection for traffic spikes, connection surges, repeated connection failures, DNS `NXDOMAIN`/`TIMEOUT` loops, latency degradation, retransmission spikes, and long-lived idle connections.
- **Record, Replay, Diff & Interactive Workbench (`src/storage.rs`, `src/viewer.rs`):** Save `.netstorm` telemetry sessions, compare two sessions with `netstorm diff`, and launch a zero-CDN interactive HTML5 Canvas topology workbench with animated traffic pulses, Force/Circular/Hierarchical layouts, DNS explorer, and alert inspector.

---

## Quick Start

```bash
git clone https://github.com/lalithesh2006/netstorm.git
cd netstorm
cargo build --release
```

### Inspect Your Host & Live Connections
```bash
cargo run --release -- doctor
cargo run --release -- interfaces
cargo run --release -- connections
cargo run --release -- monitor --samples 3 --html live_network.html
```

### Run the 5 Signature Demonstrations
```bash
cargo run --release -- scenarios
cargo run --release -- demo --scenario living-network --html demo_living.html
cargo run --release -- demo --scenario traffic-explosion --html demo_burst.html
cargo run --release -- demo --scenario dns-investigation --html demo_dns.html
cargo run --release -- demo --scenario hidden-dependency --html demo_deps.html
cargo run --release -- demo --scenario live-investigation --html demo_incident.html
```

### Record, Replay, Diff & Export
```bash
cargo run --release -- record --scenario living-network --output before.netstorm
cargo run --release -- record --scenario live-investigation --output after.netstorm
cargo run --release -- diff before.netstorm after.netstorm
cargo run --release -- replay after.netstorm --html replay.html
cargo run --release -- export --input after.netstorm --format prometheus
```

---

## Platform & Privacy Boundaries

| Area | Implementation Boundary |
|---|---|
| Kernel Telemetry | Linux eBPF (Aya roadmap) requires kernel support, BTF, and `CAP_BPF`; verified at runtime via `netstorm doctor`. |
| User-Space Discovery | Linux `/proc/net` + `/proc/<pid>/fd`; Windows `netstat`/`tasklist` fallback. |
| Application Latency | Enriched via OpenTelemetry service spans rather than guessing HTTP semantics from raw TCP sockets. |
| Encrypted Traffic & DNS | Metadata-only by default; zero payload capture, zero TLS decryption, zero cloud uploads. |

---

## Testing

```bash
cargo test
```

## License

Licensed under the [MIT License](LICENSE).
