# Contributing to NETSTORM

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Keep collectors decoupled from topology rendering, preserve bounded channels with explicit drop counters, and never claim cross-OS telemetry parity where kernel capabilities differ.
