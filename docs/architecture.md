# NETSTORM Architecture

```text
OS Collector / Synthetic Lab / OTel Spans
                |
                v
   Bounded Tokio Pipeline (src/pipeline.rs)
   [try_send backpressure + drop counter]
                |
    +-----------+-----------+-----------+
    |           |           |           |
    v           v           v           v
 Topology     Metrics      DNS       Anomaly
(petgraph)   (Windows)  (TTL Cache)  (Rules)
    |           |           |           |
    +-----------+-----------+-----------+
                |
                v
    Session Storage / Diff / Export
   (JSON / Prometheus / HTML5 Canvas)
```
