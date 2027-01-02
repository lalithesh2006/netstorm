use colored::Colorize;
use comfy_table::{presets::UTF8_FULL, Cell, Color, ContentArrangement, Table};

use crate::anomaly::AlertSeverity;
use crate::doctor::CapabilityReport;
use crate::model::{ConnectionRecord, NetworkInterfaceInfo};
use crate::storage::{SessionBundle, SessionDiff};

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn print_doctor_report(rep: &CapabilityReport) {
    println!(
        "\n{} v{}",
        "NETSTORM".bright_green().bold(),
        env!("CARGO_PKG_VERSION")
    );
    println!("{}", "System Telemetry Capability Inspection".dimmed());

    let mut tbl = Table::new();
    tbl.load_preset(UTF8_FULL);
    tbl.set_content_arrangement(ContentArrangement::Dynamic);
    tbl.set_header(["Capability", "Status"]);
    tbl.add_row(["Operating System", &format!("{} ({})", rep.os, rep.arch)]);
    tbl.add_row(["Kernel / Runtime", &rep.kernel_release]);
    tbl.add_row([
        "Linux eBPF Host",
        if rep.ebpf_supported_os { "YES" } else { "NO (Non-Linux)" },
    ]);
    tbl.add_row([
        "Kernel BTF (/sys/kernel/btf/vmlinux)",
        if rep.btf_available { "AVAILABLE" } else { "NOT DETECTED" },
    ]);
    tbl.add_row([
        "CAP_BPF / Elevated Privileges",
        if rep.privileged_or_cap_bpf { "GRANTED" } else { "UNPRIVILEGED" },
    ]);
    tbl.add_row(["Recommended Mode", &rep.recommended_mode]);

    println!("\n{tbl}");
    if !rep.notes.is_empty() {
        println!("\n{}", "Platform Boundaries:".cyan().bold());
        for note in &rep.notes {
            println!("  - {note}");
        }
    }
}

pub fn print_interfaces_table(ifaces: &[NetworkInterfaceInfo]) {
    let mut tbl = Table::new();
    tbl.load_preset(UTF8_FULL);
    tbl.set_content_arrangement(ContentArrangement::Dynamic);
    tbl.set_header(["Interface", "Addresses", "RX", "TX", "State"]);
    for iface in ifaces {
        let addrs = if iface.addresses.is_empty() {
            "-".into()
        } else {
            iface.addresses.join(", ")
        };
        tbl.add_row([
            Cell::new(&iface.name),
            Cell::new(addrs),
            Cell::new(format_bytes(iface.rx_bytes)),
            Cell::new(format_bytes(iface.tx_bytes)),
            if iface.up {
                Cell::new("UP").fg(Color::Green)
            } else {
                Cell::new("DOWN").fg(Color::Red)
            },
        ]);
    }
    println!("\n{tbl}");
}

pub fn print_connections_table(conns: &[ConnectionRecord], limit: usize) {
    let mut tbl = Table::new();
    tbl.load_preset(UTF8_FULL);
    tbl.set_content_arrangement(ContentArrangement::Dynamic);
    tbl.set_header(["Proto", "Process (PID)", "Local", "Remote", "State", "Inferred"]);
    for c in conns.iter().take(limit) {
        let proc_col = c
            .pid
            .map_or_else(|| c.process_name.clone(), |p| format!("{} ({p})", c.process_name));
        let svc = c.inferred_service.as_deref().unwrap_or("-");
        tbl.add_row([
            Cell::new(format!("{:?}", c.protocol)),
            Cell::new(proc_col),
            Cell::new(format!("{}:{}", c.src_ip, c.src_port)),
            Cell::new(format!("{}:{}", c.dst_ip, c.dst_port)),
            Cell::new(format!("{:?}", c.state)),
            Cell::new(svc),
        ]);
    }
    println!("\n{tbl}");
    if conns.len() > limit {
        println!(
            "{}",
            format!("Showing {limit} of {} observed connections.", conns.len()).dimmed()
        );
    }
}

pub fn print_session_summary(bundle: &SessionBundle) {
    println!(
        "\n{} v{}",
        "NETSTORM".bright_green().bold(),
        env!("CARGO_PKG_VERSION")
    );
    println!("{}", "LIVE NETWORK OBSERVABILITY".dimmed());
    println!(
        "\nSESSION: {}  |  COLLECTION MODE: {}",
        bundle.session_name.bold(),
        bundle.collection_mode.cyan()
    );

    let t = &bundle.traffic;
    let mut overview = Table::new();
    overview.load_preset(UTF8_FULL);
    overview.set_content_arrangement(ContentArrangement::Dynamic);
    overview.set_header(["Network Overview", "Observed Value"]);
    overview.add_row([Cell::new("Active processes"), Cell::new(t.active_processes)]);
    overview.add_row([Cell::new("Observed endpoints"), Cell::new(t.observed_endpoints)]);
    overview.add_row([
        Cell::new("Topology nodes / edges"),
        Cell::new(format!(
            "{} / {}",
            bundle.topology.nodes.len(),
            bundle.topology.edges.len()
        )),
    ]);
    overview.add_row([Cell::new("TCP connection events"), Cell::new(t.tcp_connections)]);
    overview.add_row([Cell::new("UDP flow events"), Cell::new(t.udp_flows)]);
    overview.add_row([
        Cell::new("DNS events (failed)"),
        Cell::new(format!(
            "{} ({})",
            bundle.dns.total_queries, bundle.dns.failed_queries
        )),
    ]);
    overview.add_row([
        Cell::new("Incoming / Outgoing"),
        Cell::new(format!(
            "{} / {}",
            format_bytes(t.total_rx_bytes),
            format_bytes(t.total_tx_bytes)
        )),
    ]);
    overview.add_row([
        Cell::new("Average TCP RTT"),
        Cell::new(
            t.avg_tcp_rtt_ms
                .map_or_else(|| "N/A".into(), |v| format!("{v:.1} ms")),
        ),
    ]);
    overview.add_row([
        Cell::new("Collector Health (processed / dropped)"),
        Cell::new(format!(
            "{} / {} (avg {:.1} us)",
            t.collector_health.events_processed,
            t.collector_health.events_dropped,
            t.collector_health.avg_processing_us
        ))
        .fg(if t.collector_health.events_dropped == 0 {
            Color::Green
        } else {
            Color::Yellow
        }),
    ]);

    println!("\n{overview}");

    if !t.top_contributors.is_empty() {
        let mut contrib = Table::new();
        contrib.load_preset(UTF8_FULL);
        contrib.set_content_arrangement(ContentArrangement::Dynamic);
        contrib.set_header(["Top Contributor", "RX", "TX", "Conns", "Avg RTT"]);
        for p in t.top_contributors.iter().take(6) {
            contrib.add_row([
                Cell::new(&p.process_name),
                Cell::new(format_bytes(p.bytes_rx)),
                Cell::new(format_bytes(p.bytes_tx)),
                Cell::new(p.connections),
                Cell::new(
                    p.avg_rtt_ms
                        .map_or_else(|| "-".into(), |v| format!("{v:.1} ms")),
                ),
            ]);
        }
        println!("\n{contrib}");
    }

    if !bundle.anomalies.is_empty() {
        println!("\n{}", "Network Alerts:".yellow().bold());
        for a in bundle.anomalies.iter().take(10) {
            let tag = match a.severity {
                AlertSeverity::Warning => "[WARNING]".yellow().bold(),
                AlertSeverity::Info => "[INFO]".cyan().bold(),
            };
            println!("  {tag} {} — {} ({})", a.subject, a.observed, a.metric_trigger);
        }
    }
}

pub fn print_session_diff(diff: &SessionDiff) {
    let mut tbl = Table::new();
    tbl.load_preset(UTF8_FULL);
    tbl.set_content_arrangement(ContentArrangement::Dynamic);
    tbl.set_header(["Comparison Metric", "Delta (B - A)"]);
    tbl.add_row(["Sessions", &format!("{} -> {}", diff.session_a, diff.session_b)]);
    tbl.add_row(["Active processes", &format!("{:+}", diff.delta_processes)]);
    tbl.add_row(["Observed endpoints", &format!("{:+}", diff.delta_endpoints)]);
    tbl.add_row(["RX bytes", &format!("{:+}", diff.delta_rx_bytes)]);
    tbl.add_row(["TX bytes", &format!("{:+}", diff.delta_tx_bytes)]);
    tbl.add_row(["Anomalies", &format!("{:+}", diff.delta_anomalies)]);
    let new_nodes = if diff.new_nodes.is_empty() {
        "none".to_string()
    } else {
        diff.new_nodes.join(", ")
    };
    let removed_nodes = if diff.removed_nodes.is_empty() {
        "none".to_string()
    } else {
        diff.removed_nodes.join(", ")
    };
    tbl.add_row(["New nodes", new_nodes.as_str()]);
    tbl.add_row(["Removed nodes", removed_nodes.as_str()]);
    println!("\n{tbl}");
}

pub fn render_workbench_html(bundle: &SessionBundle) -> String {
    let json = serde_json::to_string(bundle).unwrap_or_else(|_| "{}".into());
    let safe_json = json.replace("</", "<\\/");

    let template = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>NETSTORM — Live Network Topology Workbench</title>
<style>
  :root {
    --bg: #080c0d;
    --panel: #0f1618;
    --border: #1b2c30;
    --text: #e2f1f2;
    --muted: #7f9ca3;
    --emerald: #10b981;
    --neon: #34d399;
    --cyan: #22d3ee;
    --amber: #f59e0b;
    --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 18px;
    background: radial-gradient(circle at top right, #082a2a 0%, var(--bg) 48%);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  }
  .shell { max-width: 1320px; margin: 0 auto; }
  .top {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 14px;
  }
  h1 { margin: 0; font-size: 23px; letter-spacing: 0.05em; }
  .brand { color: var(--neon); }
  .sub { font-size: 12px; color: var(--muted); margin-top: 3px; }
  .pill {
    font-size: 12px;
    color: var(--cyan);
    background: #0b2226;
    border: 1px solid #16444c;
    padding: 6px 12px;
    border-radius: 999px;
  }
  .layout {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 360px;
    gap: 14px;
  }
  @media (max-width: 980px) { .layout { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 14px;
  }
  canvas {
    width: 100%;
    height: auto;
    display: block;
    background: #050809;
    border: 1px solid #16262a;
    border-radius: 10px;
    cursor: grab;
  }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
    margin-top: 10px;
  }
  button, input[type="text"] {
    background: #112125;
    color: var(--text);
    border: 1px solid #203c42;
    padding: 6px 10px;
    border-radius: 8px;
    font-size: 12px;
  }
  button { cursor: pointer; font-weight: 600; }
  button:hover, button.active { border-color: var(--neon); color: var(--neon); }
  button.primary { background: var(--emerald); color: #04130e; border-color: var(--emerald); }
  .kpis {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
    margin-bottom: 12px;
  }
  .kpi {
    background: #091012;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px;
  }
  .kpi-l { font-size: 11px; color: var(--muted); text-transform: uppercase; }
  .kpi-v { font-size: 18px; font-weight: 800; color: var(--neon); margin-top: 2px; }
  .tabs { display: flex; gap: 6px; margin-bottom: 10px; }
  .pane {
    background: #091012;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 11px;
    font-size: 12px;
    max-height: 410px;
    overflow-y: auto;
    line-height: 1.55;
  }
  .alert-row {
    border-left: 3px solid var(--amber);
    padding: 6px 8px;
    margin-bottom: 8px;
    background: rgba(245, 158, 11, 0.08);
    border-radius: 0 6px 6px 0;
  }
  .alert-info { border-left-color: var(--cyan); background: rgba(34, 211, 238, 0.08); }
  .dns-row { padding: 6px 0; border-bottom: 1px solid #16262a; }
  .legend { display: flex; flex-wrap: wrap; gap: 10px; font-size: 11px; color: var(--muted); margin-top: 10px; }
  .dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; margin-right: 4px; }
</style>
</head>
<body>
<div class="shell">
  <div class="top">
    <div>
      <h1><span class="brand">NETSTORM</span> // LIVE NETWORK TOPOLOGY</h1>
      <div class="sub" id="subline">Every Connection Tells a Story.</div>
    </div>
    <div class="pill" id="modePill">MODE</div>
  </div>

  <div class="layout">
    <div class="card">
      <canvas id="graph" width="920" height="620"></canvas>
      <div class="toolbar">
        <button id="playBtn" class="primary">Pause Flow</button>
        <button id="layoutForce" class="active">Force Layout</button>
        <button id="layoutCircle">Circular</button>
        <button id="layoutLayered">Hierarchical</button>
        <input id="searchBox" type="text" placeholder="Filter node / service..." />
      </div>
      <div class="legend">
        <span><span class="dot" style="background:#34d399"></span>Process</span>
        <span><span class="dot" style="background:#22d3ee"></span>API / Service</span>
        <span><span class="dot" style="background:#a78bfa"></span>Database</span>
        <span><span class="dot" style="background:#fbbf24"></span>DNS Resolver</span>
        <span><span class="dot" style="background:#f87171"></span>Degraded / Error</span>
      </div>
    </div>

    <div class="card">
      <div class="kpis">
        <div class="kpi"><div class="kpi-l">Nodes / Edges</div><div class="kpi-v" id="kGraph">0</div></div>
        <div class="kpi"><div class="kpi-l">Total Traffic</div><div class="kpi-v" id="kBytes">0</div></div>
        <div class="kpi"><div class="kpi-l">Avg TCP RTT</div><div class="kpi-v" id="kRtt">--</div></div>
        <div class="kpi"><div class="kpi-l">Alerts</div><div class="kpi-v" id="kAlerts">0</div></div>
      </div>

      <div class="tabs">
        <button id="tabInspect" class="active">Inspector</button>
        <button id="tabAlerts">Alerts</button>
        <button id="tabDns">DNS</button>
      </div>
      <div class="pane" id="sidePane"></div>
    </div>
  </div>
</div>

<script id="netstorm-data" type="application/json">__NETSTORM_JSON__</script>
<script>
const BUNDLE = JSON.parse(document.getElementById("netstorm-data").textContent);
const canvas = document.getElementById("graph");
const ctx = canvas.getContext("2d");

function fmtBytes(b) {
  if (b >= 1048576) return (b / 1048576).toFixed(2) + " MB";
  if (b >= 1024) return (b / 1024).toFixed(1) + " KB";
  return b + " B";
}

document.getElementById("subline").textContent =
  `${BUNDLE.session_name} • ${BUNDLE.traffic.collector_health.events_processed} events processed (${BUNDLE.traffic.collector_health.events_dropped} dropped)`;
document.getElementById("modePill").textContent = BUNDLE.collection_mode;
document.getElementById("kGraph").textContent = `${BUNDLE.topology.nodes.length} / ${BUNDLE.topology.edges.length}`;
document.getElementById("kBytes").textContent = fmtBytes(BUNDLE.traffic.total_rx_bytes + BUNDLE.traffic.total_tx_bytes);
document.getElementById("kRtt").textContent =
  BUNDLE.traffic.avg_tcp_rtt_ms != null ? BUNDLE.traffic.avg_tcp_rtt_ms.toFixed(1) + " ms" : "N/A";
document.getElementById("kAlerts").textContent = BUNDLE.anomalies.length;

const nodes = BUNDLE.topology.nodes.map((n, i) => ({
  ...n,
  x: 160 + ((i * 137) % (canvas.width - 320)),
  y: 110 + ((i * 97) % (canvas.height - 220)),
  vx: 0,
  vy: 0
}));
const nodeById = new Map(nodes.map(n => [n.id, n]));
const edges = BUNDLE.topology.edges.filter(e => nodeById.has(e.source_id) && nodeById.has(e.target_id));

let layoutMode = "force";
let animate = true;
let filterText = "";
let selectedNode = null;
let draggingNode = null;
let activeTab = "inspect";
let phase = 0;

function applyCircleLayout() {
  const cx = canvas.width / 2, cy = canvas.height / 2;
  const r = Math.min(cx, cy) * 0.72;
  nodes.forEach((n, i) => {
    const a = (i / Math.max(1, nodes.length)) * Math.PI * 2;
    n.x = cx + Math.cos(a) * r;
    n.y = cy + Math.sin(a) * r;
  });
}

function applyLayeredLayout() {
  const cols = { process: 0.18, api_service: 0.45, service: 0.48, database: 0.80, dns_resolver: 0.80, external_endpoint: 0.84 };
  const buckets = {};
  nodes.forEach(n => {
    const k = cols[n.kind] || 0.5;
    buckets[k] = buckets[k] || [];
    buckets[k].push(n);
  });
  Object.entries(buckets).forEach(([xf, arr]) => {
    arr.forEach((n, i) => {
      n.x = parseFloat(xf) * canvas.width;
      n.y = ((i + 1) / (arr.length + 1)) * canvas.height;
    });
  });
}

function stepForce() {
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const a = nodes[i], b = nodes[j];
      let dx = a.x - b.x, dy = a.y - b.y;
      const d2 = dx * dx + dy * dy + 1;
      const f = 3600 / d2;
      const d = Math.sqrt(d2);
      dx /= d; dy /= d;
      a.vx += dx * f; a.vy += dy * f;
      b.vx -= dx * f; b.vy -= dy * f;
    }
  }
  for (const e of edges) {
    const a = nodeById.get(e.source_id), b = nodeById.get(e.target_id);
    const dx = b.x - a.x, dy = b.y - a.y;
    const d = Math.hypot(dx, dy) || 1;
    const pull = (d - 180) * 0.012;
    a.vx += (dx / d) * pull; a.vy += (dy / d) * pull;
    b.vx -= (dx / d) * pull; b.vy -= (dy / d) * pull;
  }
  for (const n of nodes) {
    if (n === draggingNode) continue;
    n.vx += (canvas.width / 2 - n.x) * 0.002;
    n.vy += (canvas.height / 2 - n.y) * 0.002;
    n.vx *= 0.84; n.vy *= 0.84;
    n.x = Math.max(45, Math.min(canvas.width - 45, n.x + n.vx));
    n.y = Math.max(45, Math.min(canvas.height - 45, n.y + n.vy));
  }
}

function nodeColor(n) {
  if (!n.healthy) return "#f87171";
  if (n.kind === "process") return "#34d399";
  if (n.kind === "database") return "#a78bfa";
  if (n.kind === "dns_resolver") return "#fbbf24";
  if (n.kind === "api_service" || n.kind === "service") return "#22d3ee";
  return "#94a3b8";
}

function renderSidePane() {
  const pane = document.getElementById("sidePane");
  if (activeTab === "alerts") {
    if (BUNDLE.anomalies.length === 0) {
      pane.innerHTML = "<div style='color:#7f9ca3'>No anomalies triggered in this session.</div>";
      return;
    }
    pane.innerHTML = BUNDLE.anomalies.map(a =>
      `<div class="alert-row ${a.severity === 'INFO' ? 'alert-info' : ''}">` +
      `<strong>[${a.severity}] ${a.rule_id}</strong><br/>` +
      `<span>${a.subject}</span><br/>` +
      `<span style="color:#cbd5e1">${a.observed}</span><br/>` +
      `<small style="color:#7f9ca3">${a.explanation}</small></div>`
    ).join("");
    return;
  }
  if (activeTab === "dns") {
    const doms = BUNDLE.dns.top_domains || [];
    if (doms.length === 0) {
      pane.innerHTML = "<div style='color:#7f9ca3'>No plain DNS queries observed in this session.</div>";
      return;
    }
    pane.innerHTML = doms.map(d =>
      `<div class="dns-row"><strong>${d.hostname}</strong> (${d.last_status})<br/>` +
      `Queries: ${d.query_count} | Failures: ${d.failure_count} | Avg: ${d.avg_latency_ms.toFixed(1)} ms<br/>` +
      `<small style="color:#7f9ca3">IPs: ${d.ips.join(", ") || "none"}</small></div>`
    ).join("");
    return;
  }
  if (!selectedNode) {
    pane.innerHTML = `<div style="color:#7f9ca3">Click any node in the live graph to inspect process identity, endpoints, bytes transferred, and connected flows.</div>` +
      `<hr style="border-color:#1b2c30;margin:12px 0;" />` +
      `<strong>Top Network Contributors</strong><br/>` +
      BUNDLE.traffic.top_contributors.slice(0, 6).map((p, i) =>
        `${i + 1}. <strong>${p.process_name}</strong> — RX ${fmtBytes(p.bytes_rx)} / TX ${fmtBytes(p.bytes_tx)}`
      ).join("<br/>");
    return;
  }
  const relEdges = edges.filter(e => e.source_id === selectedNode.id || e.target_id === selectedNode.id);
  pane.innerHTML =
    `<strong>${selectedNode.label}</strong> (${selectedNode.kind})<br/>` +
    `ID: <code>${selectedNode.id}</code><br/>` +
    `IP: ${selectedNode.ip || "-"} | PID: ${selectedNode.pid ?? "-"}<br/>` +
    `Health: <strong>${selectedNode.healthy ? "HEALTHY" : "DEGRADED"}</strong><br/>` +
    `Traffic: RX ${fmtBytes(selectedNode.total_bytes_rx)} / TX ${fmtBytes(selectedNode.total_bytes_tx)}<br/>` +
    `Errors: ${selectedNode.error_count}<hr style="border-color:#1b2c30;margin:10px 0;" />` +
    `<strong>Connected Flows (${relEdges.length})</strong><br/>` +
    relEdges.map(e =>
      `• ${e.source_id} → ${e.target_id} [${e.protocol}] ${fmtBytes(e.total_bytes)}` +
      (e.avg_latency_ms != null ? ` (${e.avg_latency_ms.toFixed(1)} ms)` : "")
    ).join("<br/>");
}

function draw() {
  if (layoutMode === "force") stepForce();
  if (animate) phase = (phase + 0.015) % 1;

  ctx.fillStyle = "#050809";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  ctx.strokeStyle = "rgba(34, 211, 238, 0.05)";
  for (let x = 0; x < canvas.width; x += 48) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, canvas.height); ctx.stroke(); }
  for (let y = 0; y < canvas.height; y += 48) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(canvas.width, y); ctx.stroke(); }

  const q = filterText.trim().toLowerCase();

  for (const e of edges) {
    const a = nodeById.get(e.source_id), b = nodeById.get(e.target_id);
    const match = !q || a.label.toLowerCase().includes(q) || b.label.toLowerCase().includes(q);
    ctx.globalAlpha = match ? 0.9 : 0.12;
    const isErr = e.error_count > 0;
    const heavy = e.total_bytes > 50000;
    ctx.strokeStyle = isErr ? "#f87171" : (e.kind === "dns" ? "#fbbf24" : (heavy ? "#22d3ee" : "#10b981"));
    ctx.lineWidth = heavy ? 2.6 : 1.4;
    ctx.beginPath();
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();

    if (animate && match) {
      const pulses = heavy ? 3 : 1;
      for (let p = 0; p < pulses; p++) {
        const t = (phase + p / pulses) % 1;
        const px = a.x + (b.x - a.x) * t;
        const py = a.y + (b.y - a.y) * t;
        ctx.beginPath();
        ctx.arc(px, py, heavy ? 3.2 : 2.4, 0, Math.PI * 2);
        ctx.fillStyle = isErr ? "#fca5a5" : "#6ee7b7";
        ctx.fill();
      }
    }
  }

  for (const n of nodes) {
    const match = !q || n.label.toLowerCase().includes(q);
    ctx.globalAlpha = match ? 1.0 : 0.18;
    const r = selectedNode && selectedNode.id === n.id ? 14 : 10;
    ctx.beginPath();
    ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
    ctx.fillStyle = nodeColor(n);
    ctx.fill();
    ctx.strokeStyle = selectedNode && selectedNode.id === n.id ? "#ffffff" : "#0b1315";
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.fillStyle = "#e2f1f2";
    ctx.font = "11px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(n.label, n.x, n.y + r + 13);
  }
  ctx.globalAlpha = 1.0;

  requestAnimationFrame(draw);
}

function hitNode(ev) {
  const rect = canvas.getBoundingClientRect();
  const x = ((ev.clientX - rect.left) / rect.width) * canvas.width;
  const y = ((ev.clientY - rect.top) / rect.height) * canvas.height;
  return nodes.find(n => Math.hypot(n.x - x, n.y - y) <= 16) || null;
}

canvas.addEventListener("mousedown", (e) => {
  const hit = hitNode(e);
  draggingNode = hit;
  selectedNode = hit;
  activeTab = "inspect";
  updateTabs();
  renderSidePane();
});
canvas.addEventListener("mousemove", (e) => {
  if (!draggingNode) return;
  const rect = canvas.getBoundingClientRect();
  draggingNode.x = ((e.clientX - rect.left) / rect.width) * canvas.width;
  draggingNode.y = ((e.clientY - rect.top) / rect.height) * canvas.height;
});
window.addEventListener("mouseup", () => { draggingNode = null; });

function setLayoutButtons(activeId) {
  ["layoutForce", "layoutCircle", "layoutLayered"].forEach(id => {
    document.getElementById(id).classList.toggle("active", id === activeId);
  });
}
function updateTabs() {
  document.getElementById("tabInspect").classList.toggle("active", activeTab === "inspect");
  document.getElementById("tabAlerts").classList.toggle("active", activeTab === "alerts");
  document.getElementById("tabDns").classList.toggle("active", activeTab === "dns");
}

document.getElementById("playBtn").onclick = (e) => { animate = !animate; e.target.textContent = animate ? "Pause Flow" : "Resume Flow"; };
document.getElementById("layoutForce").onclick = () => { layoutMode = "force"; setLayoutButtons("layoutForce"); };
document.getElementById("layoutCircle").onclick = () => { layoutMode = "circle"; applyCircleLayout(); setLayoutButtons("layoutCircle"); };
document.getElementById("layoutLayered").onclick = () => { layoutMode = "layered"; applyLayeredLayout(); setLayoutButtons("layoutLayered"); };
document.getElementById("searchBox").oninput = (e) => { filterText = e.target.value; };
document.getElementById("tabInspect").onclick = () => { activeTab = "inspect"; updateTabs(); renderSidePane(); };
document.getElementById("tabAlerts").onclick = () => { activeTab = "alerts"; updateTabs(); renderSidePane(); };
document.getElementById("tabDns").onclick = () => { activeTab = "dns"; updateTabs(); renderSidePane(); };

renderSidePane();
requestAnimationFrame(draw);
</script>
</body>
</html>
"##;

    template.replace("__NETSTORM_JSON__", &safe_json)
}
