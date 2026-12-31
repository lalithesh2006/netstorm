use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;
use tracing::debug;
use tracing_subscriber::EnvFilter;

use netstorm::collector::{discover_interfaces, discover_live_connections};
use netstorm::config::{NetstormConfig, DEFAULT_CONFIG_FILE};
use netstorm::doctor::inspect_capabilities;
use netstorm::model::TelemetryEvent;
use netstorm::pipeline::EventPipeline;
use netstorm::storage::SessionBundle;
use netstorm::synthetic::{generate_scenario_events, DEMO_SCENARIOS};
use netstorm::viewer::{
    print_connections_table, print_doctor_report, print_interfaces_table, print_session_diff,
    print_session_summary, render_workbench_html,
};

#[derive(Parser)]
#[command(
    name = "netstorm",
    version,
    about = "NETSTORM — Rust-powered real-time network observability and topology intelligence platform."
)]
struct Cli {
    #[arg(short, long, global = true, default_value = DEFAULT_CONFIG_FILE)]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ExportFormat {
    Json,
    Prometheus,
    Html,
}

#[derive(Subcommand)]
enum Commands {
    Init {
        #[arg(long)]
        force: bool,
    },
    Doctor,
    Scenarios,
    Interfaces,
    Connections {
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },
    Process {
        #[arg(long)]
        pid: u32,
    },
    Monitor {
        #[arg(short, long, default_value_t = 3)]
        samples: usize,
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
    },
    Demo {
        #[arg(long, default_value = "live-investigation")]
        scenario: String,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 40)]
        steps: usize,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
    },
    Record {
        #[arg(long, default_value = "live-investigation")]
        scenario: String,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(short, long, default_value = "session.netstorm")]
        output: PathBuf,
    },
    Replay {
        file: PathBuf,
        #[arg(long, default_value = "netstorm_workbench.html")]
        html: PathBuf,
    },
    Diff {
        session_a: PathBuf,
        session_b: PathBuf,
    },
    Export {
        #[arg(short, long, default_value = "session.netstorm")]
        input: PathBuf,
        #[arg(short, long, value_enum, default_value_t = ExportFormat::Json)]
        format: ExportFormat,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let cli = Cli::parse();
    debug!(config = %cli.config.display(), "starting netstorm");

    match cli.command {
        Commands::Init { force } => {
            let created = NetstormConfig::write_starter(&cli.config, force)?;
            println!(
                "{} Created {}",
                "NETSTORM".bright_green().bold(),
                created.display()
            );
            println!("Next steps:");
            println!("  netstorm doctor");
            println!("  netstorm demo --scenario live-investigation --html workbench.html");
        }

        Commands::Doctor => {
            let report = inspect_capabilities();
            print_doctor_report(&report);
        }

        Commands::Scenarios => {
            println!(
                "\n{} Signature Demonstrations:\n",
                "NETSTORM".bright_green().bold()
            );
            for (id, desc) in DEMO_SCENARIOS {
                println!("  {:<22} {}", id.cyan().bold(), desc);
            }
        }

        Commands::Interfaces => {
            let ifaces = discover_interfaces()?;
            print_interfaces_table(&ifaces);
        }

        Commands::Connections { pid, limit } => {
            let conns = discover_live_connections(pid)?;
            print_connections_table(&conns, limit);
        }

        Commands::Process { pid } => {
            let conns = discover_live_connections(Some(pid))?;
            print_connections_table(&conns, 100);
        }

        Commands::Monitor {
            samples,
            interval_ms,
            pid,
            output,
            html,
        } => {
            let cfg = NetstormConfig::load_or_default(&cli.config)?;
            let caps = inspect_capabilities();
            let (producer, mut pipeline) = EventPipeline::new(&cfg);

            let producer_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms.max(50)));
                for _ in 0..samples.max(1) {
                    ticker.tick().await;
                    if let Ok(conns) = discover_live_connections(pid) {
                        for c in conns {
                            producer.try_publish(TelemetryEvent::Connection(c));
                        }
                    }
                }
            });

            pipeline.drain_all(true).await;
            let _ = producer_task.await;

            let bundle = pipeline.into_bundle(cfg.application.name, caps.recommended_mode);
            print_session_summary(&bundle);

            if let Some(path) = output {
                bundle.save(&path)?;
                println!("\nSession saved      -> {}", path.display());
            }
            if let Some(html_path) = html {
                fs::write(&html_path, render_workbench_html(&bundle))
                    .with_context(|| format!("failed to write `{}`", html_path.display()))?;
                println!("Topology workbench -> {}", html_path.display());
            }
        }

        Commands::Demo {
            scenario,
            seed,
            steps,
            output,
            html,
        } => {
            let cfg = NetstormConfig::load_or_default(&cli.config)?;
            let events = generate_scenario_events(&scenario, seed, steps)?;
            let (producer, mut pipeline) = EventPipeline::new(&cfg);

            let producer_task = tokio::spawn(async move {
                for ev in events {
                    producer.try_publish(ev);
                }
            });

            pipeline.drain_all(true).await;
            let _ = producer_task.await;

            let bundle = pipeline.into_bundle(
                format!("demo:{scenario}"),
                "SYNTHETIC DEMO LAB (DETERMINISTIC)".into(),
            );
            print_session_summary(&bundle);

            if let Some(path) = output {
                bundle.save(&path)?;
                println!("\nSession saved      -> {}", path.display());
            }
            if let Some(html_path) = html {
                fs::write(&html_path, render_workbench_html(&bundle))
                    .with_context(|| format!("failed to write `{}`", html_path.display()))?;
                println!("Topology workbench -> {}", html_path.display());
            }
        }

        Commands::Record {
            scenario,
            seed,
            output,
        } => {
            let cfg = NetstormConfig::load_or_default(&cli.config)?;
            let events = generate_scenario_events(&scenario, seed, 50)?;
            let (producer, mut pipeline) = EventPipeline::new(&cfg);

            let producer_task = tokio::spawn(async move {
                for ev in events {
                    producer.try_publish(ev);
                }
            });

            pipeline.drain_all(true).await;
            let _ = producer_task.await;

            let bundle = pipeline.into_bundle(
                format!("recorded:{scenario}"),
                "RECORDED TELEMETRY SESSION".into(),
            );
            print_session_summary(&bundle);
            bundle.save(&output)?;
            println!("\nSaved session -> {}", output.display());
        }

        Commands::Replay { file, html } => {
            let bundle = SessionBundle::load(&file)?;
            print_session_summary(&bundle);
            fs::write(&html, render_workbench_html(&bundle))
                .with_context(|| format!("failed to write `{}`", html.display()))?;
            println!("\nReplay workbench -> {}", html.display());
        }

        Commands::Diff {
            session_a,
            session_b,
        } => {
            let a = SessionBundle::load(&session_a)?;
            let b = SessionBundle::load(&session_b)?;
            let diff = a.diff(&b);
            print_session_diff(&diff);
        }

        Commands::Export {
            input,
            format,
            output,
        } => {
            let bundle = SessionBundle::load(&input)?;
            let rendered = match format {
                ExportFormat::Json => serde_json::to_string_pretty(&bundle)?,
                ExportFormat::Html => render_workbench_html(&bundle),
                ExportFormat::Prometheus => {
                    let mut m = netstorm::metrics::MetricsEngine::new();
                    for ev in &bundle.timeline {
                        m.ingest(ev);
                    }
                    m.render_prometheus(&bundle.traffic.collector_health)
                }
            };

            if let Some(path) = output {
                fs::write(&path, rendered)
                    .with_context(|| format!("failed to write `{}`", path.display()))?;
                println!("Exported -> {}", path.display());
            } else {
                println!("{rendered}");
            }
        }
    }

    Ok(())
}
