// @scope.file yakyu_cli.main
// @hash sha256:640376d01ca908d7
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_cli.cli sha256:9861d38b7dcec17b
// @ref default yakyu_cli.commands sha256:713c98c0519cd07e
// @ref default yakyu_cli.media sha256:94b1fec2e15e3eb9
// @ref default yakyu_cli.tui sha256:6fe35e5926785ed6
// Dual-mode `yakyu` binary entrypoint wiring clap argument parsing, stderr-only verbose tracing, full-screen ratatui TUI (default), and headless JSON CLI execution.

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use clap::Parser;
use serde_json::json;
use tracing_subscriber::EnvFilter;

use yakyu_cli::cli::{Cli, Command};
use yakyu_cli::commands::run_command;
use yakyu_cli::media::sanitize_terminal_text;
use yakyu_cli::tui::run_tui;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.verbose {
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("yakyu_cli=debug,yakyu_core=debug,yakyu_xmpp=info"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .with_ansi(false)
            .try_init();
    }

    let result = match &cli.command {
        None | Some(Command::Tui) => run_tui(&cli).await,
        Some(cmd) => run_command(&cli, cmd).await,
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if cli.json {
                let payload = json!({
                    "ok": false,
                    "error": format!("{err:#}"),
                });
                let mut out = io::stdout().lock();
                let _ = serde_json::to_writer_pretty(&mut out, &payload);
                let _ = writeln!(out);
                let _ = out.flush();
            } else {
                let raw = format!("{err:#}");
                if io::stderr().is_terminal() {
                    eprintln!("Error: {}", sanitize_terminal_text(&raw, true));
                } else {
                    eprintln!("Error: {raw}");
                }
            }
            ExitCode::FAILURE
        }
    }
}
