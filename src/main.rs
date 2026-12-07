use anyhow::Result;
use clap::Parser;
use furry_mcp::{
    config::{AppConfig, Cli},
    server::AuditServer,
};
use rmcp::{transport::stdio, ServiceExt};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    let config = AppConfig::from_cli(Cli::parse())?;
    let server = AuditServer::new(config).map_err(|error| anyhow::anyhow!(error))?;
    tracing::info!("furry-mcp started; logs are written to stderr only");

    let service = server.serve(stdio()).await.inspect_err(|error| {
        tracing::error!("MCP startup failed: {error:?}");
    })?;
    service.waiting().await?;
    Ok(())
}
