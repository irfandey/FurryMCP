use std::{path::PathBuf, time::Duration};

use anyhow::{bail, Context, Result};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "furry-mcp",
    version,
    about = "Multichain MCP tools for authorized, evidence-driven Web3 security audits"
)]
pub struct Cli {
    /// Audit workspace root. Repeat for multiple roots. Defaults to the current directory.
    #[arg(long = "allowed-root", value_name = "PATH")]
    pub allowed_roots: Vec<PathBuf>,

    /// Default JSON-RPC endpoint. Prefer a dedicated key without wallet permissions.
    #[arg(long, env = "FURRYMCP_RPC_URL", hide_env_values = true)]
    pub rpc_url: Option<String>,

    /// Timeout for analyzer, test, and local PoC subprocesses, in seconds.
    #[arg(long, default_value_t = 120)]
    pub command_timeout_secs: u64,

    /// Maximum combined stdout/stderr bytes retained per subprocess.
    #[arg(long, default_value_t = 4 * 1024 * 1024)]
    pub max_output_bytes: usize,

    /// Maximum JSON-RPC response size in bytes.
    #[arg(long, default_value_t = 8 * 1024 * 1024)]
    pub max_rpc_response_bytes: usize,

    /// Maximum source file, document, or generated text artifact size in bytes.
    #[arg(long, default_value_t = 2 * 1024 * 1024)]
    pub max_source_bytes: usize,

    /// Maximum serialized local RAG/graph/management state size in bytes.
    #[arg(long, default_value_t = 16 * 1024 * 1024)]
    pub max_knowledge_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub roots: Vec<PathBuf>,
    pub default_rpc_url: Option<String>,
    pub command_timeout: Duration,
    pub max_output_bytes: usize,
    pub max_rpc_response_bytes: usize,
    pub max_source_bytes: usize,
    pub max_knowledge_bytes: usize,
}

impl AppConfig {
    pub fn from_cli(cli: Cli) -> Result<Self> {
        if !(1..=3600).contains(&cli.command_timeout_secs) {
            bail!("--command-timeout-secs must be between 1 and 3600");
        }
        validate_limit("--max-output-bytes", cli.max_output_bytes)?;
        validate_limit("--max-rpc-response-bytes", cli.max_rpc_response_bytes)?;
        validate_limit("--max-source-bytes", cli.max_source_bytes)?;
        validate_limit("--max-knowledge-bytes", cli.max_knowledge_bytes)?;

        let roots = if cli.allowed_roots.is_empty() {
            vec![std::env::current_dir().context("cannot determine current directory")?]
        } else {
            cli.allowed_roots
        };

        let mut canonical_roots = Vec::new();
        for root in roots {
            let canonical = root
                .canonicalize()
                .with_context(|| format!("cannot access allowed root {}", root.display()))?;
            if !canonical.is_dir() {
                bail!("allowed root is not a directory: {}", canonical.display());
            }
            if !canonical_roots.contains(&canonical) {
                canonical_roots.push(canonical);
            }
        }

        Ok(Self {
            roots: canonical_roots,
            default_rpc_url: cli.rpc_url,
            command_timeout: Duration::from_secs(cli.command_timeout_secs),
            max_output_bytes: cli.max_output_bytes,
            max_rpc_response_bytes: cli.max_rpc_response_bytes,
            max_source_bytes: cli.max_source_bytes,
            max_knowledge_bytes: cli.max_knowledge_bytes,
        })
    }
}

fn validate_limit(name: &str, value: usize) -> Result<()> {
    if !(1024..=64 * 1024 * 1024).contains(&value) {
        bail!("{name} must be between 1024 and 67108864");
    }
    Ok(())
}
