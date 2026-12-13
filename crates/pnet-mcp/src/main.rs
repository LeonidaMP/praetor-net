//! `pnet-mcp` — stdio MCP control plane for PRAETOR NET.
//!
//! The process speaks MCP on stdin/stdout and talks only to the loopback admin
//! API. Use `scripts/pnet-mcp-tunnel.ps1` to forward a remote shard's admin port
//! to this machine without exposing it to the network.

mod admin;
mod mcp;

use anyhow::Result;
use clap::Parser;

use admin::AdminClient;
use mcp::{McpServer, DEFAULT_MAX_PLAYERS};

#[derive(Parser)]
#[command(
    name = "pnet-mcp",
    version,
    about = "PRAETOR NET MCP control plane for network protection and maintenance"
)]
struct Cli {
    /// Loopback admin origin. Use the SSH tunnel wrapper for a remote shard.
    #[arg(long, default_value = "http://127.0.0.1:39002")]
    admin_url: String,
    /// Expose only read-only tools and reject every mutation.
    #[arg(long)]
    read_only: bool,
    /// Player guard rail used by pnet_net_guard (the server's configured session cap).
    #[arg(long, default_value_t = DEFAULT_MAX_PLAYERS)]
    max_players: u64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let token = std::env::var("PRAETOR_SERVER_TOKEN").unwrap_or_default();
    let admin = AdminClient::new(&cli.admin_url, token)?;
    McpServer::new(admin, cli.read_only, cli.max_players)
        .serve_stdio()
        .map_err(anyhow::Error::msg)
}
