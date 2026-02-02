/// Aegis CLI - Terminal UI Client
///
/// Command-line interface for interacting with the Aegis Vault daemon.
/// Uses clap for command parsing and named pipes for IPC.

use clap::{Parser, Subcommand};
use aegis_proto::{VaultRequest, VaultResponse};
use std::io::Cursor;

#[derive(Parser)]
#[command(name = "aegis")]
#[command(about = "Confidential Memory CLI", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Save a secret to the vault
    Put {
        key: String,
        value: String,
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Retrieve a secret
    Get { key: String },
    /// List all secrets
    List,
    /// Revoke a secret
    Revoke { key: String },
}

#[cfg(target_os = "windows")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use tokio::net::windows::named_pipe::ClientOptions;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let cli = Cli::parse();
    let pipe_name = r"\\.\pipe\aegis-secure-link";

    // Connect to your daemon
    let mut client = ClientOptions::new().open(pipe_name)?;

    let request = match &cli.command {
        Commands::Put { key, value, ttl } => VaultRequest::StoreSecret {
            key: key.clone(),
            value: value.clone(),
            ttl_seconds: *ttl,
        },
        Commands::Get { key } => VaultRequest::RetrieveSecret { key: key.clone() },
        Commands::List => VaultRequest::ListSecrets,
        Commands::Revoke { key } => VaultRequest::RevokeSecret { key: key.clone() },
    };

    // Serialize and send (your IPC logic)
    let json = serde_json::to_vec(&request)?;
    let len = (json.len() as u32).to_le_bytes();

    // Send length prefix + bytes...
    client.write_all(&len).await?;
    client.write_all(&json).await?;
    client.flush().await?;

    // Read response
    let mut buf = vec![0u8; 4096];
    let n = client.read(&mut buf).await?;

    if n > 0 {
        // Read length
        let mut cursor = Cursor::new(&buf[..n]);
        let mut len_bytes = [0u8; 4];
        std::io::Read::read_exact(&mut cursor, &mut len_bytes)?;
        let len = u32::from_le_bytes(len_bytes) as usize;

        // Read response body
        let mut response_buf = vec![0u8; len];
        std::io::Read::read_exact(&mut cursor, &mut response_buf)?;

        // Deserialize response
        let response: VaultResponse = serde_json::from_slice(&response_buf)?;

        match response {
            VaultResponse::Success { message } => {
                println!("✓ {}", message);
            }
            VaultResponse::Data { value } => {
                println!("{}", value);
            }
            VaultResponse::List { keys } => {
                println!("Secrets:");
                for metadata in keys {
                    println!("  - {} (accessed {} times)", metadata.key, metadata.access_count);
                }
            }
            VaultResponse::Error { code, message } => {
                eprintln!("✗ Error {}: {}", code, message);
                std::process::exit(1);
            }
        }
    }

    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn main() {
    eprintln!("Aegis CLI requires Windows (named pipes support)");
    std::process::exit(1);
}
