/// Aegis Daemon - Background Secure Vault Service
///
/// This service runs in the background and provides secure vault operations
/// using the "IPC-based server using named pipes" architecture.

use aegis_proto::{VaultRequest, VaultResponse};
use aegis_enclave::SecureMemoryStore;
use std::io::Cursor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(target_os = "windows")]
use tokio::net::windows::named_pipe::ServerOptions;

const PIPE_NAME: &str = r"\\.\pipe\aegis-secure-link";

struct VaultServer {
    store: SecureMemoryStore,
}

impl VaultServer {
    fn new() -> Self {
        Self {
            store: SecureMemoryStore::new(),
        }
    }

    fn handle_request(&mut self, request: VaultRequest) -> VaultResponse {
        match request {
            VaultRequest::StoreSecret {
                key,
                value,
                ttl_seconds,
            } => {
                match self.store.store(key.clone(), value, ttl_seconds) {
                    Ok(_) => VaultResponse::Success {
                        message: format!("Secret '{}' stored successfully", key),
                    },
                    Err(e) => VaultResponse::Error {
                        code: 500,
                        message: e.to_string(),
                    },
                }
            }
            VaultRequest::RetrieveSecret { key } => {
                match self.store.retrieve(&key) {
                    Ok(Some(value)) => VaultResponse::Data { value },
                    Ok(None) => VaultResponse::Error {
                        code: 404,
                        message: "Secret not found".to_string(),
                    },
                    Err(e) => VaultResponse::Error {
                        code: 500,
                        message: e.to_string(),
                    },
                }
            }
            VaultRequest::ListSecrets => {
                match self.store.list_secrets() {
                    Ok(keys) => VaultResponse::List { keys },
                    Err(e) => VaultResponse::Error {
                        code: 500,
                        message: e.to_string(),
                    },
                }
            }
            VaultRequest::RevokeSecret { key } => {
                match self.store.revoke(&key) {
                    Ok(_) => VaultResponse::Success {
                        message: format!("Secret '{}' revoked", key),
                    },
                    Err(e) => VaultResponse::Error {
                        code: 500,
                        message: e.to_string(),
                    },
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!(" [AEGIS DAEMON] Starting Secure Enclave...");

    // "Isolate key management logic from application-facing services"
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(PIPE_NAME)?;

    println!(" [AEGIS DAEMON] Listening on {}", PIPE_NAME);

    let mut vault = VaultServer::new();

    // Your existing loop for handling connections
    loop {
        server.connect().await?;
        println!(" [AEGIS DAEMON] Client connected");

        let mut buf = vec![0u8; 4096];
        match server.read(&mut buf).await {
            Ok(n) if n > 0 => {
                // "Length-prefixed binary wire format"
                // 1. Read length (u32)
                let mut cursor = Cursor::new(&buf[..n]);
                let mut len_bytes = [0u8; 4];
                let _ = std::io::Read::read_exact(&mut cursor, &mut len_bytes);
                let len = u32::from_le_bytes(len_bytes) as usize;

                // 2. Read JSON body
                let mut json_buf = vec![0u8; len];
                let _ = std::io::Read::read_exact(&mut cursor, &mut json_buf);

                // 3. Deserialize to VaultRequest
                if let Ok(request) = serde_json::from_slice::<VaultRequest>(&json_buf) {
                    println!(" [AEGIS DAEMON] Request: {:?}", request);

                    // 4. Process (encrypt/decrypt using aegis-enclave)
                    let response = vault.handle_request(request);

                    // 5. Send VaultResponse
                    if let Ok(response_json) = serde_json::to_vec(&response) {
                        let response_len = (response_json.len() as u32).to_le_bytes();

                        let _ = server.write_all(&response_len).await;
                        let _ = server.write_all(&response_json).await;
                        let _ = server.flush().await;
                    }
                }
            }
            _ => {}
        }

        server.disconnect()?;
    }
}

#[cfg(not(target_os = "windows"))]
fn main() {
    eprintln!("Aegis Daemon requires Windows (DPAPI support)");
    std::process::exit(1);
}
