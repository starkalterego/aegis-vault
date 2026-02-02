/// Shared protocol definitions for Aegis Vault
///
/// This crate contains the "Structured IPC protocol with typed request/response enums"
/// and "Metadata-driven key lifecycle management".

use serde::{Deserialize, Serialize};

/// The "Structured IPC protocol with typed request/response enums"
#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum VaultRequest {
    StoreSecret {
        key: String,
        value: String,
        ttl_seconds: Option<u64>,
    },
    RetrieveSecret {
        key: String,
    },
    ListSecrets,
    RevokeSecret {
        key: String,
    },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub enum VaultResponse {
    Success { message: String },
    Data { value: String },
    List { keys: Vec<SecretMetadata> },
    Error { code: u16, message: String },
}

/// "Metadata-driven key lifecycle management"
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SecretMetadata {
    pub key: String,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub access_count: u32,
}

