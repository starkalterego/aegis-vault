/// Core security logic for Aegis Vault
///
/// This library isolates "Secure Backend Infrastructure" with OS-level crypto
/// and "In-memory storage with metadata tracking".

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use aegis_proto::SecretMetadata;

/// Placeholder for OS-level crypto implementation
#[cfg(target_os = "windows")]
pub mod win_dpapi {
    /// Encrypt a string using Windows DPAPI
    pub fn encrypt_string(data: &str) -> Result<Vec<u8>, String> {
        // Implementation from your existing repo...
        // Calls CryptProtectData under the hood
        Ok(data.as_bytes().to_vec()) // placeholder
    }

    /// Decrypt data using Windows DPAPI
    pub fn decrypt_string(data: &[u8]) -> Result<String, String> {
        // Implementation from your existing repo...
        // Calls CryptUnprotectData under the hood
        String::from_utf8(data.to_vec()).map_err(|e| e.to_string())
    }
}

#[cfg(not(target_os = "windows"))]
pub mod win_dpapi {
    /// DPAPI is only available on Windows
    pub fn encrypt_string(_data: &str) -> Result<Vec<u8>, String> {
        Err("DPAPI is only available on Windows".to_string())
    }

    pub fn decrypt_string(_data: &[u8]) -> Result<String, String> {
        Err("DPAPI is only available on Windows".to_string())
    }
}

/// "In-memory storage with metadata tracking"
pub struct SecureMemoryStore {
    storage: HashMap<String, (Vec<u8>, SecretMetadata)>,
}

impl SecureMemoryStore {
    pub fn new() -> Self {
        Self {
            storage: HashMap::new(),
        }
    }

    /// Store a secret with metadata
    pub fn store(
        &mut self,
        key: String,
        value: String,
        ttl_seconds: Option<u64>,
    ) -> Result<(), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let expires_at = ttl_seconds.map(|ttl| now + ttl);

        // Encrypt the value using DPAPI
        let encrypted = win_dpapi::encrypt_string(&value)?;

        let metadata = SecretMetadata {
            key: key.clone(),
            created_at: now,
            expires_at,
            access_count: 0,
        };

        self.storage.insert(key, (encrypted, metadata));
        Ok(())
    }

    /// Retrieve a secret (with auto-delete if expired)
    pub fn retrieve(&mut self, key: &str) -> Result<Option<String>, String> {
        if let Some((encrypted, metadata)) = self.storage.get_mut(key) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();

            // Auto-delete if expired
            if let Some(expires_at) = metadata.expires_at {
                if now > expires_at {
                    self.storage.remove(key);
                    return Ok(None);
                }
            }

            metadata.access_count += 1;

            let decrypted = win_dpapi::decrypt_string(encrypted)?;

            Ok(Some(decrypted))
        } else {
            Ok(None)
        }
    }

    /// List all non-expired secrets
    pub fn list_secrets(&mut self) -> Result<Vec<SecretMetadata>, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut result = Vec::new();
        let mut expired_keys = Vec::new();

        for (key, (_encrypted, metadata)) in &self.storage {
            if let Some(expires_at) = metadata.expires_at {
                if now > expires_at {
                    expired_keys.push(key.clone());
                    continue;
                }
            }
            result.push(metadata.clone());
        }

        // Remove expired entries
        for key in expired_keys {
            self.storage.remove(&key);
        }

        Ok(result)
    }

    /// Revoke (delete) a secret
    pub fn revoke(&mut self, key: &str) -> Result<(), String> {
        self.storage.remove(key);
        Ok(())
    }
}
