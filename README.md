# Aegis Vault

A secure credential vault implementation using Windows DPAPI and memory-mapped encryption.

## Architecture

This project is organized as a Rust workspace with the following components:

### Core Libraries (`crates/`)

- **aegis-proto**: Shared protocol definitions, enums, and error types
- **aegis-enclave**: Core security logic implementing DPAPI and memory-mapped encryption

### Services (`services/`)

- **aegis-daemon**: Background service providing secure vault operations (Server)

### Clients (`clients/`)

- **aegis-cli**: Terminal UI for interacting with the vault (Client)

## Building

```bash
cargo build --release
```

## Running

Start the daemon:
```bash
cargo run --bin aegis-daemon
```

Use the CLI:
```bash
cargo run --bin aegis-cli
```

## Features

- Windows DPAPI integration for credential protection
- Memory-mapped encryption for secure data handling
- Client-server architecture for secure vault operations
- Terminal-based user interface

## License

MIT
