# Vault Server and Vault Backup

This repository contains these Go applications:

- [`vault-backup`](cmd/vault-backup/README.md): exports Vault KV secrets to files and restores files into Vault.
- [`vault-server`](cmd/vault-server/README.md): a SQLite-backed Vault-compatible server with HTTPS by default and an explicitly opt-in HTTP listener.
- [`message-consumer`](cmd/message-consumer/README.md): consumes Kafka JSON records and writes them to Vault KV v2.
- [`vaultclient`](vaultclient/README.md): reusable Go client for token-authenticated Vault KV and TLS/mTLS operations.

## Requirements

- Go 1.26 or later
- A C compiler to build the SQLCipher-backed server

Build both applications with:

```bash
./scripts/build.sh
```

See each application's guide for configuration, deployment, and tests:

- [`vault-backup` guide](cmd/vault-backup/README.md)
- [`vault-server` guide](cmd/vault-server/README.md)
- [`message-consumer` guide](cmd/message-consumer/README.md)

## Testing

- Python 3.10 or later

Automation tests:

 - For test data and restore helpers: [`test_data`](test_data/README.md)
 - For integration tests using isolated test servers: [`tests`](tests/README.md)
 