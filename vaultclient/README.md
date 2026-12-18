# vaultclient

`vaultclient` is the reusable Go client for the Vault-compatible HTTP API
implemented by this repository.

```go
client, err := vaultclient.New(vaultclient.Config{
    Address:    "https://vault.example:8200/api",
    Token:      token,
    CACert:     "/etc/vault/tls/ca.crt",
    ClientCert: "/etc/vault/tls/client.crt",
    ClientKey:  "/etc/vault/tls/client.key",
})

secret, err := client.KV("kv").Read(ctx, "apps/database")
```

The client supports managed token authentication, custom CAs, mutual TLS,
namespaces, bounded retry for transient responses, KV v2 reads and writes,
PATCH, metadata, listing, and selected-version operations.
Set `Config.UserAgent` to identify a specific application in HTTP requests.
