# message-consumer

`message-consumer` reads JSON records from one Kafka topic, derives a Vault
secret name from configured JSON paths, and writes the complete JSON object to
a Vault KV v2 mount. It commits each Kafka offset only after Vault confirms the
write. Vault write failures are retried with bounded exponential backoff and
the failed record is not committed. A failed Kafka commit is logged and left
uncommitted; Kafka may redeliver the record.

The consumer handles one message at a time and keeps the Kafka reader queue
bounded. A failure is logged with only the partition and offset; message
contents, secret names, and Vault tokens are never logged.

## Build

From the repository root:

```bash
go build -o bin/message-consumer ./cmd/message-consumer
```

Or build all applications with `./scripts/build.sh`.

## Configure

Set options as flags or environment variables prefixed with
`MESSAGE_CONSUMER_`. Invalid configuration and startup Kafka connectivity
failures are fatal. Vault connectivity and authorization are checked when the
first message is written.

By default, the app loads `.env` from the current working directory when the
file exists. Select another file with `--env-file PATH` or
`MESSAGE_CONSUMER_ENV_FILE`. An explicitly selected file must exist. Precedence
is command-line flags, process environment, `.env` values, then built-in
defaults. Duplicate variable names in the same env file are a fatal
configuration error.
From the repository root, start with
`cp cmd/message-consumer/.env_example .env`, fill in required values, and
restrict the file with `chmod 600 .env`; it may contain credentials.
Replace `CHANGE_ME` with an admin-created managed Vault API token.

| Flag | Environment variable | Description |
| --- | --- | --- |
| `--env-file` | `MESSAGE_CONSUMER_ENV_FILE` | Configuration file (default `.env`) |
| `--kafka-brokers` | `MESSAGE_CONSUMER_KAFKA_BROKERS` | Comma-separated `host:port` Kafka brokers (required) |
| `--kafka-topic` | `MESSAGE_CONSUMER_KAFKA_TOPIC` | Topic to consume (required) |
| `--kafka-group` | `MESSAGE_CONSUMER_KAFKA_GROUP` | Consumer group ID (required) |
| `--kafka-session-timeout` | `MESSAGE_CONSUMER_KAFKA_SESSION_TIMEOUT` | Group session timeout (default `30s`) |
| `--kafka-heartbeat-interval` | `MESSAGE_CONSUMER_KAFKA_HEARTBEAT_INTERVAL` | Group heartbeat interval, less than session timeout (default `3s`) |
| `--kafka-tls` | `MESSAGE_CONSUMER_KAFKA_TLS` | Enable TLS for Kafka (default `false`) |
| `--kafka-ca-cert` | `MESSAGE_CONSUMER_KAFKA_CA_CERT` | Additional Kafka CA PEM |
| `--kafka-client-cert` | `MESSAGE_CONSUMER_KAFKA_CLIENT_CERT` | Kafka TLS client certificate |
| `--kafka-client-key` | `MESSAGE_CONSUMER_KAFKA_CLIENT_KEY` | Kafka TLS client private key |
| `--kafka-sasl-username` | `MESSAGE_CONSUMER_KAFKA_SASL_USERNAME` | Kafka SASL/PLAIN username; requires TLS |
| `--kafka-sasl-password` | `MESSAGE_CONSUMER_KAFKA_SASL_PASSWORD` | Kafka SASL/PLAIN password; requires TLS |
| `--vault-url` | `MESSAGE_CONSUMER_VAULT_URL` | Vault API URL; include `/api` for `vault-server` (required) |
| `--vault-token` | `MESSAGE_CONSUMER_VAULT_TOKEN` | Admin-created managed Vault API token (required) |
| `--vault-mount` | `MESSAGE_CONSUMER_VAULT_MOUNT` | KV v2 mount name (required) |
| `--vault-prefix` | `MESSAGE_CONSUMER_VAULT_PREFIX` | Optional path prefix below the mount |
| `--name-paths` | `MESSAGE_CONSUMER_NAME_PATHS` | Ordered, comma-separated dotted JSON paths for the secret name (required) |
| `--allow-vault-http` | `MESSAGE_CONSUMER_ALLOW_VAULT_HTTP` | Explicitly allow unencrypted Vault HTTP (default `false`) |
| `--vault-ca-cert` | `MESSAGE_CONSUMER_VAULT_CA_CERT` | Additional Vault CA PEM |
| `--vault-client-cert` | `MESSAGE_CONSUMER_VAULT_CLIENT_CERT` | Vault TLS client certificate |
| `--vault-client-key` | `MESSAGE_CONSUMER_VAULT_CLIENT_KEY` | Vault TLS client private key |
| `--health-addr` | `MESSAGE_CONSUMER_HEALTH_ADDR` | Health HTTP listen address (default `127.0.0.1:8081`) |
| `--health-probe-interval` | `MESSAGE_CONSUMER_HEALTH_PROBE_INTERVAL` | Kafka broker probe interval (default `10s`) |

Use the first configured JSON path that resolves to a string. Dotted object
keys and numeric array indexes are supported, for example `name` or
`metadata.secret_name`. The result must be one path segment of 1–127 ASCII
letters, digits, or hyphens. The complete JSON object is written as Vault data.
The final path is `<mount>/<prefix>/<name>` (with the prefix omitted when
empty).

The default 30-second Kafka session timeout is a practical failure-detection
starting point; Kafka considers a consumer dead after heartbeats stop for that
period. The process also probes Kafka every 10 seconds, and `/ready` becomes
unavailable when a probe or consumer fetch fails, or a message is waiting on an
unsuccessful Vault write or Kafka commit. Choose a health probe interval
appropriate to your network and monitoring thresholds. `/live` reports process
liveness.
Health endpoints return no secret or configuration details. The default health
listener is local-only; change `--health-addr` only when your health monitor
needs remote access and protect that network path.

Kafka TLS is off by default; enable it for production brokers. SASL/PLAIN is
supported only with Kafka TLS. Vault uses HTTPS by default; HTTP requires the
explicit `--allow-vault-http` opt-in and should only be used on a trusted
private network. For `vault-server`, use an admin-created managed API token,
not a browser session or username/password login token.

## Example

```bash
export MESSAGE_CONSUMER_KAFKA_BROKERS=kafka-1.example:9093,kafka-2.example:9093
export MESSAGE_CONSUMER_KAFKA_TOPIC=service-secrets
export MESSAGE_CONSUMER_KAFKA_GROUP=vault-writer
export MESSAGE_CONSUMER_KAFKA_TLS=true
export MESSAGE_CONSUMER_VAULT_URL=https://vault.example/api
export MESSAGE_CONSUMER_VAULT_TOKEN="$VAULT_API_TOKEN"
export MESSAGE_CONSUMER_VAULT_MOUNT=apps
export MESSAGE_CONSUMER_VAULT_PREFIX=services
export MESSAGE_CONSUMER_NAME_PATHS=metadata.name,name

./bin/message-consumer
```

For example, `{"metadata":{"name":"billing"},"username":"app"}` is written as
the KV v2 data object at `apps/services/billing`.

## Delivery notes

The consumer provides at-least-once delivery. If Vault succeeds but Kafka
commit fails, Kafka may deliver the record again; KV v2 will write another
version at the same path. Invalid JSON, missing/unsafe names, and persistent
Vault errors are retried without committing, so a bad record blocks subsequent
records in its partition until corrected. Configure Kafka retention and
monitor logs and `/ready` accordingly.

## Unit tests

These run without Kafka or a Vault server:

```bash
go test ./cmd/message-consumer ./internal/messageconsumer
```

## Local integration smoke test

This exercises the full Kafka → consumer → Vault flow. It uses a local
`vault-server` and a disposable Redpanda broker; Docker is required for the
broker. Use a separate terminal for each long-running process.

1. Build and start the local Vault server:

   ```bash
   ./scripts/build.sh
   ./scripts/start-vault-server.sh
   ```

   Complete first-run setup at `https://localhost:8200/`, then create a
   managed API token with write access to the default `kv` mount at
   `https://localhost:8200/tokens.html`.

2. Start a local Kafka-compatible broker:

   ```bash
   docker run --rm --name mc-redpanda -p 9092:9092 \
     docker.redpanda.com/redpandadata/redpanda:latest \
     redpanda start --mode dev-container --smp 1 --memory 1G --overprovisioned \
       --node-id 0 --kafka-addr PLAINTEXT://0.0.0.0:9092 \
       --advertise-kafka-addr PLAINTEXT://127.0.0.1:9092
   ```

   In another terminal, wait for the broker to be ready and create a topic:

   ```bash
   docker exec mc-redpanda rpk cluster info
   docker exec mc-redpanda rpk topic create vault-secrets
   ```

3. Configure and run the consumer from the repository root. Enter the managed
   token without echoing it or putting it directly in shell history:

   ```bash
   read -rsp "Managed Vault token: " MESSAGE_CONSUMER_VAULT_TOKEN; echo
   export MESSAGE_CONSUMER_VAULT_TOKEN
   export MESSAGE_CONSUMER_KAFKA_BROKERS=127.0.0.1:9092
   export MESSAGE_CONSUMER_KAFKA_TOPIC=vault-secrets
   export MESSAGE_CONSUMER_KAFKA_GROUP=message-consumer-smoke
   export MESSAGE_CONSUMER_VAULT_URL=http://127.0.0.1:8201/api
   export MESSAGE_CONSUMER_VAULT_MOUNT=kv
   export MESSAGE_CONSUMER_VAULT_PREFIX=integration-test
   export MESSAGE_CONSUMER_NAME_PATHS=metadata.name,name
   export MESSAGE_CONSUMER_ALLOW_VAULT_HTTP=true

   ./bin/message-consumer
   ```

   HTTP is enabled here only for the loopback smoke test; prefer HTTPS for
   non-local environments.

4. Produce a dummy record from another terminal:

   ```bash
   printf '%s\n' '{"metadata":{"name":"billing"},"username":"smoke-test"}' |
     docker exec -i mc-redpanda rpk topic produce vault-secrets
   ```

   The consumer should log the processed partition and offset. Check `/live`
   and `/ready`, then read the result from Vault:

   ```bash
   curl -i http://127.0.0.1:8081/live
   curl -i http://127.0.0.1:8081/ready
   curl --fail --silent --show-error \
     -H "X-Vault-Token: $MESSAGE_CONSUMER_VAULT_TOKEN" \
     http://127.0.0.1:8201/api/v1/kv/data/integration-test/billing
   ```

   The response should contain the original JSON fields under `data.data`.
   Stop the consumer and Vault with Ctrl-C; the Redpanda container is removed
   when stopped. For a real environment, point the consumer at your Kafka
   brokers and HTTPS Vault endpoint instead of enabling HTTP.
