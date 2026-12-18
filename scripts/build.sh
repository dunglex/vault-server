#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

cd "$ROOT_DIR"
mkdir -p bin
CGO_ENABLED=0 go build --ldflags="-s -w" -o bin/mkcert ./cmd/mkcert
CGO_ENABLED=0 go build --ldflags="-s -w" -o bin/vault-backup ./cmd/vault-backup
CGO_ENABLED=0 go build --ldflags="-s -w" -o bin/message-consumer ./cmd/message-consumer
CGO_ENABLED=1 go build -tags "fts5 json1 secure_delete" --ldflags="-s -w" -o bin/vault-server ./cmd/vault-server
