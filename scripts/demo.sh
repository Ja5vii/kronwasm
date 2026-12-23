#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Escenario end-to-end. Requiere el binario ya compilado: cargo build --release --locked
set -euo pipefail
cd "$(dirname "$0")/.."
KW=${KW:-target/release/kw}
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT

printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok' > "$D/ok.http"
PUB=$($KW keygen "$D/demo.key")
$KW record --module examples/demo/guest.wat --response "$D/ok.http" --key "$D/demo.key" --out "$D/good.kron"
$KW record --from-kron "$D/good.kron" --fail-per-mille 1000 --fail-kind 503 \
  --latency-ms 250 --jitter-ms 50 --seed 42 --key "$D/demo.key" --out "$D/bad.kron"
$KW verify "$D/good.kron" --trusted-key "$PUB"
$KW replay "$D/good.kron" --trusted-key "$PUB"
$KW replay "$D/bad.kron" --trusted-key "$PUB" --metrics
$KW diagnose "$D/good.kron" "$D/bad.kron"

# Comprobación negativa: un byte añadido debe invalidar el snapshot.
printf 'x' >> "$D/bad.kron"
if $KW verify "$D/bad.kron"; then echo "FAIL: corruption accepted"; exit 1; fi
echo "DEMO OK in ${SECONDS}s"
