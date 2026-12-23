# kronwasm

CLI `kw`: captura, verifica, compara y reproduce snapshots deterministas de WebAssembly (`.kron`),
con Zstd, CRC32/SHA-256, replay sin egress y diagnóstico asistido (solo orientativo).
Apache-2.0 · Copyright 2026 J5 Studio & Ja5vii

> Estado: MVP 0.1, **todavía sin compilar ni probar**.

## Arranque (una vez)
    cargo generate-lockfile   # hacer commit de Cargo.lock
    cargo fmt --all
    cargo test --workspace
    cargo build --release --locked
    ./scripts/demo.sh         # escenario E2E, límite de 30 s en CI

## Seguridad
- **Los snapshots pueden contener secretos**: cabeceras, cuerpos, entrada y memoria van sin cifrar ni redactar.
- Sin `--trusted-key`, una firma válida no prueba quién creó el snapshot.
- El replay verifica consistencia con la grabación, no que la grabación sea veraz.

## Alcance del MVP
- HTTP/1.1 real solo en claro (sin TLS). HTTP/2 es lógico (stream ids), sin frames ni HPACK, y solo guionizado.
- En los diagnósticos, "frame" equivale a la frontera de cada intercambio (checkpoint), no a frames de pila.
- Sockets secuenciales petición/respuesta; sin hilos, streaming bidireccional ni servidor.
