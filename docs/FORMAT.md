# Contrato `.kron` 1.0 (little-endian)

    "KRONWASM" | major:u16 | minor:u16 | section_count:u32
    section*:  kind:u16 | flags:u16 (bit0 = crítica, bit1 = zstd) | raw_len:u64 | stored_len:u64
               | crc32(stored):u32 | sha256(raw)[32] | stored[stored_len]
    trailer:   sha256(todo lo anterior)[32] | signed:u8 | [ pubkey[32] | ed25519[64] ]

Firma: Ed25519 sobre `"kronwasm/v1/signature\0" || file_sha256`.
`bytes`/`str` = `len:u64` + datos (`str` en UTF-8).

Las secciones conocidas van comprimidas con Zstd (nivel 3), con un máximo de 128 MiB descomprimidos en total.
CRC32 detecta corrupción accidental; no aporta autenticidad. La firma cubre los bytes almacenados.

| kind | sección | payload |
|---|---|---|
| 1 | manifest | abi:u32, engine:str, fuel_limit:u64, max_memory:u64, fault_plan:str |
| 2 | module | binario wasm |
| 3 | input | bytes crudos |
| 4 | network | n:u32 × {proto:u8, stream:u32, authority:str, request:bytes, response:bytes, fault:u8, latency_ms:u32} |
| 5 | logs | n:u32 × bytes |
| 6 | final | outcome:str, fuel:u64, mem_len:u64, n:u32 × {chunk_index:u32, bytes≤4096}, m:u32 × {exchange:u32, fuel:u64, mem_sha256[32]} |

proto: 0 TCP, 1 HTTP/1.1, 2 HTTP/2 lógico. fault: 0 ninguno, 1 reset, 2 503, 3 truncado.

## Versionado
- `major`: cambios incompatibles; un lector rechaza un major distinto.
- `minor`: solo añade secciones con kind > 6. Las no críticas se ignoran; las críticas desconocidas se rechazan.
- Secciones en orden estrictamente creciente, sin duplicados ni bytes sobrantes.
- `abi` y `engine` deben coincidir exactamente para el replay. Inspect, verify y diff no dependen de ellos.
