# ABI del guest: módulo de importación `kw_v1`

El guest exporta `memory` y `run: () -> i32`. No hay WASI ni floats.

| función | firma | retorno |
|---|---|---|
| sock_open | (proto, host_ptr, host_len) -> i32 | fd, o -1 |
| sock_send | (fd, ptr, len) -> i32 | bytes, -1, o -2 (reset) |
| sock_recv | (fd, ptr, cap) -> i32 | bytes (0 = EOF), -1, -2 |
| sock_close | (fd) -> i32 | 0 o -1 |
| now_ms | () -> i64 | reloj virtual (suma de latencias) |
| input_len | () -> i32 | |
| input_read | (ptr) | copia la entrada |
| log | (ptr, len) | máximo 64 KiB en total |

El primer `sock_recv` posterior a un `sock_send` cierra un intercambio.
Cambiar una firma o su semántica exige un módulo nuevo (`kw_v2`).
