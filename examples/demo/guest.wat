;; SPDX-License-Identifier: Apache-2.0
;; Health check: devuelve 0 si HTTP 2xx, 1 si otro estado, 2 si falla la red.
(module
  (import "kw_v1" "sock_open" (func $open (param i32 i32 i32) (result i32)))
  (import "kw_v1" "sock_send" (func $send (param i32 i32 i32) (result i32)))
  (import "kw_v1" "sock_recv" (func $recv (param i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "api.demo:80")
  (data (i32.const 100) "GET /health HTTP/1.1\r\nHost: api.demo\r\n\r\n")
  (func (export "run") (result i32)
    (local $fd i32) (local $n i32)
    (local.set $fd (call $open (i32.const 1) (i32.const 0) (i32.const 11)))
    (drop (call $send (local.get $fd) (i32.const 100) (i32.const 40)))
    (local.set $n (call $recv (local.get $fd) (i32.const 1024) (i32.const 512)))
    (if (i32.lt_s (local.get $n) (i32.const 12))
      (then (return (i32.const 2))))
    ;; "HTTP/1.1 200": el primer dígito del estado está en el offset 9
    (i32.ne (i32.load8_u (i32.const 1033)) (i32.const 50))))
