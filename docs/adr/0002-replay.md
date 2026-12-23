# ADR 0002: Reejecución verificada

Estado: aceptada

**Contexto.** Restaurar la pila interna del motor no es portable.

**Decisión.** Un snapshot es módulo + entrada + red; memoria final y checkpoints sirven para verificar.

**Consecuencias.** No se puede saltar a mitad de ejecución. No se capturan globals, tablas ni pila de llamadas.
