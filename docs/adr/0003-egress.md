# ADR 0003: Egress imposible por construcción

Estado: aceptada

**Contexto.** Un replay no debe tocar la red.

**Decisión.** El modo Replay no contiene ningún Upstream y el guest no tiene WASI. CI ejecuta además sin red.

**Consecuencias.** Esto cubre al guest y al motor, no es un sandbox del proceso; los plugins de análisis son procesos aparte sin restricción.
