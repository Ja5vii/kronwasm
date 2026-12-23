# ADR 0004: Formato binario propio y canónico

Estado: aceptada

**Contexto.** Se necesitan límites estrictos, checksums y firma sin ambigüedad de serialización.

**Decisión.** TLV little-endian con SHA-256 y Ed25519.

**Consecuencias.** Hay que mantener el codec y sus tests de propiedad.
