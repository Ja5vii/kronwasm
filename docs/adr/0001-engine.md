# ADR 0001: Intérprete wasmi fijado

Estado: aceptada

**Contexto.** El replay exige resultados y consumo de CPU reproducibles.

**Decisión.** wasmi en versión exacta, con fuel y sin floats ni WASI.

**Consecuencias.** Menor rendimiento que un JIT; actualizar el motor cambia ENGINE_ID y los snapshots antiguas requieren el binario anterior.
