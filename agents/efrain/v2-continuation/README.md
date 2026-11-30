# Continuación D1/D2 tras ventana interrumpida (29/11/2026)

> **HISTÓRICO — NO EJECUTAR SUS BLOQUES ADMINISTRATIVOS.** La promoción del 30/11/2026 ha concluido. Consultar [OPERACION-V2.md](../OPERACION-V2.md) e [inventario canónico](../BASELINE-OPERATIVA-V2.json). Se conserva íntegro el cuerpo original como evidencia; instrucciones y estados temporales no son vigentes.


**Histórico de la continuación D1/D2 aprobada: la segunda ventana se detuvo antes de mutar el transporte. El bloque anterior queda OBSOLETO. Consultar la sección de recuperación de preflight al final; NO EJECUTAR sin aceptación focalizada del nuevo delta.** [Mandato Alfred-003](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7262210523). No usar loader 3acc5bb ni repetir bootstrap: el banco y la delegación están instalados, stage/control preservados. Edge V2 inerte (CORE binding retirado por Alfred), no reapertura ni V1. 

## Hechos y diagnóstico

- Ventana autorizada 8eb22b5: ROOT_STAGED_PINNED_INPUTS, OPS_PREFLIGHT, IMMUTABLE_FIXTURE_BANK, WORKER_DIRECT_POLKIT_REVOKED, WORKER_EFFECTIVE_LOCK_REFUSAL, MAINTENANCE_EFFECTIVE_LOCK_REFUSAL, EXACT_SUDO_SCOPE, EXACT_SUDO_REVOCATION, OPS_LOCAL_READY, OLD_ADMISSION_CLOSED_LOCAL PASS. PROMOTION_FAILED_PHASE=drained_state, FAILURE_CLOSED_LOCAL, BASELINE_POINTER_PRESERVED_CLOSED PASS; RELEASE_NOT_ACCEPTED_EDGE_MUST_REMAIN_INERT, ROOT_STAGE_PRESERVED_REVIEW_REQUIRED_EDGE_INERT. No evidencia de backup/nuevo slot/switch. Pointer histórico preservado según salida, pendiente reconciliación root. No tocar datos ni repetir instalador.
- D1: snapshot viejo llamó al Python instalado bajo UID pilot con check-state.py. El gate ocultaba todas las excepciones (stderr descartado por snapshot); no se puede inferir cola pendiente. Comparación fuente old Core 4a7fb469: API load_config, tablas jobs/tasks/attempts/artifact_publications schema5 y open_artifact existen y son compatibles con el script. No hay evidencia de defecto de schema/SQL del gate. Sin acceso autorizado a estado privado, diagnóstico causal exacto NOT RUN. Nuevo check-state.py conserva comprobaciones, añade fases fijas, acceso config/script/python por UID efectivo, DB existente, query_only + mode=ro durante consultas, schema, cola, quick_check/FK, índice/digest, reapertura Core v5 y recibos; no imprime valores privados ni excepción cruda. Core reopen normal sólo después de fase read-only, no repair/migración/restore. Si falla, devuelve exclusivamente STATE_GATE_FAIL=<código>; sin backup ni nuevo slot. No auto-drain, no reintento.
- D2: reproducido desde **comando real SentinelX** permitido: status RC1, sudo no new privileges flag set. Worker status RC0 inactive/dead MainPID0 Result success, allowlist strict 8, disabled intactos; cola #10 inicialmente libre. Sudo setuid bloqueado por NNP heredado; positivo de bootstrap bajo runuser no representaba contexto real del agente. Verificar NoNewPrivileges efectivo en PID real dentro de nueva ventana, no asumir configuración particular adicional. No quitar NNP, no abrir shell, no ampliar sudo/allowlist/file_ops, no conectores alternativos. 
- Propuesta mínima de transporte equivalente: socket Unix local root:sentinelx 0660, systemd Accept=yes / servicio root on-demand NNP=yes, autenticación SO_PEERCRED UID sentinelx (no confiar sólo en grupo, nombre del chat o SUDO_USER), petición única literal acotada seis verbos ya aprobados, respuesta sincronizada y acotada, timeout/refusal sin retry. Helper root-owned existente (pines viejo/nuevo exactos), mismo lock antes de operación, sin nuevas funciones de administración, sin paths/argv libres. Los mismos dos lanzadores mantienen nombres y aridad, no nuevas entradas allowlist. Retirar exactamente dos sudoers previos tras prueba de bloqueo efectiva NNP; guardar copias privadas, no reinstalar Polkit directo ni restaurar sudo automáticamente. Socket activado sólo local, máximo cuatro conexiones; no TCP ni daemon de red. No garantía de disponibilidad frente al UID ya autorizado; si respuesta perdida, revisar antes de repetir. Revocación root: deshabilitar/parar socket bajo ventana exclusiva, verificar sin servicios de instancia activos y lock libre; no borrar datos. No modificar NNP ni reiniciar SentinelX. **Cambio de mecanismo privilegiado requiere aceptación QA y autorización material FER**, no aplicado.

## Pruebas focalizadas nuevas

- D1: wheel histórico exacto c7e11118d2d1c5bffe658b3ed2ef11ed8101e47e6ef027bd6a601c442bb8304f, #10 UID montara-test, siete casos nuevos de códigos (config, DB inexistente, versión, consulta cola, cola pendiente, índice recibos, vacío real Core), job 17430a00f790e9f117944da0b7e9539e962babe31288dbaa7b94f180e8529a9c EXIT0; CONTINUATION_NEW_PINS_AND_SYNTAX=PASS / D1_SEVEN_PHASE_CASES_OLD_CORE=PASS RENDERS=0. Sintaxis AST/Bash y 9 pines nuevos exactos, loader inicial ensayado; cambio posterior único prompt de status real, Bash validator y readback exacto del loader final. No D1 en DB real. Informe archivado; cola liberada.
- D2: sandbox Linux local desechable root (no Contabo), broker blob ad63f8e5798c42be3e0cfee2315b5f0859a8f3f9/client 918ad4499c990d8279e1b5a957b39abd25a643b7 verificados contra Git, test-transport.py d507677290f0185047539bd7090048bf05bbec40 exacto, **2/2 PASS**, 4.998s. Socket real, hijo UID/GID sintético y NNP=1 verificado, respuesta status mock, peticiones restore/extra/múltiples/NUL/oversize y UID ajeno mismo grupo rechazadas antes de invocar. Helper sintético pinned: argv exacto y drift rechazo. Primer intento test negativo esperaba EOF pero kernel podía resetear; corregido aceptar reset/cierre, no cambió broker. No systemd vivo ni helper real ejecutados, no declarar transporte efectivo. Actual servicio SentinelX puede tener otras restricciones; verificar status real en misma ventana antes de promoción.
- Staged/readback exactos diez archivos de continuación (9 payloads + loader). Wheel nuevo 66dd2e62, manifest ed75583d, originales de release y banco no modificados ni recopiados, ningún render/rebuild ni repetición B1/B2/B3/N2/N3/N5/R1. No cambios efectivos.

## Una única ventana de continuación, condicionada

Procedimiento histórico de la segunda ventana, **NO VOLVER A EJECUTAR**. Se conserva como evidencia de los pines anteriores, no como instrucción operativa vigente:

```bash
sudo bash <<'SH'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-continuation.XXXXXXXX)
trap 'rm -f "$F"' EXIT
runuser -u sentinelx -- head -c 4258 /srv/montara-core/workspaces/efrain/continuation-a2cb21c-continue-release.sh > "$F"
test "$(wc -c < "$F")" = 4257
test "$(git hash-object --no-filters "$F")" = fe2b22dd31604cb3205b2872e57a640da7b8e6d9
/bin/bash "$F" </dev/tty >/dev/tty 2>&1
SH
```

1. Reconciliar pointer antiguo/slot nuevo ausente, única etapa raíz preservada, 12 pines históricos exactos y manifest. Nuevo stage separado; no borrar/mover original. Confirmación literal CONTINUACION_A2CB21C_AUTORIZADA. Copiar sólo nueve archivos nuevos bajo UID sentinelx a stage root, tamaño/hash; no nuevos downloads.
2. D2: validar helper/wrappers/sudoers previos exactos, ausencia Polkit directo, NNP real del agente, lock y cierre. Instalar sólo socket+servicio+transportes. Positivos desde UID sentinelx con NNP: status/worker bajo lock deben rechazar busy (no worker start); revocar dos sudoers exactos y verificar denegación; reemplazar wrappers, liberar lock, status NNP positivo, configuración y PID agente iguales. No reiniciar servicios piloto. Si falla, socket deshabilitado, evidencia preservada y edge inerte.
3. En la **misma sesión** Alfred/Efrain prueban /usr/local/bin/montara-v2-ops status desde SentinelX real, RC0 y esperado cerrado. Sólo entonces FER introduce SENTINELX_STATUS_REAL_PASS en la ventana. Esto es gate material, no confirmación rutinaria; evita repetir falso positivo runuser. Si falla, no continuar.
4. D1: resume.py exige CONTROL original exacto tres archivos/bytes/UID/GID/modo, config candidata exacta, no backup ni nuevo slot, lock y cierre acreditados sin repetir stop. Snapshot viejo nuevo diagnóstico. Si STATE_GATE_FAIL=QUEUE_NOT_DRAINED u otro código, STOP: no backup/install/start/worker/restore. Mantener transporte válido y edge inerte; informar sólo código, no logs crudos. No resolver cola ni corrupción automáticamente. Si pasa, continúa sólo por la parte no ejecutada del corte ya aprobado: backup, instalar slot limpio offline desde stage preservado, seal, verificar recibos/banco, switch, health, idle único sin render, estado intacto. R1 copia/restauración exacta preservada. Fallo post-switch mantiene cierre y rollback código sólo si estado intacto, nunca restore DB. No retry. Stage y control preservados; no reapertura automática.
5. Efrain verifica strict 8, status real nuevo, worker quiet; Alfred verifica gates externos y humano delta sólo con autorización. LOCAL_READY no autoriza reapertura. NNP/cierre/backup/banco/slot/promoción reales D1/D2 aún NOT RUN. Si gate D1 identifica problema real que requiere otra acción, no prometer que bastará una ventana; evitar inventar solución antes de conocer causa.


## Corrección de entrada tras segunda ventana — 29/11/2026

[Alfred-003 #34](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7262853000): segunda ventana autorizada exacta 97569ddb, PRESERVED_STAGE_AND_CONTINUATION_PINS=PASS, AttributeError en module_from_spec, CONTINUATION_STAGE_PRESERVED. Fallo antes de transport-before, instalación broker/socket, revocación sudo o cambio wrappers; posible creación libexec previa. No D1 ni prompt status real. Worker quiet/RC1 NNP/edge inerte reportados. No atribuir D1 a este defecto. 

Causa confirmada: helper Python instalado sin sufijo; spec_from_file_location sin loader devuelve None. Cambio mínimo en install-transport.sh: SourceFileLoader explícito tras pin/owner existentes, comprobación spec/loader y mismo preflight. Los otros tres imports de resume.py son fuentes .py (ops.py, ops-next.py, install-offline.py), comprobados con su función real. Broker y client ejecutan fuentes .py por intérprete explícito, sin import dinámico; check-state.py usa intérprete de slot con -I -B. No cambiar contrato, helpers, NNP, grants, datos o lógica de promoción.

El nuevo continue-release.sh reconcilia exactamente las dos etapas preservadas: única .release-stage-a2cb21c.* con 12 pines y manifest, única .continuation-stage-a2cb21c.* con 9 pines anteriores (incluido instalador previo, evidencia intacta). Exige pointer viejo/slot nuevo ausente. No crea otra etapa ni recopia payloads: copia únicamente instalador corregido a archivo nuevo privado root, comprueba longitud/hash y lo ejecuta pasando la etapa de segunda ventana existente. Mantiene prompt y gate RC0 SentinelX real antes de D1. Si cualquier preflight falla, detenerse, conservar edge inerte; no retry ni limpieza. No sustituir el instalador histórico dentro de stage. 

### Prueba representativa de entradas (no repetir gates cerrados)

[test-entrypoints.py](test-entrypoints.py) blob 713979736f6b9bc6565155ef180df63bc3fe0a87. Microgate final Contabo UID montara-test, job SHA256 226f15250bde749f4600d7ff6d95077385bbc7963858be3909e5d92395d1c53e EXIT0. Primer pase 186a636fd08235e29909540ce171cfa20ea31d5b425f61d52deb863acbdbddb6 EXIT0, segundo sólo nombre staging separado para conservar originales. Ambos informes archivados, cola #10 liberada. 
- Reproduce fallo exacto de importlib sobre bytes reales del helper sin sufijo (blob e5945b0...), bajo python -I -B. 
- Ejecuta **flujo Bash loader→installer→stdin Python -I -B** en árbol scratch, usando 12+9 pines históricos exactos y manifest real de artefacto público, nuevo pin y nombres exactos. Se adaptan exclusivamente rutas/propiedad root, observaciones OS (id/stat/systemctl/proc/ps y lecturas host de Ops), entrada tty y límite de ejecución a scratch; no simular import. Flock kernel real, funciones reales de importación y guard de preflight. Llega al límite inmediatamente anterior a primera mutación de transporte (exit42 deliberado del harness). No ejecuta comandos mutantes, systemd real, sudo o servicio root. ACTUAL_LOADER_TO_INSTALLER_STDIN_PREFLIGHT=PASS.
- Worker activo, drift de pin y segunda etapa duplicada rechazados antes de mutar; ambos inventarios preservados. REMAINING_ACTUAL_IMPORT_PATHS=PASS importa los tres archivos reales con función resume.import_file e intérprete aislado; no ejecuta promoción ni D1 real. ACTIVE_WORKER_DRIFT_DUPLICATE_STAGE_REFUSED/BOTH_PRESERVED_STAGES_UNCHANGED PASS. ROOT_HOST_ACTIONS=0 RENDERS=0.
- No es prueba integral de instalación real socket/systemd ni de causa D1: esos gates efectivos siguen pendientes. No se repiten pruebas de B1/B2/B3/N2/N3/N5/R1/D1/D2 ya acreditadas. No reconstrucción ni cambios vivos.

### Único bloque vigente candidato (NO ejecutar hasta aceptación focalizada)

Instalador 5514 B blob 818e25fadb95c8975057a40a24b658dac6e52fc2; loader 4572 B blob 97cc0d26d8c283cdf021c142bf9f00569b1e416c. Ambos staged/readback exactos con nombres separados; también readback de dos copias previas intactas. 12+9 pines históricos sin cambio. Loader fe2b22dd y original 3acc5bb obsoletos. Alcance de autorización D1/D2 ya concedido; Alfred confirma candidato exacto corregido y edge inerte/operador único antes de nueva intervención. QA sólo import/preflight/pines. 

```bash
sudo bash <<'SH'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-import-continuation.XXXXXXXX)
trap 'rm -f "$F"' EXIT
runuser -u sentinelx -- head -c 4573 /srv/montara-core/workspaces/efrain/continuation-a2cb21c-resume-preflight.sh > "$F"
test "$(wc -c < "$F")" = 4572
test "$(git hash-object --no-filters "$F")" = 97cc0d26d8c283cdf021c142bf9f00569b1e416c
/bin/bash "$F" </dev/tty >/dev/tty 2>&1
SH
```

Primera confirmación CONTINUACION_A2CB21C_AUTORIZADA, gates reales D2 sin cambio; detenerse en SENTINELX_STATUS_REAL_PASS hasta RC0 real agente y estado cerrado verificado por Alfred/Efrain. Si falla, no confirmar, verificar socket inactivo/ausente, sin instancias y lock libre, preservar cierre. Sólo si D2 PASS, D1 diagnóstico; si D1 FAIL, stop prebackup y comunicar código, si PASS continuar parte no ejecutada. No prometer que D1 se resolverá con esta intervención. No reabrir edge ni repetir instalador original. 
