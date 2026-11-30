# D1 — cola persistente tras recuperación efectiva D2 (29/11/2026)

> **HISTÓRICO — NO EJECUTAR SUS BLOQUES ADMINISTRATIVOS.** La promoción del 30/11/2026 ha concluido. Consultar [OPERACION-V2.md](../OPERACION-V2.md) e [inventario canónico](../BASELINE-OPERATIVA-V2.json). Se conserva íntegro el cuerpo original como evidencia; instrucciones y estados temporales no son vigentes.


[Mandato Alfred-003](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7263207848), [aceptación real status D2](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7263175818). Tercera ventana PASS transporte/status real/cierre, FAIL QUEUE_NOT_DRAINED antes de quick_check/FK/recibos/backup/slot nuevo/switch. Edge inerte según Alfred. Status real SentinelX comprobado Efrain RC0: ACL active/exited, HTTP/ingress/worker inactive/dead, enrol not-found. Strict8 y disabled/file_ops intactos. No extrapolar todos los verbos operativos. No repetir loaders antiguos ni instalar transporte. No asumir fixture descartable ni arrancar worker, no cancelar ni recuperar trabajo desconocido, no SQL mutante.

## Diagnóstico mínimo y autoridad

La única causa de rechazo demostrada es al menos un count no cero en jobs/tasks queued/running o attempts running. No conocemos aún los conteos, procedencia, identidad ni coherencia reales. El comando status no expone cola y SentinelX sólo tiene RW en workspace/cola de pruebas. No hay vía autorizada del agente a SQLite privada. No usar otros conectores, test queue o backup para eludir ese límite.

[queue-report.py](queue-report.py) lee la DB existente bajo UID montara-pilot con mode=ro, query_only y transacción de lectura, sin build_core ni mutaciones. Schema5, conteos por estados, FK y coherencia Job/Task/Attempt, ordinal de informe en orden rowid (no fecha, schema5 no almacena antigüedad), clasificación kind, generation, dueño actualmente admitido (booleano), snapshot, intentos activos, intentos de publicación no comprometidos/comprometidos, elegibilidad del selector histórico y primer ordinal que seleccionaría si no cambia estado y no existe Job running. No imprimir UUID, nombres, request keys, subjects, rutas, datos de medios ni snapshot. Máximo 50 filas pendientes (si supera, rechazar sin datos parciales). Los hashes y tamaños de representaciones sintéticas conocidos sólo clasifican **metadatos declarados**, no verifican bytes actuales o autorización de ejecución. Ordinal no es ID ni autorización; nunca operar por ordinal sin correlación privada del Job/owner/generation/attempt exactos y nueva comprobación. Si hay incoherencia o publicación ambigua, STOP y revisión Archi. El informe no sustituye gate de integridad/recibos de resume.

[inspect-queue.sh](inspect-queue.sh) operador root puntual, no añade verbo ni permiso. Crea sólo scratch privado root:pilot bajo base segura, copia script bajo UID agente con tamaño/hash acotados; verifica helper instalado exacto/owner/modo/nlink, carga SourceFileLoader explícito, toma lock existente, preflight/cierre/worker quiescente/no procesos/listeners, ejecuta Python histórico -I -B bajo UID piloto, stdout JSON saneado, no stderr privado; comprueba no procesos tras terminar, elimina sólo scratch propio. Ningún arranque/backup/restore/cambio de configuración. Requiere operador único y edge inerte, confirmados por Alfred. No ejecutar diagnóstico con trabajos realmente activos. 

**Histórico: informe RO ya ejecutado y acreditado. NO repetir.** FER puede ejecutar el siguiente bloque una vez confirmado por Alfred el candidato y cierre. Compartir sólo JSON saneado y marcador; no IDs ni logs privados. No ejecutar el loader de promoción todavía.

```bash
sudo bash <<'SH'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-queue-inspection.XXXXXXXX)
trap 'rm -f "$F"' EXIT
runuser -u sentinelx -- head -c 2670 /srv/montara-core/workspaces/efrain/queue-a2cb21c-inspect.sh > "$F"
test "$(wc -c < "$F")" = 2669
test "$(git hash-object --no-filters "$F")" = dc25695acb814bca41968d4996698b01bdbd7943
/bin/bash "$F"
SH
```

## Resolución mediante mecanismos de dominio del release instalado

Fuente Core exacta [JobService](https://github.com/Montara-Projects/Montara-Core/blob/4a7fb469d5a750e1384685695cabb24523ed78a9/src/montara_core/application/jobs.py), [SQLiteJobStore](https://github.com/Montara-Projects/Montara-Core/blob/4a7fb469d5a750e1384685695cabb24523ed78a9/src/montara_core/adapters/sqlite_jobs.py), [worker](https://github.com/Montara-Projects/Montara-Core/blob/4a7fb469d5a750e1384685695cabb24523ed78a9/src/montara_core/bootstrap/worker.py). Coordinación Archi solicitada [#34](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7263286564), pendiente respuesta; no mutación delegada.

- Export queued/queued con snapshot y owner admitido: claim_export toma el primer elegible globalmente por rowid y no admite seleccionar Job. No usar worker a ciegas; verificar identidad privada, autorización, contenido/snapshot y prioridad exacta, confirmar ausencia de otros writers y cualquier trabajo running. El helper exige admisión local activa para worker; no abrir HTTP/edge ni alterar guard para drenar por rutina. Si se requiere procesamiento, decidir con Alfred/FER procedimiento acotado bajo release anterior con edge inerte, sólo trabajo conocido y autorización específica, verificar recibo y volver a cierre. No prometer que todos los trabajos sean elegibles ni que baste worker.
- Export running quiescente con publicación ambigua: Core worker-recover recibe Attempt exacto y usa PublicationService.recover sin re-render; preservar intentos/recibos. Si se acredita intento perdido y sin publicación pendiente, worker-interrupt sobre Attempt exacto transita a interrupted (Job/Task failed). No usar interrupción como sustituto de reconciliar publicación. Ambos son CLI de operador, no verbos actualmente delegados; uso requerirá identificación y autorización específicas.
- Queued legítimo que propietario/FER autoriza descartar: JobService.cancel(actor dueño, job_id, generation), sin attempt_id para queued. No hay ruta pública de cancelación en API piloto histórica; preparar intervención específica vía dominio sólo después de identificación/autoridad; no fingir un endpoint. Running cancel exige attempt_id exacto y autoridad, no usar para publicación ambigua. No claim sintético ni inventar resultados. Para synthetic/no snapshot/dueño no admitido, determinar procedencia y decisión, no worker. 
- Inconsistencia de Job/Task/Attempt/FK, intento huérfano o clasificación desconocida: consultar Archi, preservar y no reparar manualmente. No retry automático. Revisar sólo lo que indique el informe. Edad absoluta no disponible en v5; rowid no es timestamp. No considerar unknown como fallo ni prueba de corrupción.

## Continuación post-D2, únicamente cuando cola esté resuelta

[resume-after-queue.sh](resume-after-queue.sh) es candidato sin bootstrap ni reinstalación de transporte. Verifica pointer histórico, slot nuevo ausente, etapas preservadas únicas y pines 12+9/manifest idénticos, fix único exacto, siete archivos efectivos D2 exactos, ausencia dos sudoers antiguos/Polkit directo, socket activo/propiedad y NNP. No copia etapas, no crea otra, no altera permisos. Exige confirmación COLA_DRENADA_CONTINUACION_AUTORIZADA sólo tras resolución específica y verificada, status real SentinelX RC0 cerrado, Alfred edge inerte/operador único. Reutiliza resume.py y check-state.py exactos, que vuelven a comprobar cola y recibos bajo lock antes de backup, sin falsear gate. Si FAIL, stop; si PASS, parte pendiente aprobada de promoción. NO ejecutar ahora ni usar loaders anteriores. No apertura edge automática. 

Loader separado histórico, NO ejecutar; sustituido por el único bloque condicionado de cancelación y continuación al final:
```bash
sudo bash <<'SH'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-post-d2-resume.XXXXXXXX)
trap 'rm -f "$F"' EXIT
runuser -u sentinelx -- head -c 5117 /srv/montara-core/workspaces/efrain/queue-a2cb21c-resume.sh > "$F"
test "$(wc -c < "$F")" = 5116
test "$(git hash-object --no-filters "$F")" = defe3f6a9349ff1564319f813f03774804434714
/bin/bash "$F" </dev/tty >/dev/tty 2>&1
SH
```

## Evidencias nuevas, límites

- #10 UID montara-test, wheel histórico exacto c7e11118... SHA256, job c437e83dfe9594bc14f0cc3421b89a69f85c3e9c4b5b9af1a463f2a733ce0a9d EXIT0: informe real schema5 con DB desechable construida mediante Core, vacío, synthetic queued/running/interrupted, export queued elegible de metadatos no conocidos y cancelación sintética por dominio, bytes DB intactos antes/después de cada informe, identificadores privados de prueba ausentes, clasificador fixture metadata/invalid; no Engine. No inferir cola viva a partir de prueba. No se repitieron gates aceptados.
- Job 2af7dff43b423b0d6a13360a266377896cef356b9570cf06da0cf84e35e4b452 EXIT0: POST_D2_PRESERVED_PINS_READ_ONLY_ENTRY_AND_RESUME_SYNTAX=PASS, Bash/AST, pines históricos idénticos, siete D2, entrada RO con lock, ausencia reinstalación en loader. No prueba ejecución root/servicios real ni diagnóstico DB viva. Ambos informes archivados, cola de pruebas inerte.
- Staged/readback exacto: queue-report.py 5403 B blob 6906d5602cbc30510094abbcf86b53323ebe84a8, inspect-queue.sh 2669 B blob dc25695acb814bca41968d4996698b01bdbd7943, resume-after-queue.sh 5116 B blob defe3f6a9349ff1564319f813f03774804434714. Sólo workspace autorizado, ningún cambio en etapas previas, release, datos, permisos, servicios o edge. No rebuild/render/backup/arranque/cancelación/recuperación viva. Revisión limitada a informe RO y continuación post-D2. D1 diagnóstico causal pendiente del informe real, no prometer resolverlo antes de conocer estado.


## Resolución autorizada del ensayo único y continuación integrada

[Informe real Alfred-003 #34](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7263439777): jobs/tasks 1 queued +1 succeeded cada uno, attempts 1 succeeded y 0 running, cuatro checks de consistencia 0. Pendiente único export queued/queued generation0, owner admitido, snapshot known_fixture_metadata_only, elegible, sin intento/intent/receipt. [Autorización FER explícita](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7263461443): cancelar exclusivamente ese ensayo y continuar, previa verificación privada exacta. No divulgar IDs. Status real post-D2 RC0 y cierre, edge inerte según Alfred. No repetir RO ni transporte.

### Autoridad y guardas del delta

`cancel-authorized.py` usa sólo lecturas SQLite mode=ro/query_only para identificar y contrastar; ninguna sentencia SQL mutante. Antes de escribir exige schema5 quick_check/FK, cardinalidad exacta 2 jobs/2 tasks/1 succeeded attempt y 1 committed receipt, 0 intents, único queued export generation0 sin intento/publicación, dueño resuelto desde proyecto y OIDC issuer/subject admitido. Contrasta snapshot canónico de Core contra receta del mismo proyecto y representaciones/locators/kind/hash/tamaño del fixture histórico autorizado. Verifica master y cámara. No utiliza ordinal como ID ni admite argumentos de selección. El informe anterior no contiene UUID; se identifica privadamente el único registro que satisface todas las condiciones bajo cierre/lock, no se afirma comparación de UUID con un informe que no lo publicó. Metadata de fixture verificada contra Core, **no relectura física de originales ni prueba audiovisual**, innecesaria para descartar el ensayo autorizado sin procesarlo. Si cambia cardinalidad/estado/owner/snapshot o no se acredita recibo anterior, STOP antes de cancelación.

Reabre Core histórico normalmente y verifica identidad exacta con get_job/get_task y relectura del estado completo; abre recibo anterior owner-scoped, verifica bytes SHA256, conserva valores. Única mutación: `core.jobs.cancel(owner,job,0)`, servicio de dominio existente, sin attempt_id. Después exige Job/Task cancelled, cola cero, y compara inventario lógico de todas las tablas y schema con el estado anterior cambiando únicamente las dos celdas state del Job/Task autorizados; ninguna fila eliminada, ningún intento o recibo alterado. Reabre recibo/bytes y exige igualdad antes/después. No genera archivos de medios, no ejecuta adaptador ni inventa resultado. Ante error pre/post, código saneado de fase, STOP y preservar estado; si la cancelación ya ocurrió, no revertir con SQL ni reintentar ciegamente. Reentrada rechaza estado ya cancelado.

`cancel-and-resume.sh` conserva prefijo de resume-after-queue (12+9 pines, manifest, fix, 7 D2, ausencia grants anteriores, socket/NNP), no reinstala nada. Única confirmación CANCELAR_UNICO_ENSAYO_Y_CONTINUAR tras GO QA, status real cerrado, Alfred edge inerte y operador único. Copia sólo script cancel a scratch separado root:pilot, límite 8207 B, pin exacto; importa helper sin sufijo SourceFileLoader tras pin/owner y resume.py preservado. Bajo lock existente acredita cierre, control privado y candidato config exactos, ausencia backup y slot nuevo; ejecuta Python histórico -I -B con UID piloto y argv fijo; sólo si tres marcadores exactos y RC0 más cierre posterior, continúa a resume.py/check-state.py anteriores. Entre fases libera y readquiere mismo lock (sin doble lock); admisión/edge siguen cerrados, operador único, el gate original revalida estado/cola/recibos antes del backup. No afirmar transacción atómica entre cancelación y promoción. Si cancelación falla, no llega a resume; si promoción falla después de cancelación, mantenerla como transición autorizada durable, conservar cierre/evidencias y revisar fase sin retry. No rollback de DB. No repetir render, bootstrap, transporte ni diagnóstico previo; idle N5 ya previsto sólo si cola drenada.

### Prueba focalizada del delta

Job #10 UID montara-test SHA256 cd4017e3154098c179f90b2ec09f12c587f4d71171b7cc0ecd0135f3188abf0c EXIT0, 6/6 PASS en 1.778s. Wheel histórico exacto c7e11118...; Core real schema5 desechable, una publicación previa de bytes de prueba mediante adaptador acreditado N2 (sin Engine ni render), una cola autorizada. Test adapta sólo allowlist de hashes/tamaños fixture a bytes sintéticos; producción permanece pins históricos, no afirmar prueba física de originales reales. Positivo: cancelación por dominio, ambas filas terminales, todas las otras filas y recibo/bytes conservados, cola cero, reentrada rechazada sin cambio. Cinco negativos: trabajo adicional, running, owner no admitido, fixture no conocido, recibo corrupto; todos rechazan y bytes DB intactos. Gate nuevo CANCEL_RESUME_PRESERVED_PINS_AND_ENTRY=PASS: Bash syntax, AST de entrada, pines 12+9+7 idénticos, orden cierre/lock/cancel/resume, único call cancel, no instalador. No prueba root/systemd/piloto real, ni promoción ejecutada. Informe archivado, cola #10 inerte.

### Único bloque vigente candidato — NO EJECUTAR hasta GO focalizado

Pines staged/readback exactos: cancel-authorized.py **8206 B** blob e0984e107c994928fb300d9859edf52157b16d95; cancel-and-resume.sh **8807 B** blob 94860e1aa43cbaec2f28359203432baac0988709. Candidatos anteriores de inspección y resume separado conservados como histórico; NO usar. FER ya autorizó alcance material específico; Alfred confirma exacto delta/GO QA/edge inerte/operador único/status real RC0 cerrado. Mantener sesión admin y `sudo -v` si es necesario, sin modificar sudoers ni timeout.

```bash
sudo bash <<'SH'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-cancel-resume.XXXXXXXX)
trap 'rm -f "$F"' EXIT
runuser -u sentinelx -- head -c 8808 /srv/montara-core/workspaces/efrain/queue-a2cb21c-cancel-and-resume.sh > "$F"
test "$(wc -c < "$F")" = 8807
test "$(git hash-object --no-filters "$F")" = 94860e1aa43cbaec2f28359203432baac0988709
/bin/bash "$F" </dev/tty >/dev/tty 2>&1
SH
```

Marcadores nuevos: BOTH_PRESERVED_STAGES_AND_PINS / PRESERVED_D2_TRANSPORT_PINS, AUTHORIZED_SINGLE_FIXTURE_DOMAIN_CANCEL / ONLY_JOB_AND_TASK_STATE_CHANGED_QUEUE_DRAINED / COMPLETED_RECEIPT_AND_BYTES_PRESERVED PASS; después gates originales resume. Si QUEUE_RESOLUTION_REFUSED_PHASE o QUEUE_RESOLUTION_NOT_ACCEPTED: no promoción, no retry, comunicar sólo marcador, mantener edge inerte. Si el bloque llega a LOCAL_READY, no autoriza reapertura automática; Alfred verifica gates exteriores y aceptación humana previamente acordada. Ningún cambio vivo por preparación.
