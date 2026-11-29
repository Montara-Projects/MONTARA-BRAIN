# D1 — cola persistente tras recuperación efectiva D2 (29/11/2026)

[Mandato Alfred-003](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7263207848), [aceptación real status D2](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7263175818). Tercera ventana PASS transporte/status real/cierre, FAIL QUEUE_NOT_DRAINED antes de quick_check/FK/recibos/backup/slot nuevo/switch. Edge inerte según Alfred. Status real SentinelX comprobado Efrain RC0: ACL active/exited, HTTP/ingress/worker inactive/dead, enrol not-found. Strict8 y disabled/file_ops intactos. No extrapolar todos los verbos operativos. No repetir loaders antiguos ni instalar transporte. No asumir fixture descartable ni arrancar worker, no cancelar ni recuperar trabajo desconocido, no SQL mutante.

## Diagnóstico mínimo y autoridad

La única causa de rechazo demostrada es al menos un count no cero en jobs/tasks queued/running o attempts running. No conocemos aún los conteos, procedencia, identidad ni coherencia reales. El comando status no expone cola y SentinelX sólo tiene RW en workspace/cola de pruebas. No hay vía autorizada del agente a SQLite privada. No usar otros conectores, test queue o backup para eludir ese límite.

[queue-report.py](queue-report.py) lee la DB existente bajo UID montara-pilot con mode=ro, query_only y transacción de lectura, sin build_core ni mutaciones. Schema5, conteos por estados, FK y coherencia Job/Task/Attempt, ordinal de informe en orden rowid (no fecha, schema5 no almacena antigüedad), clasificación kind, generation, dueño actualmente admitido (booleano), snapshot, intentos activos, intentos de publicación no comprometidos/comprometidos, elegibilidad del selector histórico y primer ordinal que seleccionaría si no cambia estado y no existe Job running. No imprimir UUID, nombres, request keys, subjects, rutas, datos de medios ni snapshot. Máximo 50 filas pendientes (si supera, rechazar sin datos parciales). Los hashes y tamaños de representaciones sintéticas conocidos sólo clasifican **metadatos declarados**, no verifican bytes actuales o autorización de ejecución. Ordinal no es ID ni autorización; nunca operar por ordinal sin correlación privada del Job/owner/generation/attempt exactos y nueva comprobación. Si hay incoherencia o publicación ambigua, STOP y revisión Archi. El informe no sustituye gate de integridad/recibos de resume.

[inspect-queue.sh](inspect-queue.sh) operador root puntual, no añade verbo ni permiso. Crea sólo scratch privado root:pilot bajo base segura, copia script bajo UID agente con tamaño/hash acotados; verifica helper instalado exacto/owner/modo/nlink, carga SourceFileLoader explícito, toma lock existente, preflight/cierre/worker quiescente/no procesos/listeners, ejecuta Python histórico -I -B bajo UID piloto, stdout JSON saneado, no stderr privado; comprueba no procesos tras terminar, elimina sólo scratch propio. Ningún arranque/backup/restore/cambio de configuración. Requiere operador único y edge inerte, confirmados por Alfred. No ejecutar diagnóstico con trabajos realmente activos. 

**Única intervención imprescindible ahora: informe RO**. FER puede ejecutar el siguiente bloque una vez confirmado por Alfred el candidato y cierre. Compartir sólo JSON saneado y marcador; no IDs ni logs privados. No ejecutar el loader de promoción todavía.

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

Loader futuro sujeto a revisión focalizada/aceptación y resolución de cola:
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
