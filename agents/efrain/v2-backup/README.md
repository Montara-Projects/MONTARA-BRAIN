# Continuación desde fallo backup — 29/11/2026

> **HISTÓRICO — NO EJECUTAR SUS BLOQUES ADMINISTRATIVOS.** La promoción del 30/11/2026 ha concluido. Consultar [OPERACION-V2.md](../OPERACION-V2.md) e [inventario canónico](../BASELINE-OPERATIVA-V2.json). Se conserva íntegro el cuerpo original como evidencia; instrucciones y estados temporales no son vigentes.


[Alfred-003 #34](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7263773697). Cuarta ventana exacta fb4e4e03: cancelación única, cola drenada, conservación recibo y bytes, cierre y LIVE_QUEUE_DRAINED_AND_OLD_RECEIPTS PASS. D1/D2 cerrados. Fallo CONTINUATION_FAILED_PHASE=backup, cierre y pointer histórico preservados PASS. No LIVE_BACKUP_VERIFIED ni nuevo slot/switch acreditados. Status agente real RC0 y HTTP/ingress/worker inactivos verificados; edge sin CORE según Alfred. No repetir cancelación, inspección previa, transporte, bootstrap, renders, reconstrucción ni etapas acreditadas.

## Diagnóstico causal y límites efectivos

Código exacto resume.py 77b59073: fase backup agrupa old.perform("backup") (preflight/quiet/listeners/no processes, create_backup) y snapshot posterior igual a previous. Captura anterior no conserva excepción Refused ni causa inesperada. Helper e5945b0 create_backup exige destino root 0700, retención <2, nombres esperados; inventory exige UID piloto, sin bits group/other, mismo dispositivo, rutas canónicas, tipos y hardlinks válidos, <=20000 entradas/4GiB, DB; margen destino total+DB scratch+2GiB+overhead; escribe tar, verifica cada miembro/hash, copia DB scratch y quick_check/FK/schema5, inventario vivo igual, manifest, fsync y rename. Antes de publicar, finally elimina su propio tmp ante excepción normal; un directorio vacío no demuestra en qué subfase falló. Puede quedar publicación completa si falla fsync posterior o snapshot. No inferir por espacio libre general, modos de fixture o WAL. **Causa concreta anterior no recuperable con la salida actual.** No hay permiso efectivo de SentinelX para listar/leer directorio backup o estado privado; status no lo expone. No ejecutar backup delegado para obtener un error ni usar otro conector/cola de pruebas para sortear permisos. No afirmar si existe copia real.

## Gate mínimo nuevo: diagnóstico y reutilización, no retry

`reuse-backup.py` corre sólo como operador root en la ventana autorizada, bajo lock/cierre y gate original de estado/recibos del piloto. Inspecciona metadatos de almacén, conteos de final/parcial/inesperado sin nombres, inventario de cuatro raíces (agregados de tipos/modos/UID/dispositivo/rutas canónicas/hardlinks/limites, sin rutas ni IDs), usa inventory histórico exacto para hashes, margen en destino y retención. No cambia permisos, no borra archivos parciales ni crea backup. Si hay única copia publicada, exige directorio root 0700 y dos archivos regulares root 0600 nlink1, manifest formato/slot/alcance/total/entradas/inventario exacto del estado actual, SHA256 tar, límites de tamaño; verifica cada miembro/tipo/tamaño/hash sin extractall. Sólo DB y sidecars a scratch temporal privado, schema5/quick_check/FK mode=ro en scratch; confirma archive/manifest e inventario vivo iguales tras comprobación. No restore vivo. Si válido, devuelve VERIFIED_LOCAL y resume vuelve a verificar snapshot lógico y recibos contra previous bajo mismo lock antes de avanzar. No certificar causa histórica si la copia es válida; sí suficiencia actual de copia. Si no hay copia o hay parcial, drift, propietario/modo/margen inválido, STOP: códigos saneados BACKUP_GATE_FAIL, no nueva copia. Si ausencia y todas precondiciones PASS, NO_REUSABLE_BACKUP_CAUSE_NOT_RETAINED; requiere diagnóstico focalizado del camino de escritura, no retry ciego. Si código inesperado, PRIVATE_IO_OR_UNEXPECTED_REVIEW. Ninguna modificación de origen por este delta, salvo la promoción posterior ya autorizada si gate PASS.

`resume-existing-backup.py` deriva del resume anterior exacto: elimina sólo rechazo de BACKUPS no vacío, sustituye creación por gate de reutilización, conserva control/R1/candidata/cierre, snapshot antes/después y toda la parte desde offline_slot byte-idéntica; añade código de fallo acotado. `verify-and-resume.sh` conserva pines originales 12+9+7, manifest/fix, socket/NNP y ausencia grants; no instala transporte ni llama cancel. Crea sólo nuevo scratch root 0700 con dos scripts exactos; no altera etapas. Una sola ventana puede diagnosticar, reutilizar y continuar **si existe copia válida**. Si no, devolver sólo marcadores saneados y mantener edge inerte, conservar evidencias; una intervención adicional puede ser imprescindible tras determinar causa. No prometer promoción si no hay backup válido. No ejecutar antiguo loader de cancelación ni resume que exige BACKUPS vacío.

## Evidencia focalizada

#10 UID montara-test, wheel histórico exacto c7e11118..., job SHA256 1d2fe8605df1930ffaff69bd1107bd510f8c9adc42ca0616e1e23bed37458129 EXIT0, 10/10 PASS 1.812s. DB real Core schema5 desechable y archivo de formato histórico creado por create_backup exacto sólo scratch, root owner adaptado al UID de prueba conservando modos/paths/tipos, no root vivo. Positivo reutilización; negativos vacío, parcial, inesperado, source mode, margen, drift vivo, tar alterado, manifest corrupto y archivo con modo inválido. Inventarios de origen y almacén intactos por gate; sin rutas privadas en salida. No Engine/AV ni repetir B3 restauración funcional. BACKUP_RESUME_PINS_AND_UNCHANGED_POST_BACKUP_ENTRY PASS: Bash/AST, pines exactos, ausencia nueva copia, snapshot antes/después y tramo postbackup idéntico. No prueba de backup/slot/servicios efectivos. Informe archivado y cola libre. Staged/readback exactos tres archivos. 

## Único bloque vigente candidato — tras GO focalizado

- reuse-backup.py 8353 B a9c3341c48ea85912db1e058bcfd0198632af924
- resume-existing-backup.py 12613 B 0afad40cb55638f3e72f2124b31ae714976e8807
- verify-and-resume.sh 5813 B 5bc4faf1a4a733c253d757a0013c3bbec96fdbcb

Alfred confirma status real RC0 cerrado, edge inerte, operador único y aceptación delta exacto. FER ya autorizó alcance de promoción; no nueva concesión. No ejecutar antes de GO. Mantener sesión admin, sudo -v si necesario, no modificar sudoers. 

```bash
sudo bash <<'SH'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-backup-resume.XXXXXXXX)
trap 'rm -f "$F"' EXIT
runuser -u sentinelx -- head -c 5814 /srv/montara-core/workspaces/efrain/backup-a2cb21c-verify-and-resume.sh > "$F"
test "$(wc -c < "$F")" = 5813
test "$(git hash-object --no-filters "$F")" = 5bc4faf1a4a733c253d757a0013c3bbec96fdbcb
/bin/bash "$F" </dev/tty >/dev/tty 2>&1
SH
```

Prompt VERIFICAR_BACKUP_Y_CONTINUAR. Marcadores BACKUP_STORE_METADATA, BACKUP_STORE_COUNTS, BACKUP_SOURCE_METADATA, BACKUP_PRECONDITIONS; sólo EXISTING_BACKUP_EXACT_ARCHIVE_AND_DB_VERIFIED + LIVE_BACKUP_VERIFIED permite offline_slot y resto del corte. Si BACKUP_GATE_FAIL, no retry, comunicar código y agregados; mantener cierre y no restaurar DB. Si LOCAL_READY, Alfred controla aceptación y reapertura externa, no automática. Cero nueva copia real/permiso/servicio/dato por preparación.
