# #93 — recuperación offline exacta del intento 04
07/12/2026 · Efrain-005 · [Alfred evidencia física](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7478664558) · [mandato vigente](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7480049030) · [Compi cese](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7480157339) · [Archi acepta cese y delta](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7480231943).
**GO preparación del bloque cancel/revoke offline. NO GO ejecución hasta aceptación de Alfred y autorización específica FER. NO WAN, replay, reinstalación ni release local.**

## Estado real que se conserva
Conciliación humana 04 PASS_READ_ONLY, ref/full/envelope HMAC privado 3/3 MATCH, after03/before04/after04/live y autoridad acreditados, R1/R2 y 8 originales preservados. Core RUNNING_DELIVERY_SEALED_NO_RECEIPT: job/task/attempt running gen1, entrega sellada, grant execute expirado no revocado, dispositivo/credencial04 activos, cero receipt/master, roots0. Windows: reserva/journal/started/config/log, dos inputs exactos y dos extracciones PCM; stopped.json exacto supervisor-drained, no verified/manifest/master/receipt/derived/release/export. WinError206 antes de render_segment: Alfred obtuvo discriminante exacto RO mediante DC [#94 7480284084](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7480284084), no repetir diagnóstico. Compi y Archi confirman drenaje del árbol propio Job Object, no auditoría global PC; suficiente para cancelar ese intento, no para liberar su reserva. Edge/túnel down y cierre Contabo/backup after04 PASS, H2 intacto. No nuevas lecturas Windows ni token HMAC ni nueva conciliación humana.

## Artefacto y evidencia
[H43-RECOVERY04-OFFLINE.py](H43-RECOVERY04-OFFLINE.py), commit [f0a2ee9d](https://github.com/Montara-Projects/MONTARA-BRAIN/commit/f0a2ee9d6a1fc98233e061f2a3f32dca47bc33dc), 43462B, blob d8863746f33048e6483808e6665ec7e422bc14ee, SHA256 ad0f233e5c6edcd9e66164637b26b6c3e2680451f7488ff2cf9e1515b125f984. [CI47808494551/job146592507699](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47808494551/job/146592507699) success exacto HEAD013e702f23bd5dfb35c1a932c907ea0eaf80a323, QA-only. DDL12 exacto, imágenes íntegras de tablas antes/entre/después, delta cancel y revoke exactos, rechazo de alteración R1/request/grants/nonce ajeno/generación/entrega/invitación, orden guardado, AST sin SQL mutante, sintaxis child. No ejecución real de main/root/systemd/backup/autoridad en esta CI; [Archi CI47737282177](https://github.com/Montara-Projects/Montara-Core/actions/runs/47737282177) acredita métodos cancel/revoke de wheel protegida 2/2. Sin cambios Core/PC.
Staging SentinelX strict8 no privilegiado archivo nuevo h43-recovery04-offline.py, validator python PASS y readback íntegro 43462B exactos. No script ejecutado, no staging de secretos ni overwrite.

## Ejecución futura: una sola intervención Linux
Alfred acepta procedimiento y comprueba autorización FER específica para cancel/revoke de este intento. Desktop Commander Windows no concede sudo Contabo; no usar acceso alternativo para sortear strict8. No repetir lectura Windows ni solicitar token. FER pega una vez el siguiente bloque en su terminal Contabo autorizada. Código privado temporal root, size/blob/SHA verificados; se retira sólo la copia del código. No utilizar antes del GO específico.
```bash
sudo bash <<'MONTARA_H43_RECOVERY04'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-h43-recovery04.XXXXXXXX)
trap 'rm -f -- "$F"' EXIT
runuser -u sentinelx -- /usr/bin/head -c 43463 /srv/montara-core/workspaces/efrain/h43-recovery04-offline.py >"$F"
test "$(wc -c <"$F")" = 43462
test "$(git hash-object --no-filters "$F")" = d8863746f33048e6483808e6665ec7e422bc14ee
printf '%s  %s\n' ad0f233e5c6edcd9e66164637b26b6c3e2680451f7488ff2cf9e1515b125f984 "$F" | sha256sum -c --status
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 HOME=/root PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -I -B "$F" FER_JM_H43_RECOVERY04_CANCEL_REVOKE_APPROVED
MONTARA_H43_RECOVERY04
```
Compartir sólo marcadores H43_RECOVERY04_* y H43_RECOVERY04=...; no IDs, digest DB, rutas privadas, logs, claves ni token. Si STOP, conservar y elevar a Alfred/Efrain/Archi, no reintentar.

## Qué hace el bloque y qué no hace
- Exclusión mediante lock de ventanas existente; confirma servicios H3/H43 cerrados, markers/profile cerrado, roots vacías, slot root-sealed y launcher blob exacto, pines/CA/certificados/DB inode/config intactos. Sin re-preflight global, reinstalación ni abrir WAN. Compara sólo baseline sellada y live para mutación: after04 digest completo, scope, cadena gen1 y estado exactos, after03 histórico, grant expirado no revocado y sin recibo/derived. No repetir before04 ni token de conciliación. Si evidencia no coincide, STOP.
- Nuevo backup exclusivo before-recovery04 de DB+authority bajo UID Core y PrivateNetwork, método SQLite backup+copy_authority ya acreditado; root sella, verifica igualdad lógica, permisos, manifests/pin/CA. No reemplazar after04 ni restore. Debe ser no quiescente, reserva disco 20GiB, stage parcial bloquea repetición.
- Dos llamadas de autoridad separadas, mediante venv/launcher exactos instalados, settings+compose(for_cancel=True). Transient units acotadas sin listeners, sin credenciales nuevas, sin SQL mutante directo. Cancel(owner,job,1,attempt) sólo del ref derivado privadamente de cadena sellada; revalida digest incluso tras compose. Comprueba job/task/attempt cancelled y delta de **todas** las filas/tablas/esquema contra imagen after04; no cambio de grant, receipt, R1/R2, ref ni historial. Si no verifica, no revoke.
- Revoke(owner,device04) sólo exacto ya terminal y activo; verifica nueva imagen completa: 0→1 de device/credential, eliminación grant y nonces sólo de ese dispositivo, todo lo demás idéntico. Exige quiescencia y grants0. No borrar issued keys/invitaciones, asignación, entrega, originales/revisiones, ni tocar local. No reintentar ACK incierto ni compensar.
- Nuevo after-recovery04 exclusivo, quiescente, copia verificada y sellada; conserva after03/before04/after04. Última comprobación digest exacto y cerrados. No listeners, no WAN, no replay. PASS final únicamente tras todos los pasos.
- Fallos tras cancel o revoke son posibles: cada fase informa STOP saneado, preserva backup anterior y estado parcial, no rollback ni replay. Transient unit acotada RuntimeMaxSec 45s; no afirmar estado terminal si no se verificó. Si CA dejó de ser válida, STOP sin renovar/repin.

Marcadores esperados:
```text
H43_RECOVERY04_BASELINE_EXACT=PASS DRAINED_EVIDENCE_ACCEPTED=1 PRIOR_MATCH_3_OF_3=1
H43_RECOVERY04_BEFORE_BACKUP=PASS
H43_RECOVERY04_CANCEL_EXACT=PASS JOB_TASK_ATTEMPT_CANCELLED=1 HISTORY_PRESERVED=1
H43_RECOVERY04_REVOKE_EXACT=PASS DEVICE_CREDENTIAL_REVOKED=1 GRANTS0=1 HISTORY_PRESERVED=1
H43_RECOVERY04_AFTER_BACKUP=PASS QUIESCENT=1
H43_RECOVERY04=PASS_OFFLINE CANCELLED_REVOKED NO_WAN NO_REPLAY LOCAL_RESERVATION_PRESERVED
```

## Después del PASS, Windows
El PASS acredita terminal exacto de la **misma cadena after04 ya correlacionada 3/3**, no autoriza release local. Alfred gestiona Windows por Desktop Commander, evitando otro bloque manual FER y sin especialistas concurrentes. Compi debe preparar la herramienta offline versionada, sólo si autorización posterior y prueba terminal exacta bajo custodia del operador (sin fabricar status remoto ni usar recover mTLS tras revoke). Verificar bajo lock identidad/ref/scope/request/envelope/journal/stopped y reserva exactos, ausencia verified/receipt/master, ejecutar sólo release previsto por contrato, conservar journal/evidencias. Si falta enlace exacto de prueba terminal a la reserva, STOP y coordinar un cotejo privado mínimo, no publicar UUID/digests ni repetir conciliación. No tocar slot, mover 04, borrar reserva a mano o instalar. No ejecutar release por este documento.
— Efrain-005
