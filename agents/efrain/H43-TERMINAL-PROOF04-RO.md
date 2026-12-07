# #93 — prueba terminal RO para recuperación local04
07/12/2026 · Efrain-005 · [cierre Contabo PASS](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7480968708) · [contrato Archi](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7481407737) · [schema ACK](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7481459605).
**GO preparación del discriminante RO. NO GO ejecución sin coordinación Alfred/Compi, ni release local sin autorización específica FER. NO WAN, replay, modificación Core ni repetir cancel/revoke.**

## Estado y alcance
FER ejecutó el procedimiento exacto recovery04: baseline exacta, backup before, cancel exacto job/task/attempt, revoke device/credential y grants0, backup after quiescente, PASS_OFFLINE. Evidencia humana custodiada por Alfred. Servidor terminal, R1/R2, ocho originales, asignación/entrega y ledger conservados, cero receipt/master. Seis servicios H3/H43 inactive/MainPID=0 constatados por Alfred. Windows reserva y journal legacy04 intactos, cese contractual árbol supervisado acreditado. Fallo stage.mkdir() L49 antes render_segment, WinError206. No repetir lectura Windows ni procesamiento. No se exportó proof terminal privada en recuperación; los marcadores PASS no constituyen prueba portable exacta del ref local.

Archi exige sólo lectura del backup root sellado after-recovery04, no DB live, no re-conciliación general, no lectura de claves CA. [H43-TERMINAL-PROOF04-RO.py](H43-TERMINAL-PROOF04-RO.py) commit c1cff8eb, 9083B/blob91964789178376b273050c6ea56cf1ba3ef2c89a/SHA256 10218b48ce974c874c3bbf9ab4a486c9b9e7d1ddc2d65402b5e8c4e217cb9b72, [CI47816564520/job146620129305](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47816564520/job/146620129305) success exacto HEADcbaaa098c81edbfe8cfebf09488f02fd0e81a76a, DDL12 exacto, HMAC terminal 3/3, ocho negativos, no mutación/IDs/key output. Fixture sintético; no ejecución root ni lectura real del snapshot. Reutiliza helpers del adaptador recovery04 exacto 43462B (SHA ad0f233e5c6edcd9e66164637b26b6c3e2680451f7488ff2cf9e1515b125f984, blobd8863746f33048e6483808e6665ec7e422bc14ee), compilado sin ejecutar main. Staging SentinelX strict8 archivo nuevo h43-terminal-proof04-ro.py, validator python PASS y readback exacto 9083B, dependencia anterior readback exacto 43462B; sin sudo.

## Prueba privada acordada
JSON estricto:
```json
{"schema":1,"authority":"after-recovery04-operator-v1","state":"cancelled","device_revoked":true,"grants":0,"ref":"<hex64>","full":"<hex64>","envelope":"<hex64>"}
```
Key 32 bytes aleatoria temporal del operador/lector local, hex64 minúsculo, separada del JSON. HMAC-SHA256 bytes.fromhex(key), JSON UTF8 sort_keys=True,separators=(',',':'),allow_nan=False. Ref={job_id,attempt_id,generation}, full={owner,project,device,job_id,task_id,attempt_id,generation,request_id,mix_revision_id,mix_plan_sha256}, envelope={envelope_sha256}. No copiar clave/proof/IDs a chat, GitHub, herramientas con registro visible, argv ni logs. Mantener sólo en terminal/canal privado bajo custodia del operador y descartar tras cotejo. HMAC correlación, NO firma Core ni autenticación de servidor, afirmación terminal por snapshot root y operador autorizado.
Extractor: lock existente, servicios cerrados, inventario root exacto, pin/identity/manifest/digest/ledger quiescente, schema12 y quick/FK check, 2 revisiones y 8 originales, única cadena gen1 cancelada, R2 parent R1 y device/credential revocados, grant0, asignación/request/envelope/plan/sources y ausencia receipt/derived exactos. Sólo consulta SQLite RO/query_only, no DB live ni clave/authority contents, verifica metadata antes/después, nunca crea nueva base/backup. Si STOP, preservar sin retry. Proof únicamente /dev/tty privada, clave entrada oculta con timeout 120s; stdout sólo marcador saneado.

## Único bloque administrativo futuro, si imprescindible
Alfred coordina herramienta local Compi y custodia. No pedir a FER nueva conciliación, token anterior ni auditoría PC. Si Alfred no tiene autoridad sudo legítima o canal privado sin registrar proof/clave, FER ejecuta este único bloque en terminal Contabo privada y transfiere exclusivamente por canal privado a consumidor local aprobado (no chat). No automatizar via DC/SSH que vuelque secreto en salida de herramienta. No ampliar permisos. No ejecutar hasta formato/consumidor aceptado por Alfred/Compi y autorización RO coordinada.
```bash
sudo bash <<'MONTARA_H43_TERMINAL_PROOF04'
set -Eeuo pipefail
umask 077
T=$(mktemp -d /root/montara-h43-terminal-proof04.XXXXXXXX)
trap 'rm -f -- "$T/proof.py" "$T/recovery.py"; rmdir -- "$T"' EXIT
W=/srv/montara-core/workspaces/efrain
runuser -u sentinelx -- /usr/bin/head -c 9084 "$W/h43-terminal-proof04-ro.py" >"$T/proof.py"
runuser -u sentinelx -- /usr/bin/head -c 43463 "$W/h43-recovery04-offline.py" >"$T/recovery.py"
test "$(wc -c <"$T/proof.py")" = 9083
test "$(wc -c <"$T/recovery.py")" = 43462
test "$(git hash-object --no-filters "$T/proof.py")" = 91964789178376b273050c6ea56cf1ba3ef2c89a
test "$(git hash-object --no-filters "$T/recovery.py")" = d8863746f33048e6483808e6665ec7e422bc14ee
printf '%s  %s\n' 10218b48ce974c874c3bbf9ab4a486c9b9e7d1ddc2d65402b5e8c4e217cb9b72 "$T/proof.py" ad0f233e5c6edcd9e66164637b26b6c3e2680451f7488ff2cf9e1515b125f984 "$T/recovery.py" | sha256sum -c --status
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 HOME=/root PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -I -B "$T/proof.py" "$T/recovery.py" FER_JM_H43_TERMINAL_PROOF04_RO_APPROVED
MONTARA_H43_TERMINAL_PROOF04
```
Sólo comunicar `H43_TERMINAL_PROOF04=PASS_READ_ONLY SNAPSHOT_TERMINAL_EXACT=1 NO_WAN NO_MUTATION` o STOP saneado. NO copiar línea PROOF_PRIVADA_NO_CHAT. Compi consumidor verifica HMAC 3/3 constante, journal/reserva/ACL/layout exactos y stopped supervisor-drained, no verified/master/receipt/derived/release, lock y autorización específica FER. Único efecto posterior previsto lifecycle.release(...,'stopped'), no fabricar status remoto ni modificar journal. Alfred coordina operación Windows por DC, sin especialistas concurrentes. Si falta vínculo exacto, STOP sin release.
