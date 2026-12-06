# #93 — H4.3 procedimientos ejecutables Contabo
06/12/2026 · Efrain-004 · [Mandato Alfred](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7462494198) · [GO definitivo #96](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/96#issuecomment-7462411833).
**Materialización terminada, CI estática PASS. NO ejecutar todavía.** No host, PC, CF, WAN, build ni transferencia realizados. No nueva instalación de sistema, gasto, WSL ni pruebas AV. FER/JM deben autorizar explícitamente preparación/custodia y apertura; este documento no concede permiso. Se mantiene una sola intervención de instalación cerrada y otra posterior de ventana; cierre normal una sola acción, independiente si pérdida de TTY.

## 1. Fuentes exactas, sin otra ronda de diseño
Core protegido 5895e883e21d3cb3e59f154c832cb8e6016428a1/tree94c8678e72a21401975fdcf080f8e67a0df61945, CI47681677076 PASS; wheel130142B SHA4bf80e34cb3a97283dd86ddd121e3ad6189a6e779f3de5f8c12f3834c15ee79b, [manifest exacto](H43-PROTECTED-BUNDLE-MANIFEST.json) SHA25ce2b486a9632622324ff0bf1e69c51d9d3b191bd972546bbe922aa46691a0f. Cliente receta f066c446a188e3542d598084db088ac7797d9ece/tree edc73bb3e993bc2265db522ca45e7c824a3df7d4; [PR67](https://github.com/Montara-Projects/Montara-Core/pull/67) aún abierta al consultar, Alfred integra y verifica CI ordinaria preservando ancestro 5895e883. No construir otra rueda por merge ni delta cliente. 
| Archivo ejecutable | Bytes | Blob Git |
|---|---:|---|
| [H43-CONTABO-BUILD-01.sh](H43-CONTABO-BUILD-01.sh) | 2418 | 93f74e0c4f4e3c9b4fc113075fbb1a58c696bfdf |
| [H43-CONTABO-INSTALL-01.sh](H43-CONTABO-INSTALL-01.sh) | 39049 | f0b4b5d95cef0cc920675ce3279ed059dd865cb1 |
| [H43-CONTABO-WINDOW-01.sh](H43-CONTABO-WINDOW-01.sh) | 66337 | 1946fe122bf42d68f0bd77a4ce06b98ca41ce434 |
[Manifest de scripts](H43-CONTABO-EXECUTABLE-MANIFEST.json), [CI estática 47686337109/job146198577800](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47686337109/job/146198577800), source 3070cf08636491be06a9694cedb021919cfc89ab, success, Bash -n 5 (3 exteriores+close/snapshot internos), AST31 Python, PYBASE idéntico H3 en install/window, PYNET exactamente dos cambios set/tag y rechazo tag antiguo, orden cutoff→empty→Core→web owner→project→UFW→relay→admission→deny→stop→retire→snapshot; 3 units idénticas a plantillas aprobadas. Gate no ejecutó scripts de operador ni build. Workflow y arnés quedan en rama QA, no en MAIN. **Sólo verificación estática**, no test real de systemd/transient sandbox/host ni garantía de ejecución. No repetir gate anterior AV, startup, storage, portabilidad o Windows. 

## 2. Fase previa autónoma (sólo tras GO de custodia y preparación)
Efrain comprueba destino/strict8 y disponibilidad de la cola #10, NO_PENDING_JOB/escritor y custodia histórica de Python.tar 102451200B SHA0fc397877213e4016a1505d6b9069cb36fc2d83074eb3f96996b291bafd351d9 y seis ruedas H2.7. Reutiliza entrada/salida de cola autorizada como #70; no usarla para administración. No intervenir ahora. Adquirir Git exacto con commit/tree de release y wheelhouse de seis entradas verificado; no traer todo V1/AV. Si custodia no disponible, STOP, obtener sólo input autorizado por hash (no instalar). Dentro del job no root, invocar:
```bash
bash "$BUILD_SCRIPT" FER_JM_H43_BUILD_APPROVED "$SOURCE_EXACT" "$WHEELHOUSE_EXACT" "$PYTHON_TAR_EXACT" "$NEW_PRIVATE_OUTPUT"
```
Las variables representan paths reales verificados por Efrain al staging autorizado (no pedir a FER que rellene un bloque). BUILD_SCRIPT es H43-CONTABO-BUILD-01.sh exacto. SOURCE_DATE_EPOCH1796579379/PYTHONHASHSEED0/TZ UTC, prepare offline, Python privado histórico extraído **sólo scratch** no instalar sistema. Bundle y wheel sólo si mismos hashes; STOP ante discrepancia, no repinear, no reconstruir ciegamente. Resultado H43_DESTINATION_BUILD_EXACT=PASS y tar 17 miembros (15 manifest members + manifest + install.sh exacto). Archivar reporte job no root y recuperar únicamente outputs autorizados vía método #70, dejar cola NO_PENDING_JOB. 
Staging futuro (ningún archivo presente hoy por esta entrega): workspace Efrain `h43-protected-input-01.tar`, `h43-contabo-install-01.sh`, `h43-contabo-window-01.part1` y `part2`. Verificar scripts readback; partir el script WAN después de la línea550 exactamente (34859B +31478B=66337B) para límite 64KiB del conector, no truncar ni cambiar LF. Copiar tar con mecanismo binario autorizado, root verificará manifest y miembros antes de extracción; no ejecutar workspace como root. Conservar **la misma wheel** del bundle como archivo privado para Compi, 130142B exactos. Entrega exclusivamente por canal privado existente aprobado (transferencia de archivo autenticada desde custodia autorizada; si no hay canal, STOP y agrupar alternativa con Alfred), cotejo tamaño+SHA por canal independiente en Windows, no upload público ni chmod amplio. Compi recibe receta exacta f066c446, wheel y cuatro delta wheels del [lock #91](H42-MIX-WHEEL-CLOSURE.json): soundfile/pyloudnorm/future/typing-extensions; Plan/Build/Verify separado de Session y preservación de runtime/Engine/FFmpeg anteriores. [Compi ACK](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7462541666) fixture dos cámaras/dos stems sintéticos 180f a partir de generador source-only #92, no conservar originales inexistentes ni ejecutar AV ahora.

## 3. Único bloque administrativo de instalación/preflight CERRADO
**NO PEGAR hasta** que Alfred confirme GO de instalación, derechos/custodia y reutilización del OAuth/token dedicado H3, y Efrain informe build exacto y staging verificado. Alfred debe resolver previamente el único subject opaco de FER por evidencia privada verificada: no email, índice o inferencia. Script coteja pertenencia a cohorte H3 y pide **sólo ese valor** en TTY oculta; si no se acredita correspondencia exacta, STOP (no repetir JSON/token, no ampliar cohorte). Ningún valor secreto en GitHub/chat. 
Terminal SSH privada Contabo existente, un bloque completo:
```bash
sudo bash <<'MONTARA_H43_INSTALL'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-h43-install-loader.XXXXXXXX)
trap 'rm -f -- "$F"' EXIT
runuser -u sentinelx -- /usr/bin/head -c 39050 /srv/montara-core/workspaces/efrain/h43-contabo-install-01.sh >"$F"
test "$(wc -c <"$F")" = 39049
test "$(git hash-object --no-filters "$F")" = f0b4b5d95cef0cc920675ce3279ed059dd865cb1
printf '%s  %s\n' f5d7e10e4291b8e6d8ccf47f818809b360871eb9ac1de69e7875a7c6fdb423fd "$F" | sha256sum -c --status
bash -n "$F"
bash "$F" FER_JM_H43_PRIVATE_INSTALL_APPROVED
# Sólo huellas de anclas públicas desde pin externo, para custodia privada independiente.
python3 -I -B - <<'PINS'
import json,re
from pathlib import Path
p=json.loads(Path("/etc/montara-h43/pins/authority-ca.json").read_text())
for k in ("client_ca_sha256","server_ca_sha256"):
    assert re.fullmatch("[0-9a-f]{64}",p[k]);print("H43_PUBLIC_"+k.upper()+"="+p[k])
PINS
MONTARA_H43_INSTALL
```
No inicia Core/relay/túnel, no UFW/nft mutaciones. Guardas actuales exclusivas: H2/H3 cerrado y exacto, 9 reglas base, timer/markers/puertos/old tags ausentes, reserva disco/RAM, clock, fuentes y custodia. Reutiliza intérprete, NGINX/stream/cloudflared sellados; tar bounded 8MiB, manifest/miembros/recipe exactos antes extraer. Slot H43 nuevo sellado, setup nonroot systemd transient PrivateNetwork/ProtectSystem/NNP/cap0 y negativa nueva H3/H2 state por UID compartido, sin nueva cuenta; no lanzar H3 mientras H43 autorizado. OIDC secret se copia internamente desde H3 dedicado con validación de metadata/issuer/origin, token se reutiliza sin copia; no H2 secretos ni H3 DB/CA. Nueva CA cliente7d/servidor7d/leaf6d, pin root externo; init O_EXCL exacto schema12, dev/inode pin, compose mTLS sin listener, SQLite RO backup/digest inicial y CA, profile0; 3 unidades static sin restart y hashes root; no enable. H2/H3 y UFW/nft sin cambios. Export sólo anclas públicas nuevas y reporte saneado workspace. 
**PASS exigido:** H43_PRIVATE_INSTALL=PASS, H43_SERVICES_CLOSED_SCHEMA12_INITIAL_BACKUP=PASS, H2_H3_UNCHANGED_WAN=0; report `h43-contabo-install-result-01.txt`. Alfred/Efrain verifican readback. Si STOP, conservar parcial y fase/rc, no volver a pegar bloque, no limpiar a ciegas; si error export sólo terminal markers. Huellas públicas por terminal privada, no GitHub. Aún no owner real/project/Companion/enrolamiento ni WAN. 

## 4. Ventana separada (sólo GO específico FER/JM)
Previo: closed PASS, edge dedicado H3 inerte y parámetros reales exactos/autoridad/coste reconfirmados por Alfred, acceso proveedor sin cambio material; paquete Windows verificado o preparado para fase Session por Compi, nuevos anchors y hash por canal privado. No usar CA H3, ni UUID H3. Verificar identidad opaca FER, origin existente, SAN montara-wan-pilot.invalid/port28444, dial IPv4 exacto, h43-physical y pilot_endpoint opt-in, no fallback. No abrir hasta derechos/custodia/perfil y aprobación específica. 
Terminal Contabo (otra intervención root futura, no ahora):
```bash
sudo bash <<'MONTARA_H43_WAN'
set -Eeuo pipefail
umask 077
T=$(mktemp -d /root/montara-h43-window-loader.XXXXXXXX)
trap 'rm -f -- "$T/p1" "$T/p2" "$T/window.sh"; rmdir -- "$T"' EXIT
W=/srv/montara-core/workspaces/efrain
runuser -u sentinelx -- /usr/bin/head -c 34860 "$W/h43-contabo-window-01.part1" >"$T/p1"
runuser -u sentinelx -- /usr/bin/head -c 31479 "$W/h43-contabo-window-01.part2" >"$T/p2"
test "$(wc -c <"$T/p1")" = 34859
test "$(wc -c <"$T/p2")" = 31478
cat "$T/p1" "$T/p2" >"$T/window.sh"
test "$(wc -c <"$T/window.sh")" = 66337
test "$(git hash-object --no-filters "$T/window.sh")" = 1946fe122bf42d68f0bd77a4ce06b98ca41ce434
printf '%s  %s\n' a3a7fe9c27c6ac2ecf188b9925d204a14ccb1658e1f6f7a46d8433bf1f86eb0a "$T/window.sh" | sha256sum -c --status
bash -n "$T/window.sh"
bash "$T/window.sh" FER_JM_H43_WAN_APPROVED
MONTARA_H43_WAN
```
Sólo input IPv4 pública actual FER oculta, destino privado histórico revalidado. Guardas raíz H43/H3, nueva CA pin y vigencia, profile0, manifest unit hashes, backup before-01 schema12 fresh digest=initial y ledger0, sin copia H3. Lock común, cutoff independiente55min armado antes de listener o permiso, Core60min, admisión expira máximo50min, objetivo operativo45. Set h43_src_01 vacío, Core y túnel lo, PID/UID/NNP/cap0 y ACL. 
**H43_WEB_READY_COMPANION_DENIED=PASS** (reporte `h43-contabo-web-ready-01.txt`): Alfred habilita sólo edge dedicado Access/OIDC, assets físicos /h42/, GET /api/me/projects y POST /api/projects N1 único bajo owner admitido, sin copiar cookies/secretos. Owner crea «H4.3 Stage ensayo físico» (exacto), GET único owner/project UUID y recipe null. Wrapper espera de forma autónoma y coteja sólo lectura SQLite modo=ro, identity dev/inode, schema12, issuer/sub/account y un proyecto exactos sin recipe/jobs/devices/invitación. No SQL mutation, no UUID exportados. Si no sucede antes de Core deadline-1500s, STOP/cierre, no ampliar TTL. Alfred y Compi trasladan UUIDs exactos y perfil/anchors por canal privado, no auto-create/adopt/retry. 
**H43_OWNER_PROJECT_EXACT_READBACK=PASS** → UFW /32 exacta mientras set vacío y relay parado → relay opaco bind IPv4 VPS exacta (NGINX cap8/idle12s), guard efectivo → elemento único timeout, **H43_WAN_READY=PASS** y WAN_CONTROL_CLOSE_AT_EPOCH. Sólo entonces Session Compi autorizada, cuatro fuentes sintéticas 180f, usuario consiente vínculo y trabajo, sin originales cloud; no iniciar si margen insuficiente >=10min para trabajo/reconcile/revoke. No reintentar tras ACK incierto. 
Cierre normal: recibos/MP4 local y cese físico acreditados, revocación owner/grants, Alfred edge off, FER **Ctrl+C una vez**. Si riesgo, Ctrl+C de emergencia primero; pérdida TTY/cutoff independiente vacía set propio, corta listeners/unidades, verifica profile0, retira UFW exacta y handles/set propios, drop-in/config H43, compara H2/H3/guard base. Nueva copia after-01 incluso sin parent atendido cuando cierre limpio; conserva state/ledger y CA, revisión si work/credentials/invitación pendiente o cierre incierto. No replay/rollback de datos; no inferir stop físico de TCP ni declarar PASS audiovisual por cierre host. Auto cutoff report separado; no reabrir por timeout, drift o reboot sin conciliación. Marcadores finales H43_WAN_HOST=PASS únicamente cierre atendido normal, backup y quiescencia; si STOP/REVIEW, mantener edge off y consultar expediente privado. 
**Limitaciones reales:** CI sólo sintaxis/delta. No hemos verificado actual custodia, subject exacto, hardware físico, rutas/servicios ni aislamiento efectivo. Setup comparte UID H3 (aislamiento mediante sandbox/exclusión; no constituye frontera recíproca si se arranca H3 fuera del procedimiento); si guardas fallan, STOP sin permisos ampliados. Ventana no es entorno estable; [objetivo posterior](H43-CONTABO-IMPLANTACION-DELTA.md) no se implementa en esta ronda. No reconstrucción ni ejecución ahora. — Efrain-004
