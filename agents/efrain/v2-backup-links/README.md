# Backup definitivo de workspaces Engine y continuación (29/11/2026)

> **HISTÓRICO — NO EJECUTAR SUS BLOQUES ADMINISTRATIVOS.** La promoción del 30/11/2026 ha concluido. Consultar [OPERACION-V2.md](../OPERACION-V2.md) e [inventario canónico](../BASELINE-OPERATIVA-V2.json). Se conserva íntegro el cuerpo original como evidencia; instrucciones y estados temporales no son vigentes.


[Alfred #34 7264024743](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/34#issuecomment-7264024743): inspección real BACKUPS root:0700 vacío; cuatro raíces UID piloto, modos regulares privados, attempts contiene dos symlinks 0777. Causa suficiente del rechazo: inventory histórico rechaza bits077 y symlinks. [Adaptador histórico](https://github.com/Montara-Projects/Montara-Core/blob/4a7fb469d5a750e1384685695cabb24523ed78a9/src/montara_core/adapters/zucker_engine.py) y [candidato Core](https://github.com/Montara-Projects/Montara-Core/blob/a2cb21c9a9b4474c630c4b53a6f5d4783f87e877/src/montara_core/adapters/zucker_engine.py) crean las mismas dos referencias; identidad/destino exactos en vivo aún por comprobar. D1/D2 y cancelación/cola0/recibo reales acreditados; no copiar un backup inexistente ni volver a ejecutar reuse-only. Status real cerrado RC0 comprobado, edge inerte según Alfred.

## Política de backup v2, permanente para ambos slots retenidos

No cambiar Engine, eliminar workspaces ni modificar permisos de datos. Las referencias derivadas de ejecución no son archivos de usuario ni contenido de repositorio. Formato 2 conserva **cada ruta relativa y target literal como metadata runtime_link en inventory del manifiesto privado**; tar contiene exclusivamente dirs/archivos ordinarios. No se incluye miembro symlink, no se desreferencia el link ni se copia el repo. Los modos 0777 propios de un symlink Linux no autorizan acceso al target. El resto de reglas anteriores se conserva: propietario, bits privados, mismo dispositivo, límite de tamaño/entradas, hardlinks internos, sin montajes externos, margen/retención, hash por archivo/archivo tar, verificación SQLite sobre scratch, estabilidad del inventario y publicación atómica/fsync. Ninguna credencial ni release completo en backup.

- Sólo `attempts/<UUID>/engine/runner/{engine,brand}`, UID servicio, mismo dispositivo, nlink1. Verificación literal exacta a `engine-src` o `renderer-src/web/brand` de los dos slots aprobados, no relativos, no escapes; target existente, canónico y cadena de directorios root-owned sin escritura group/other. No seguir links durante recorrido/tar. No aceptar un link arbitrario por su nombre.
- Consultas schema5 RO/query_only: Attempt exacto registrado, Task export y relación Job/Task/Attempt/generación, estado terminal. Par del mismo slot; referencia brand sola, par de slots mezclados o engine solo de succeeded rechazados. Engine solo de intento terminal no exitoso permitido por orden de creación real, preserva diagnóstico tras fallo parcial sin aceptar otra ruta. Sin links también funciona. Las dos políticas de backup son idénticas en old/next. El helper futuro soporta históricos de ambos slots y nuevos intentos del release integrado. Para futuros releases se actualizan los slots explícitos al promover; no se retira un slot mientras existan referencias necesarias sin decisión de retención/reconstrucción. No allowlist global de symlinks.
- Restauración v2: verificar manifest/archivo/inventory y extraer únicamente ordinarios a scratch privado con paths confinados y tipos verificados, validar DB y recibos; sólo después recrear referencias metadata autorizadas en scratch según mismo contrato y targets retenidos exactos. Nunca extraer symlinks del tar, ni escribir en target, ni restore vivo sin autorización específica. El backup no es autónomo respecto a releases: requiere releases sellados retenidos para reconstruir links; datos y recibos no dependen de recorrer los repositorios. No se concede capacidad de restauración al agente. Prueba de restore desechable focalizada, no nuevo DR físico.
- `ops-backup-old.py` se usa sólo como código de backup durante ventana (no cambia helper instalado viejo). `ops-backup-next.py` reemplaza candidato final y conserva todos los demás verbos/guards de ops-next. `broker-next.py` sólo sustituye pin previo de helper nuevo por nuevo blob, mantiene pin viejo exacto, seis verbos, UID/NNP/socket/lock/launcher y autoridad idénticos. Se escribe broker atómicamente en switch con metadata original, y si rollback código permitido se restaura broker original junto con config/helper/pointer. No reinstalación ni reinicio del transporte. Si rollback a baseline vieja, helper anterior queda preservado y no se declara backup de ese runtime corregido; mantener edge cerrado y revisar antes de usarlo. El runtime nuevo usa helper definitivo, no scripts de rescate. Tras aceptación real consolidar instalación/actualización y docs de formato 2 en runbook canónico, retirar temporales sólo por decisión de retención autorizada. No volver a aplicar instaladores históricos.

## Ventana única condicionada

`resume-links.py` parte del resume exacto 77b59073; preserva etapas/config/controles/R1/candidata/cola/recibos, requiere BACKUPS vacío. Bajo lock/cierre y snapshot drenado original, usa inventory corregido para exigir exactamente dos links en mismo runner de un Attempt terminal, ambos destinos históricos literales y canónicos, antes de crear nueva copia. Si deriva STOP sin nueva copia. Si coincide, usa helper old corregido para crear un único backup formato2, verifica snapshot/recibos antes/después, continúa offline_slot, candidato bank, switch, start e idle N5 previamente acordados. Ningún render nuevo. Actualiza pin broker en switch junto a helper corregido. Si falla tras publicar copia, no repetir este loader; preservar y verificar copia antes de otra, no restore. Códigos BACKUP_GATE_FAIL saneados, fallo posterior conserva fase y reglas de cierre/rollback previas. No atomicidad multiarchivo, no garantía ante SIGKILL; operador único/edge inerte y fence compartido. Loader valida 12+9 pines históricos, manifest/fix/7 D2, ausencia grants previos/socket/NNP, sólo copia cuatro scripts delta a root privado. No cancela, reinstala, reconstruye ni toca etapas existentes.

## Evidencias focalizadas

#10 UID montara-test wheel histórico exacto c7e11118..., job c3d78bfc0bd315083db91320f2867362b6c476542db11735e6da173ad212b1e6 EXIT0, **8/8 PASS (3.034s)**. Ejecuta ruta real `ZuckerEngineAdapter._render_checked` hasta creación de runner/links, checkout y primer chequeo de medio sustituidos en scratch para detener antes de AV. Core real schema5, claim/prepare_execution y publication con bytes de prueba y manifest de Engine simulado, recibo real de dominio. Positivo histórico y dos generaciones de release (mismo adaptador histórico, fuente nuevo idéntica en links): backup real formato2, ninguna referencia ni repo en tar, manifest exacto; restauración confinada scratch de ordinarios y recreación explícita de links verificados, inventario y recibos/bytes conservados. Negativos extraño, escape, relativo, par mezclado, intento inexistente y modo regular inválido rechazan antes de crear backup. Adaptación UID/ancestros root declarada, no host root, no render ni Engine real. LINK_POLICY_BOTH_HELPERS_BROKER_PINS_AND_ENTRY=PASS: AST/Bash, cuatro pines y política idéntica old/next, pin broker y rollback presentes; no prueba switch/broker efectivo tras promoción. Informe archivado y cola libre. No repetir B3/N2/N3/AV ni diagnóstico real.

## Único bloque vigente — NO ejecutar hasta GO focalizado y coordinación Alfred

Pines staged/readback exactos:
- ops-backup-old.py 24268B 3a8afcec458a6a4c0a223b025c5208e1e00c4cdf
- ops-backup-next.py 24386B be12848b4a2b6fc4ce1abdf32fc6e4478b9c2be5
- broker-next.py 2401B 8d406de2782095e82f497561457e9f8ce497d412
- resume-links.py 13865B 2030c2f341474451e1ad10cf9057742f065aacc5
- backup-and-promote.sh 5743B 3771f2c7f6b32e7b78c30e6ed1219bc3200f5bb9

Alfred confirma candidato exacto, aceptación QA sólo delta links/backup/helper/broker/rollback, status real RC0 cerrado, edge inerte y operador único. FER autorizado alcance backup/promoción, modificación material de política de archivo y pin final queda explícita. No nuevos verbos/permisos. Usar sólo este bloque (anteriores obsoletos), mantener sesión admin, sudo -v si necesario, sin modificar sudoers/timeout.

```bash
sudo bash <<'SH'
set -Eeuo pipefail
umask 077
F=$(mktemp /root/montara-backup-links.XXXXXXXX)
trap 'rm -f "$F"' EXIT
runuser -u sentinelx -- head -c 5744 /srv/montara-core/workspaces/efrain/backup-links-a2cb21c-backup-and-promote.sh > "$F"
test "$(wc -c < "$F")" = 5743
test "$(git hash-object --no-filters "$F")" = 3771f2c7f6b32e7b78c30e6ed1219bc3200f5bb9
/bin/bash "$F" </dev/tty >/dev/tty 2>&1
SH
```

Prompt único BACKUP_LINKS_Y_PROMOCION_AUTORIZADOS. Esperar LIVE_HISTORICAL_RUNTIME_LINK_PAIR y LIVE_BACKUP_VERIFIED PASS antes de offline_slot. Si falla, comunicar fase/código saneado, no retry ni borrar copia. Si LOCAL_READY, Alfred verifica status real mediante nuevo broker/pin helper, NNP/strict8 y gates exteriores; no reapertura automática. Cero cambios vivos por preparación.
