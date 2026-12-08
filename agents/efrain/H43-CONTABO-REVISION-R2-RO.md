# #94 — R2 montaje: comprobación focal tras delta07 físico
09/12/2026 · Efrain-005 · [mandato/resultado físico Alfred](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7534904060) · [contrato Archi](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7535020708).
**GO preparación RO. NOT RUN físico R2. NO GO readmisión/rotación/launch/export/WAN.** No modificar permisos, no cancelar/revocar/restaurar ni borrar una receta.

## Evidencia y decisión
Delta07 físico PASS_READ_ONLY, before07=after06 y after07=live, identidad/CA/scope/grants exactos, nonce delta compatible, roots0, export_tasks=0, running/unsettled/invites0, margen credencial77589s histórico. Único efecto material **recipe_revisions 1→2 y recipe_inputs 3→6, sin removidos**; REVIEW correcto. Preservación R1/R3/recibo/originales acreditada por delta07 y 06 4/4 MATCH. Cese natural launcher07 acreditado Alfred DC exit1 WINDOW_CLOSED/PRESERVE/NO_RETRY y árbol0; no prueba de cierre previa cualificado. No repetir lectores06/07, HMAC, AV ni cese.
- Fuente física d31c955d owner.js L313–322 dirty sólo si draft/master difieren, useRecipe limpia. L524–543 continueCameras reabre válida sin save, fallback explícito dirty. L545–560 único POST save-frame-recipe bajo editing/dirty/current, CAS latest+exact y master vigente, readback exacto. L562+ reopen y exactSaved/preview/stop no guardan en flujo ordinario. Core5895e883 sqlite_media.py save_recipe BEGIN IMMEDIATE owner/expected latest/current master, INSERT inmutable revisión/inputs incluso contenido idéntico si petición válida. Tres inputs son referencias, no originales ni DSP. No inferir autor, gesto, hora o causa STOP de filas. Mensaje histórico "Guarda y reabre" podía inducir paso innecesario, no evidencia de que ocurriera. PR71 no cambia save handler, corrige texto cuando edición recuperada y cierre/consentimiento.
- Si R2 equivalente, conservar ambas y seleccionar latest **R2**; snapshot incluye recipe_revision_id, por tanto digest distinto aunque contenido idéntico. No reusar snapshot/cierre/consentimiento R1. Si cortes distintos y R2 válida, requiere aceptación FER/JM de latest R2 (no elegir R1 histórico para export). Si FER prefiere R1, sólo nueva revisión CAS expresa posterior bajo autoridad Core, no restaurar ni eliminar. Si parent/master/inputs/perfil/domain no coherentes, STOP preservar. No R4 de mezcla.

## Lector focal preparado
[H43-RECIPE07-RO.py al pin canónico de rama](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/4e55bb9baabce62bc5607b2aeecca3698e6f0c0c/agents/efrain/H43-RECIPE07-RO.py), **25448B**, blob **c315ca4d7978bc9431e520ffaf831d49fc10fc09**, SHA256 **5c3a2bcb909549807c7f2e0033efdfa823b658daf634c01a6f39a999aa64349c**. Stage nuevo SentinelX strict8 archivo h43-recipe07-ro.py, validator Python y readback íntegro exacto. Copia idéntica a MAIN fue bloqueada por control seguridad de herramienta; no reintentar ni sortear, fuente canónica en commit de rama ya existente. 
[CI focal48190408765/job147916430303](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/48190408765/job/147916430303) SUCCESS HEAD4e55bb9b, `H43_RECIPE07_QA=PASS EQUIVALENT_R2_NEW_SNAPSHOT CONTENT_CHANGED_REVIEW JSON_FORMAT_ONLY NEGATIVE5 NO_ID_OUTPUT NO_MUTATION`. DDL12 seed histórico, sólo R2 comparador, pure frame validators del pin Core, negativos parent/master/inputs/profile/intervalo. REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0 PRIOR06_AND_DELTA07_NOT_REPEATED=1. Validar BRAIN48190408763 falla ajeno `Sin título: agents/alfred/HANDOVER.md`, notificado Alfred único escritor; no tocar documento ajeno. No afecta CI focal.
- Reutiliza guardas RO aceptadas: lock/cierre/pins, reporte07 root exacto, backup/history PASS y status REVIEW/MISSING, anchor scope.closed identifica R1/device/owner/expiry admitidos. Sólo after07 sellado/live digest/manifest/scope/CA/schema12, sin abrir before07/after06 ni repetir quick/FK/delta07. DB query_only/mode=ro/BEGIN sin sidecars, metadatos/anchor estables. No rehash medios ni leer IDs/secretos al operador.
- R1 histórica y R2 latest/parent exacto; mismo master de MIX R3 y device/credential, tres inputs exactos y mismo proyecto, comparación semántica canonical JSON y bytes separadas de shots/profile. Contar cambios por posición de cámara/intervalo (sin IDs), total frames/shot counts. Validadores puros Core5895e883 sólo para R2 nueva, límites frame/pilot, master nominal sample coverage, cámaras/inputs de device exactos. Reconstruir snapshot con R2 ID distinto, no publicar digest. No AV/PTS ni nueva autorización. Clasificaciones R2_EQUIVALENT_LATEST_CANDIDATE / R2_VALID_CONTENT_CHANGED_REVIEW / REVIEW_PRESERVE_STATE; PASS_READ_ONLY sólo lectura estable. 
- Identidad/credencial y cese delta07 acreditados, vigencia efectiva se verifica en guardas futuras. No declarar R2 equivalente o material sin lectura real. Sin nuevo wrapper08; no condicionar merge de fuentes al origen del POST antiguo.

## Una lectura privada mínima
SSH administrativo verificado por Alfred pero SUDO_NONINTERACTIVE=NO y SentinelX strict8 no root. No aplicar permisos todavía ni usar rutas alternativas. Alfred agrupa lectura única administrativa legítima con futura autorización de autonomía si FER lo decide; hoy no ejecutada. Sin HMAC ni nueva captura de Windows. Loader de lectura exacta (sólo si FER/Alfred coordinan), compartir sólo dos marcadores saneados, STOP preservar:
```bash
sudo bash <<'MONTARA_H43_R2'
set -Eeuo pipefail
umask 077
T=$(mktemp -d /root/montara-h43-r2.XXXXXXXX)
trap 'rm -f -- "$T/reader.py"; rmdir -- "$T"' EXIT
W=/srv/montara-core/workspaces/efrain
runuser -u sentinelx -- /usr/bin/head -c 25449 "$W/h43-recipe07-ro.py" >"$T/reader.py"
test "$(wc -c <"$T/reader.py")" = 25448
test "$(git hash-object --no-filters "$T/reader.py")" = c315ca4d7978bc9431e520ffaf831d49fc10fc09
printf '%s  %s\n' 5c3a2bcb909549807c7f2e0033efdfa823b658daf634c01a6f39a999aa64349c "$T/reader.py" | sha256sum -c --status
/usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 HOME=/root PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -I -B "$T/reader.py" FER_JM_H43_RECIPE07_RO_APPROVED
MONTARA_H43_R2
```
Tras lectura focal, Alfred acepta autoridad latest o FER/JM decide cambios, y sólo después plan de continuidad. No repetir conciliaciones ni modificar DB. — Efrain-005
