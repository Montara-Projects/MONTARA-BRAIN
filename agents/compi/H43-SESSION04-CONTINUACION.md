# H4.3 Session04 — continuación incremental del montaje físico
**GO técnico diferencial; NO GO ejecución ni WAN hasta aceptación conjunta Alfred y autorización FER.**

## Estado real que se conserva
[Conciliación física03](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7468930907) PASS_READ_ONLY, MIX_SAVED_NO_PERSISTED_WORK: 1 cuenta, 1 proyecto, 4 originales/representaciones, R1 guardada sin tarea, cero jobs/tasks/attempts/mix_tasks/receipts/grants/deliveries/exports, ambos dispositivos/credenciales revocados, roots servidor vacíos. Por contrato no DSP. Ctrl+C atendido y prompt retornado; no auditoría global de procesos. No atribuir STOP al modal como hecho físico; pestaña conservada seq0 no acredita anterior RPC. [Aceptación Alfred-007](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7468931325). No reset ni reproducción R1.

## Candidato exacto
[H43-SESSION04-CONTINUACION.py](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/c0cf6da6df93ce2de5578bcc6e8994f1615d98d5/agents/compi/H43-SESSION04-CONTINUACION.py), 36396 B ASCII, blob 47ee90c0fb1639cbd529c3d214c99f6c087dbb43, SHA256 8fc85df4601c1532d275b1261e68815bbb6039999a95aa577001ca32538f81a4. No escritura en slot ni instalación. Slot y seal originales b11b73e1… / 05cf6a60…, receta e3df, Core protegido5895e883. Conserva preflight de cada arranque y todas las guardas nativas, fuentes, CA y estado/lock globales.
- A partir del código sellado physical.py f6319d56…, composition.py 8689d453…, owner-bridge.js 9249428c…: clase NativePhysical04 derivada con reemplazos únicos exactos, comparación en ejecución con clase sellada, fresh bajo installation_lock también en init, sólo namespace wan-profiles/h43-physical-04 y h43-export-04. No acepta ruta arbitraria ni opción de reutilización. Antes de crear perfil exige nuevo device distinto del histórico y ningún scope local ya existente. Mantiene environment h43-physical.
- Guarda RO de perfil03 y generación única, active.json/scope y profile.json correlacionados con misma identidad state/servicio/pines/owner/project/origin/environment. No selecciona credencial antigua ni abre su clave/certificado. Contrasta scope.json, destino previo, las cuatro selecciones y registros exactos, identidad de directorio, rol original, UUIDs/ubicaciones distintos, path/hash/size originales. Export03 y carpetas históricas attempts/mix-attempts/derived-masters/reservations/work deben estar vacías conforme a conciliación; ante cualquier evidencia discrepante STOP preserva. Reusa guard global de reservas sin construir State nuevo. Se ejecuta bajo lock en init/probe/begin. No afirmar que esos archivos se han inspeccionado en Windows; precondición efectiva del futuro lanzamiento.
- Composición/bridge del donante [fe177281](https://github.com/Montara-Projects/Montara-Core/commit/fe17728152cbf5a6803b709464317abdea6f0767), composition adcbe9e3… y bridge 8eac8b9d…, activos idénticos al donante (fuente fija embebida de local_assets, sólo cambia lectura de JS a bytes fuente aprobados; no código de operador/browser). Luego transformación exacta Session03 para INIT120s adaptando únicamente variable adicional localMixConsent, CSP hash recalculado. No cambio HMAC, source/origin/channel, mTLS ni TTL. Modal de previa/export sigue el comportamiento acreditado original, no autoaprobar; no ampliar alcance sin incidencia material.
- Config04 **archivo nuevo** en h43-trust, distinto de config03 privada exacta. Comparación completa sólo admite close_at mayor, mismos campos y valores restantes; ambas rutas y SHA256 externos, no publicar. Original config03 puede estar caducada (no se usa para conectar). Si falta o no coincide, STOP, no recrear de memoria. El cutoff efectivo debe venir del procedimiento04, no extender vigencias.

## Evidencia diferencial (sin repetir pruebas acreditadas)
[CI47730244868/job146337711427](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47730244868/job/146337711427), QA928b866: PASS exact asset composition, consent donor unchanged, INIT03 unchanged y CSP; guard historial RO y denegaciones namespace ocupado, 5 carpetas con evidencia y reserva global sin liberar PASS. Job global failure únicamente fixture no definía p.trust antes de creación, producto sin cambio. [CI47730356128/job146338072654](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47730356128/job/146338072654) completed/success QA1489c355: valida misma SHA, guard local RO, denegación exacta old device y new scope existente, frontera de creación exclusivamente nombre04 (stub de creación para no crear credencial), cinco cambios configuración rechazados, cutoff exclusivo PASS. Positivo de assets no repetido; ambos jobs complementarios. POSIX fixture privado y código exacto, **no ejecución Windows física**. Previa evidencia consentimiento [CI47727691418](https://github.com/Montara-Projects/Montara-Core/actions/runs/47727691418) se reutiliza sin repetir Chrome.
[Archi GO contractual](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7468979369) y [CI metadata](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7469007658): R1 histórica latest+exact, sólo parent CAS, nueva R2 con nuevo device/representaciones consentidas y digest, no reusar IDs/locations/master ni reactivar revocado. Core sin cambios. Alfred único escritor owner/edge, Efrain wrapper04 y guard digest after03.

## Orden futuro (sólo tras GO de candidato conjunto y autorización FER)
1. Efrain publica web-ready 04 con mTLS denegado, preserva after03 no vacío. Alfred admite sólo auth y lecturas necesarias (get-mix-recipe es POST de lectura con N1; nunca mutaciones de proyecto/invite/trabajo antes del gate; POST projects nunca). Autenticar Access/Core, proyecto existente y R1 histórica exacta, frame recipe null. No crear/adoptar proyecto; mantener mismo Chrome y session context. Si login de popup independiente tras INIT, usar comprobación original dentro de ventana, sin recargar/relanzar.
2. Alfred genera/verifica config04 con cutoff de web-ready, misma config03 exacta salvo cutoff. El bloque Windows recibe rutas y hashes privados de ambas configuraciones. Ejecutar lanzador una vez, con autorización específica Session04. Preflight original es admisión obligatoria por sesión, no repetir Stage/Build/Verify. H43_SESSION04_FRESH=PASS acredita sólo guardas locales, no vínculo ni trabajo.
3. Abrir Stage (sesion ya autenticada) una vez. INIT/READY, GET owner/proyecto y latest/ID histórico exactos, sin pulsar Vincular ni crear efectos hasta gate de Efrain; mismo browser y sesión, no relaunch. Tras gate, WAN_READY y política Edge activa autorizada, vinculación nueva explícita (no rotación/reuso03), y selección de los mismos cuatro bytes originales; registro por nuevo scope con IDs nuevos, no copiar antiguos. Se conserva perfil03, destino03, state global. 
4. FER fija controles sobre nuevas pistas y guarda R2 con parent R1 CAS exacto (Alfred valida latest/exact y plan según Archi). Stage indica volver a Companion. En pestaña local, botón **Autorizar esta mezcla** (30s desde prepare-mix, límite owner60s). Sólo clic humano y contexto exacto; no aceptar automáticamente. Cancelación/expiración STOP. A continuación recorrido acreditado mix-ready→crear trabajo→claim/assign→supervisor→recibo/binding→receta editable→previa→export. No afirmar éxito hasta recibos y reproducción humana. Si STOP, preservar journals, no volver a pulsar ni reabrir. Cierre/revocación coordinados con Efrain y Alfred.

## Fragmento Windows para ensamblar con bloque privado de Alfred
NO ejecutar ahora. Variables $previousConfig, $previousConfigSha256, $config, $configSha256 son rutas absolutas y hashes externos exactos entregados por Alfred; no inventar valores. El bloque no escribe archivos en slot y nunca usa config03 para conectarse. Mismo método de custodia y transferencia de código por digest exacto de Session03. Se ejecuta PS5.1 ordinario x64 después de preauth y GO; no elevar ni cambiar execution policy. El script revalida el inventario sellado antes de derivar funciones en memoria.

```powershell
$ErrorActionPreference='Stop'
function Need($ok,[string]$message){if(!$ok){throw $message}}
function Plain([string]$p){
    Need ([IO.Path]::IsPathRooted($p) -and [IO.Path]::GetFullPath($p) -ceq $p) 'canonical path'
    $item=Get-Item -LiteralPath $p -Force
    while($null -ne $item){
        Need (([int]$item.Attributes -band 1024) -eq 0) 'reparse path'
        if($item -is [IO.FileInfo]){$item=$item.Directory}else{$item=$item.Parent}
    }
}
Need ($PSVersionTable.PSVersion.Major -eq 5 -and [Environment]::Is64BitProcess) 'ordinary PS5.1 x64'
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
Need (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'no elevation'
Need ($configSha256 -cmatch '^[0-9a-f]{64}$' -and $previousConfigSha256 -cmatch '^[0-9a-f]{64}$') 'config digests'
Plain $config;Plain $previousConfig
Need ($config -cne $previousConfig) 'separate configurations'
Need ((Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $configSha256) 'config04 identity'
Need ((Get-FileHash -LiteralPath $previousConfig -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $previousConfigSha256) 'config03 identity'
$root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MontaraV2Lab'
$slot=Join-Path $root 'slots/b11b73e15d317f3afed457f47f57470ebf6977525c1887e4f02f4e71ad82d73a'
$seal=Join-Path $slot 'installed.json'
$py=Join-Path $slot 'venv/Scripts/python.exe'
Plain $seal;Plain $py
Need ((Get-FileHash -LiteralPath $seal -Algorithm SHA256).Hash.ToLowerInvariant() -ceq '05cf6a600ec5808f02ba464c680aa523e140a9b3cb9311d7048de27eb8d171c4') 'sealed candidate'
$record=Get-Content -LiteralPath $seal -Raw | ConvertFrom-Json
Need ((Get-FileHash -LiteralPath $py -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $record.files.'venv/Scripts/python.exe'.sha256) 'sealed interpreter'
$response=Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/Montara-Projects/MONTARA-BRAIN/c0cf6da6df93ce2de5578bcc6e8994f1615d98d5/agents/compi/H43-SESSION04-CONTINUACION.py' -MaximumRedirection 0
$bytes=$response.RawContentStream.ToArray()
Need ($bytes.Length -eq 36396) 'sidecar length'
$hash=[Security.Cryptography.SHA256]::Create()
try{$digest=[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
Need ($digest -ceq '8fc85df4601c1532d275b1261e68815bbb6039999a95aa577001ca32538f81a4') 'sidecar identity'
$source=[Text.Encoding]::ASCII.GetString($bytes)
$source | & $py -I -B - --config $config --config-sha256 $configSha256 --previous-config $previousConfig --previous-config-sha256 $previousConfigSha256 --approval FER_APPROVED_H43_PHYSICAL_SESSION04 --preauthenticated-same-browser
Need ($LASTEXITCODE -eq 0) 'Session04 STOP; preserve; no retry'
```
No ejecutar, no crear config ni abrir WAN en esta ronda. Loader PS no ejecutado físicamente; se mantiene patrón aprobado Session03 con argumentos exactos nuevos. No prometer que el modal fue causa física03. — Compi-004
