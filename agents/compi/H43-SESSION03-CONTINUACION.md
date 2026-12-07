# H4.3 Session03 — coordinación inicial sin reinstalación

**Preparación, no ejecutar ni abrir WAN sin GO de Alfred y FER.** Referencia [cronología física](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7467638300): Stage conservado comienza 16.2114 s después de RPC stop; CSS 51.4 ms. Causa inmediata: documento final posterior al STOP, sin atribuir el tránsito anterior a Access/OIDC/perfil sin evidencia. La mejora CSS se conserva independientemente.

## Orden único compatible con 03
1. [Procedimiento 03 Efrain](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/1fbb3491e1827e4be8d62a9bff428585bc5a3ac7/agents/efrain/H43-CONTABO-CONTINUACION-03.md) intacto; sólo después de autorización, preflight web con mTLS denegado. Alfred mantiene política Edge: auth/GET permitidos, ningún POST projects, invite ni trabajo antes de gate; activo sólo en ventana autorizada. Mantiene [CSS nonblocking](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/32d78b73256fd62504593d1038a3ad733aa2243f/agents/compi/H43-EDGE-INIT-CANDIDATE.mjs) (f4fca40089b35a91cd2301764fd6b154da198ee5babef9d7e69fc8c83f2532ad).
2. Antes de iniciar Companion, FER autentica Access y Core en el mismo perfil Chrome normal que usa el navegador predeterminado Windows, verifica que Stage final carga y Alfred acredita GET /api/me, /api/projects, /api/projects/<UUID>/recipe null con la identidad privada exacta existente. No crear/adoptar proyecto, no copiar tokens ni URL de callback. Si no se acredita autenticación, no lanzar Session; no gastar espera durante login. No cerrar sesión ni cambiar perfil.
3. Alfred entrega nueva configuración privada exacta con cutoff web-ready 03, mismas identidades, anchors, originales, ruta privada y digest externo. Lanzar una sola Session03 con slot existente. El lanzador deriva en memoria solamente el HTML/JS loopback (presupuesto monotónico máximo 120s antes de efecto, limitado por link_until original, 1s y hasta120 intentos, fence tanto en envío como ready). La autorización de vinculación no cambia. NativePhysical.fresh bajo lock y preflight de lanzamiento original; no repetir Build/Verify ni AV. Si STOP, preservar sin retry, ninguna segunda ceremonia automática.
4. En Companion pulsar **Abrir Stage (sesion ya autenticada)** una vez. En Stage verificar etiqueta de dispositivo y cuenta exacta, elegir proyecto existente (GET), receta null; no pulsar Vincular todavía. Mantener ambas pestañas vivas sin recargar. Si auth ya no válida, no vincular; si se puede completar antes del cutoff y el puente sigue vivo, usar enlace de login separado y comprobar sesión. Nunca intentar recuperar una sesión STOP.
5. Con Alfred/Compi validación real y Efrain readback DB exacto, FER confirma una vez H43_INIT_READY_NO_EFFECTS en TTY 03, antes de deadline-1500. Sólo tras WAN_READY y permiso Edge a mutaciones necesarias, pulsar Vincular una vez con consentimiento; misma sesión sin relaunch. No cambiar configuración ni activos durante sesión. Corte y revocación como 03.

## Lanzador exacto y custodia
[H43-SESSION03-HANDOFF.py](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/c6919eb375ae2e003c598d0a811a83eb66fa4667/agents/compi/H43-SESSION03-HANDOFF.py), blob785f92e9afa65c03825d7b618a46290a1df40c1d, 5897 B ASCII, SHA256 d61a2fdc935ede7159e227d598c2e3c6930717a223c3712a2b2e42c0625c4444. Código separado y explícito, no altera archivos del slot ni instala dependencias; autorizar digest externo antes de ejecución. Preflight original verifica manifest/seal/inventario y dependencias, se conserva config exacta y autoridad de credenciales. Derivación única de asset y CSP recalculado, no cambia filtros source/origin/channel, HMAC, RPC, deadlines de probe/invite, CA/lease, consentimientos. La validación en runner no equivale a ejecución Windows física. No desplegado.

Alfred puede incorporar el siguiente fragmento en su único bloque Windows **después** de crear/verificar config03 privada, usando sus variables absolutas $config y $configSha256 (no placeholders inventados; no ejecutar antes de su entrega). Autorización explícita de sesión y autenticación previa humana; sin cambios de execution policy. Se leen exactamente los bytes descargados en memoria, se verifican antes de enviarlos al intérprete sellado, no se escribe slot. El propio lanzador revalida identidad del intérprete y código, invoca preflight original y fresh.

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
Need ($configSha256 -cmatch '^[0-9a-f]{64}$') 'config digest'
Plain $config
Need ((Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $configSha256) 'config identity'
$root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MontaraV2Lab'
$slot=Join-Path $root 'slots/b11b73e15d317f3afed457f47f57470ebf6977525c1887e4f02f4e71ad82d73a'
$seal=Join-Path $slot 'installed.json'
$py=Join-Path $slot 'venv/Scripts/python.exe'
Plain $seal;Plain $py
Need ((Get-FileHash -LiteralPath $seal -Algorithm SHA256).Hash.ToLowerInvariant() -ceq '05cf6a600ec5808f02ba464c680aa523e140a9b3cb9311d7048de27eb8d171c4') 'sealed candidate'
$record=Get-Content -LiteralPath $seal -Raw | ConvertFrom-Json
Need ((Get-FileHash -LiteralPath $py -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $record.files.'venv/Scripts/python.exe'.sha256) 'sealed interpreter'
$response=Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/Montara-Projects/MONTARA-BRAIN/c6919eb375ae2e003c598d0a811a83eb66fa4667/agents/compi/H43-SESSION03-HANDOFF.py' -MaximumRedirection 0
$bytes=$response.RawContentStream.ToArray()
Need ($bytes.Length -eq 5897) 'sidecar length'
$hash=[Security.Cryptography.SHA256]::Create()
try{$digest=[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
Need ($digest -ceq 'd61a2fdc935ede7159e227d598c2e3c6930717a223c3712a2b2e42c0625c4444') 'sidecar identity'
$source=[Text.Encoding]::ASCII.GetString($bytes)
$source | & $py -I -B - --config $config --config-sha256 $configSha256 --approval FER_APPROVED_H43_PHYSICAL_SESSION --preauthenticated-same-browser
Need ($LASTEXITCODE -eq 0) 'Session03 STOP; preserve; no retry'
```

**Límite:** no se garantiza que cualquier navegación tardía pueda finalizar; 120 s es presupuesto elegido para cubrir 46 s observados y variabilidad razonable antes de cualquier efecto, sin superar link_until. Si falla, cierre 03 y preservar. No inferir causa de red/auth del primer retraso ni atribuir al CSS. No ejecutar ahora.

## Evidencia focal definitiva
[CI positivo 46s reales](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47720889568/job/146308045860): SHA/AST PASS, INIT_READY PASS RPC_SEQ=2 INVITES=0; job global falló arnés reloj virtual. [CI negativos definitiva](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47721595936/job/146310267556) success HEAD d3aa5fcd: EXPIRED/LATE_NAVIGATION_DENIED/STOP_IRREVERSIBLE PASS y LATE_READY_FENCE/TIMER_THROTTLE PASS; adelanto de deadline sólo fixture, no espera 120s reales. Dos fallos de arnés corregidos (clock pending popup y about:blank antes de URL final, 47721461870), positivo no repetido; candidato intacto. [Entrega final #94](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7467822770), [ACK 03 #93](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7467823276). GO técnico focal, NO GO ejecutar hasta aceptación Alfred, conciliación after02/local y autorización FER. No ejecución Windows física ni loader real.
