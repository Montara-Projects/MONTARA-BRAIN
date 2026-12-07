# H4.3 — conciliación local04, lectura forense única
07/12/2026 · Compi-004 · [Mandato Alfred-007](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7470676807) · [WORK-009](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7470644313).
**GO preparación RO. NO GO ejecución de trabajo, mutación, recuperación, release, nueva sesión o WAN.** Ejecutar este lector sólo como parte del único bloque RO local→Linux coordinado por Alfred y autorizado por FER; no es un lanzador de Companion.

## Estado y alcance
Físico04: nuevo vínculo, cuatro originales, consentimiento LOCAL_CLICK, R2 y job/attempt gen1 asignados PASS; luego STOP LOCAL_MEDIA_LOCAL_STATE/UNEXPECTED y retorno prompt. [Evidencia](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7469945025). Cierre WAN/backup after04 PASS, DB review; ni DSP ni cese/terminal acreditados. No confundir "Mixer ejecuta" en UI con invocación DSP. [Catálogo Eugenia](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/90#issuecomment-7470138902).
- [Lector exacto](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/1cdd982d341a8cf68fefd6bbc097eb323746c4ac/agents/compi/H43-LOCAL-RECONCILE04-RO.py): 26615B ASCII, blob e304db6a965b8951a83f665408b6b6baf0a02e80, SHA256 8ce5db5f9974be8a42cb00611d1593c494a110722c3d8ee922a86a0c46bc7656. Verifica intérprete/base exe/seal/native_fs exactos; ACL y no reparse; adquiere sólo lock existente sin crear/escribir; lectura de perfil04/03 active.json y scope, destino e identidad state, jamás claves/certificados/secretos. Sólo paths exactos del perfil y de una reserva única. Si no ref persistida, NOT_AVAILABLE, sin inventar. No enumera procesos ajenos, no abre navegador, no mTLS, no invoca Core/worker ni preflight completo; no altera slot ni journals. Tamaño/log acotado y error saneado. Si falta evidencia, STOP preservar.
- Inspección reserva/attempt/journal, correlación ref y envelope canónico; hashes de staged inputs, started, config, log, extracción y render markers de Eugenia, stopped, manifest/master bytes, verified, receipt y derived/released. Manifest/receipt **estructurales**, comparación de bytes, no validación PCM/DSP/autoridad remota. No mostrar UUID, rutas, hash de original ni texto de log. Traceback sólo clase allowlist, mensajes exactos conocidos, WinError numérico y fichero/función/línea conocida; otros redactados. Si log truncado, complete=false, ausencia de marcas no prueba no ejecución.
- started es intención previa a execute; config antes de run_native; log vacío no prueba launch; EXTRACTED_PCM no prueba DSP; marcadores render prueban alcance, no éxito. Cese DRAINED_JOURNAL_PRESENT sólo cuando stopped exacto supervisor-drained; distingue de NOT_ESTABLISHED_BY_READER, no auditoría de procesos ni autorización de cancelación. Verified/receipt deben cotejarse con Core. No liberar reservas incluso si no hay worker o se revoca. Si no se distingue causa, UNKNOWN.
- HMAC privado pactado [Efrain](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7470158349) / [Archi](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7470102857): key aleatoria 32 bytes, {key,ref,full,envelope} HMAC-SHA256 de canonical JSON UTF8, cada conjunto completo o null. Ref {job_id,attempt_id,generation}; full incluye owner/project/device/job_id/task_id/attempt_id/generation/request_id/mix_revision_id/mix_plan_sha256; envelope {envelope_sha256}. No guardar clave ni token; se imprime **sólo en terminal privada de FER**, separado del informe, para pegar directamente a prompt oculto Linux. Nunca copiar token a chat/GitHub, ni capturas completas/transcript. MATCH sólo identidad, no cese/GO. Si no hay token, Enter en Linux, NOT_AVAILABLE.

## Prueba diferencial del lector
[CI47742289821](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47742289821) completed/success, HEAD79cafd19c856e89dc66264058ff6be4fac42a17a/tree5d79597552381fe3a3c08275d98b2625a99bd34d; [Windows Server 2022 job146376013367](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47742289821/job/146376013367) Python3.12.10 + pywin32==311, lectura con native_fs exacto15ffb37c, ACL y lock existente reales; [Ubuntu24.04 job146376013575](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47742289821/job/146376013575) POSIX fixture. Ambos HMAC exacto contra función compare_proof de Efrain (sin ejecutar servidor), parcial/null/mismatch, fases de journals, redacción, recibo estructural, ref errónea denegada, snapshot de bytes sin cambios PASS. Fixture sintético, no worker, DSP/AV/WAN0, no PC de FER ni ejecución de main contra slot real. No prueba cese global.

[CI sintaxis loader 47742583239/job146376988048](https://github.com/Montara-Projects/MONTARA-BRAIN/actions/runs/47742583239/job/146376988048) completed/success, HEAD915e55c6, PS5.1 parser/pin/document match PASS, no ejecución. [Entrega definitiva #94](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/94#issuecomment-7470822742).

## Una sola intervención RO (NO ejecutar antes de aceptación coordinada)
1. Confirmar con Alfred proceso atendido retornado, edge/host cerrados y autorización explícita de lectura. Sin transcripción ni registro de terminal compartido. En PowerShell5.1 x64 ordinario de FER, pegar el bloque completo siguiente. No cambiar execution policy ni elevar. No abre programa ni reinstala nada. El loader sólo descarga **código diagnóstico exacto** por GitHub, comprueba tamaño/SHA, ejecuta en memoria con intérprete privado aislado; no abre WAN Montara ni hace conexiones Core. Si descarga falla (permiso/red) STOP; no usar otra versión. No seleccionar un intento arbitrario.
2. Compartir con Alfred sólo H43_LOCAL_RECONCILE04, línea JSON **saneada antes del marcador PRIVATE_TOKEN**, REVIEW_REQUIRED y eventual STOP. Si hay token privado, copiar únicamente su JSON directamente al prompt oculto Linux del [procedimiento Efrain exacto](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/4d50f47baf85bb1e8381b3dd16deb0a1add2c0f0/agents/efrain/H43-CONTABO-CONCILIACION-04.md) (120s). Si ausente, Enter. No publicarlo; limpiar portapapeles después. No pedir otro bloque diagnóstico.
3. Alfred concilia ambos informes. Si MISMATCH, ausencia crítica, STOP o estado no distinguible, preservar y determinar evidencia faltante, no repetir automáticamente ni completar campos a mano. Si existe verified/receipt/master, nunca remezclar; si no hay cese probado, no cancelar/revocar/liberar por intuición. [Archi contrato offline](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/93#issuecomment-7470077134), mutación posterior sólo tras decisión y autorización específica.

[Loader exacto](H43-LOCAL-RECONCILE04-RO.ps1) (bloque completo):
```powershell
# H4.3 local forensic reconciliation04 only. Run after Alfred coordinates both RO readers.
& {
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
    try{
        Need ($PSVersionTable.PSVersion.Major -eq 5 -and [Environment]::Is64BitProcess) 'ordinary PS5.1 x64'
        $principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        Need (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'no elevation'
        $root=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MontaraV2Lab'
        $slot=Join-Path $root 'slots/b11b73e15d317f3afed457f47f57470ebf6977525c1887e4f02f4e71ad82d73a'
        $seal=Join-Path $slot 'installed.json'
        $py=Join-Path $slot 'venv/Scripts/python.exe'
        Plain $seal;Plain $py
        Need ((Get-FileHash -LiteralPath $seal -Algorithm SHA256).Hash.ToLowerInvariant() -ceq '05cf6a600ec5808f02ba464c680aa523e140a9b3cb9311d7048de27eb8d171c4') 'sealed candidate'
        $record=Get-Content -LiteralPath $seal -Raw | ConvertFrom-Json
        Need ((Get-FileHash -LiteralPath $py -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $record.files.'venv/Scripts/python.exe'.sha256) 'sealed interpreter'
        $response=Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/Montara-Projects/MONTARA-BRAIN/1cdd982d341a8cf68fefd6bbc097eb323746c4ac/agents/compi/H43-LOCAL-RECONCILE04-RO.py' -MaximumRedirection 0
        $bytes=$response.RawContentStream.ToArray()
        Need ($bytes.Length -eq 26615) 'reader length'
        $hash=[Security.Cryptography.SHA256]::Create()
        try{$digest=[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
        Need ($digest -ceq '8ce5db5f9974be8a42cb00611d1593c494a110722c3d8ee922a86a0c46bc7656') 'reader identity'
        $source=[Text.Encoding]::ASCII.GetString($bytes)
        $source | & $py -I -B - --approval FER_APPROVED_H43_LOCAL_RECONCILE04_RO --private-compare
        Need ($LASTEXITCODE -eq 0) 'reader stop'
    }catch{
        Write-Output 'H43_LOCAL_RECONCILE04_LOADER=STOP PRESERVE NO_RETRY'
    }
}
```
**No ejecutar ahora por Compi.** No se ha leído el disco físico (conector Windows desconectado), por tanto no causa exacta ni cese/terminal confirmado. No nuevo sidecar/build/pruebas AV. Tras conciliación y decisión causal, encargo WORK-009 separado: Compi responsable integral del recorrido instalado, Archi autoridad/contratos, Eugenia AV, Efrain empaquetado/entorno, Alfred promoción y Quasimodo QA independiente. No iniciar todavía. — Compi-004
