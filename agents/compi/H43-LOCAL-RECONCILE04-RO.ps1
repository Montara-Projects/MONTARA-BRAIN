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
