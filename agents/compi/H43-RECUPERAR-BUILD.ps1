# H4.3 recovery after confirmed pre-mutation lock snapshot STOP. NO Session.
# Run only after the corresponding explicit authorization. Never bypass policy.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Approval,
    [Parameter(Mandatory=$true)][string]$Closure,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Need($ok,[string]$message){if(!$ok){throw $message}}
function Hash([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function Plain([string]$p){
    Need ([IO.Path]::IsPathRooted($p) -and [IO.Path]::GetFullPath($p) -eq $p) 'canonical path'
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
    $old=Join-Path $root 'slots/a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8'
    $seal=Join-Path $old 'installed.json'
    Plain $seal
    Need ((Hash $seal) -ceq 'eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595') 'historical seal'
    $record=Get-Content -LiteralPath $seal -Raw | ConvertFrom-Json
    $py=Join-Path $old 'venv/Scripts/python.exe'
    Plain $py
    Need ((Hash $py) -ceq $record.files.'venv/Scripts/python.exe'.sha256) 'historical interpreter'
)][string]$ClosureSha256
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Need($ok,[string]$message){if(!$ok){throw $message}}
function Hash([string]$p){(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function Plain([string]$p){
    Need ([IO.Path]::IsPathRooted($p) -and [IO.Path]::GetFullPath($p) -eq $p) 'canonical path'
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
    $old=Join-Path $root 'slots/a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8'
    $seal=Join-Path $old 'installed.json'
    Plain $seal
    Need ((Hash $seal) -ceq 'eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595') 'historical seal'
    $record=Get-Content -LiteralPath $seal -Raw | ConvertFrom-Json
    $py=Join-Path $old 'venv/Scripts/python.exe'
    Plain $py
    Need ((Hash $py) -ceq $record.files.'venv/Scripts/python.exe'.sha256) 'historical interpreter'
    Need ($Approval -ceq 'FER_APPROVED_H43_PRIVATE_BUILD') 'recovery build authorization'
    Plain $Closure
    Need ((Hash $Closure) -ceq $ClosureSha256) 'release decision digest'
    $source=@'
import ctypes, hashlib, importlib, json, os, shutil, stat, subprocess, sys
from pathlib import Path
STAGE_RECIPE="f066c446a188e3542d598084db088ac7797d9ece"
STAGE_TREE="edc73bb3e993bc2265db522ca45e7c824a3df7d4"
RECIPE="e3dfcfdfff5c9a53509ba33601a915efbd667da0"
TREE="26f29654fd8cbb0e558597aebd78210907056507"
MAIN="2ae5fb02c97e72273e0720ed92be47087ae6579a"
CORE="5895e883e21d3cb3e59f154c832cb8e6016428a1"
CORE_TREE="94c8678e72a21401975fdcf080f8e67a0df61945"
OLD="a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8"
SEAL="eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595"
WHEEL="montara_core-0.1.0-py3-none-any.whl"
WHEEL_SHA="4bf80e34cb3a97283dd86ddd121e3ad6189a6e779f3de5f8c12f3834c15ee79b"
WHEEL_SIZE=130142
PROVENANCE="25ce2b486a9632622324ff0bf1e69c51d9d3b191bd972546bbe922aa46691a0f"
GIT_SHA="177bc8a9af84fa3a400c694c975fda731d048279c074e1a93947ce8b067ebb48"
BASE_PY="4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"
WHEELS={
 "future":("1.0.0","future-1.0.0-py3-none-any.whl",491326,"929292d34f5872e70396626ef385ec22355a1fae8ad29e1a734c3e43f9fbc216"),
 "pyloudnorm":("0.2.0","pyloudnorm-0.2.0-py3-none-any.whl",10879,"9bb69afb904f59d007a7f9ba3d75d16fb8aeef35c44d6df822a9f192d69cf13f"),
 "soundfile":("0.14.0","soundfile-0.14.0-py2.py3-none-win_amd64.whl",1021480,"299491d3499460fb1b74bb4bd78b57ffc2d243a5fafa7b6ec1b264875c78453e"),
 "typing-extensions":("4.16.0","typing_extensions-4.16.0-py3-none-any.whl",45571,"481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8")}
FLOOR=2*1024**3
phase="BOOT"

def need(ok,msg):
    if not ok:raise RuntimeError(msg)

def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def plain(p):
    need(p.is_absolute() and p.resolve(strict=True)==p,"canonical path")
    for x in (*reversed(p.parents),p):
        s=x.lstat();need(not stat.S_ISLNK(s.st_mode) and not getattr(s,"st_file_attributes",0)&1024,"reparse denied")
    return p

def read(p,limit=8*1024**2):
    plain(p);need(p.is_file() and 0<p.stat().st_size<=limit,"metadata bound")
    def unique(rows):
        d={}
        for k,v in rows:need(k not in d,"duplicate key");d[k]=v
        return d
    return json.loads(p.read_bytes(),object_pairs_hook=unique)

def private_file(p,size,digest):
    native.verify_private(p);need(p.is_file() and p.stat().st_nlink==1 and p.stat().st_size==size and sha(p)==digest,"file identity")
    return p

def new_dir(p):
    need(not os.path.lexists(p),"previous stage preserved");native.make_private(p);return p

def write_json(p,value):
    with p.open("xb") as f:
        f.write(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode());f.flush();os.fsync(f.fileno())
    native.own_new(p)

def free():need(shutil.disk_usage(root).free>=FLOOR,"space floor")

def git(*args):
    return subprocess.check_output([str(gitexe),"-c","credential.helper=","-c","core.hooksPath=NUL",
        "-c","http.proxy=","-c","http.followRedirects=false","-c","fetch.recurseSubmodules=false",
        "-c","core.autocrlf=false",*map(str,args)],env=env,stderr=subprocess.DEVNULL,timeout=600,
        text=True,encoding="utf-8",errors="strict").strip()

def clean_checkout(folder,pin,tree=None):
    native.verify_private(folder)
    need(git("-C",folder,"rev-parse","HEAD")==pin,"checkout commit")
    if tree:need(git("-C",folder,"rev-parse","HEAD^{tree}")==tree,"checkout tree")
    need(not git("-C",folder,"status","--porcelain","--untracked-files=all"),"checkout dirty")

def copy_verified(src,dst,size,digest):
    private_file(src,size,digest)
    native.verify_private(dst.parent)
    need(not os.path.lexists(dst),"new input destination already exists")
    with src.open("rb") as f,dst.open("xb") as out:
        shutil.copyfileobj(f,out);out.flush();os.fsync(out.fileno())
    native.own_new(dst);private_file(dst,size,digest)
    private_file(src,size,digest)

def checked_stage(stage):
    native.verify_private(stage);clean_checkout(stage/"recipe",STAGE_RECIPE,STAGE_TREE)
    for name in ("h43-started.json","h43-build","candidate-h43.json"):
        need(not os.path.lexists(stage/name),"old attempt reached mutation; preserve")
    marker=stage/"h43-stage-ready.json";manifest=stage/"synthetic-sources.json"
    native.verify_private(marker);native.verify_private(manifest)
    mark=read(marker);sources_hash=sha(manifest)
    need(mark=={"schema":1,"recipe_commit":STAGE_RECIPE,"recipe_tree":STAGE_TREE,
                "sources_sha256":sources_hash,"stage":"complete","activation":"NOT_AUTHORIZED"},
         "original Stage record")
    row=read(manifest)
    need(set(row)=={"schema","recipe_commit","sources","generator","frames","sample_rate"} and
         row["schema"]==1 and row["recipe_commit"]==STAGE_RECIPE and
         row["generator"]=="qa-h42-joint-92/source-only" and row["frames"]==180 and row["sample_rate"]==48000,
         "source manifest identity")
    rows=row["sources"];need(len(rows)==4,"source cardinality")
    fixture=stage/"synthetic-h43";native.verify_private(fixture)
    need(set(p.name for p in fixture.iterdir())=={"camera-a.mp4","camera-b.mp4","stem-a.wav","stem-b.wav"},"fixture membership")
    ids=set()
    for r,name,kind in zip(rows,("camera-a.mp4","camera-b.mp4","stem-a.wav","stem-b.wav"),("video","video","audio","audio")):
        p=fixture/name
        need(set(r)=={"path","kind","sha256","size_bytes"} and r["path"]==str(p) and r["kind"]==kind and
             type(r["size_bytes"]) is int and 0<r["size_bytes"]<=8*1024**2,"source scope")
        private_file(p,r["size_bytes"],r["sha256"])
        st=p.stat();need((st.st_dev,st.st_ino) not in ids,"distinct originals");ids.add((st.st_dev,st.st_ino))
    need(sum(r["size_bytes"] for r in rows)==1302138,"physical Stage byte count")
    inputs={}
    native.verify_private(stage/"delta-wheels");native.verify_private(stage/"core-wheel")
    for _,(_,file,size,digest) in WHEELS.items():
        p=stage/"delta-wheels"/file;private_file(p,size,digest);inputs[file]=(p,size,digest)
    core=stage/"core-wheel"/WHEEL;private_file(core,WHEEL_SIZE,WHEEL_SHA)
    return sha(marker),sources_hash,inputs,core

def acquire_recipe(stage):
    # Reuse local objects; depth 8 covers fix -> merge -> recipe -> Core.
    new_dir(update);new_dir(recipe)
    git("-C",recipe,"init","--template=")
    git("-C",recipe,"fetch","--no-tags","--no-recurse-submodules","--update-shallow","--depth=2",stage/"recipe",STAGE_RECIPE)
    git("-C",recipe,"fetch","--no-tags","--no-recurse-submodules","--depth=8",
        "https://github.com/Montara-Projects/Montara-Core.git",RECIPE)
    need(git("-C",recipe,"rev-parse","FETCH_HEAD")==RECIPE,"corrected recipe fetch")
    git("-C",recipe,"checkout","--detach",RECIPE)
    for parent,dirs,files in os.walk(recipe,followlinks=False):
        for name in sorted(dirs+files):native.own_new(Path(parent)/name)
    clean_checkout(recipe,RECIPE,TREE)
    need(git("-C",recipe,"rev-parse",CORE+"^{tree}")==CORE_TREE,"protected source tree")
    need(git("-C",recipe,"rev-parse",RECIPE+"^")==MAIN,"fix parent")
    git("-C",recipe,"merge-base","--is-ancestor",CORE,"HEAD")
    git("-C",recipe,"merge-base","--is-ancestor",STAGE_RECIPE,"HEAD")
    need(not git("-C",recipe,"diff","--name-only",CORE,"HEAD","--","src","pyproject.toml","README.md"),"runtime diff")
    need(git("-C",recipe,"diff","--name-only",STAGE_RECIPE,"HEAD")=="release/companion-h4.3/prepare.py",
         "unexpected recipe delta")
    native.verify_private(here/"protected-bundle-manifest.json")
    need(sha(here/"protected-bundle-manifest.json")==PROVENANCE,"protected manifest")
    free()

def run_update(mode,extra=()):
    command=[str(system/"System32/WindowsPowerShell/v1.0/powershell.exe"),"-NoProfile","-File",str(here/"update.ps1"),"-Root",str(root),"-RecipeCommit",RECIPE,"-RecipeTree",TREE,"-Mode",mode,*map(str,extra)]
    subprocess.run(command,env=env,check=True,timeout=1800)

def recover(closure,closure_sha):
    global phase
    phase="RELEASE_DECISION";c=Path(closure)
    native.verify_private(c.parent);native.verify_private(c)
    need(len(closure_sha)==64 and sha(c)==closure_sha,"approved external decision digest")
    need(read(c)=={"schema":1,"scope":"private-synthetic-windows","status":"GO_PRIVATE_BUILD",
                   "recipe_commit":RECIPE,"recipe_tree":TREE},"new release decision identity")
    phase="VERIFY_ORIGINAL_STAGE";stage=root/"updates"/STAGE_RECIPE
    before=checked_stage(stage)
    need(not os.path.lexists(update),"new recovery path already exists; preserve")
    print("H43_PRIOR_STAGE=PASS; FAILED_BUILD_PRE_MUTATION=PASS; SOURCES=4; SOURCE_BYTES=1302138",flush=True)
    phase="RECOVERY_RECIPE";acquire_recipe(stage)
    phase="REUSE_INPUTS";marker_sha,sources_sha,inputs,core=before
    delta=new_dir(update/"delta-wheels")
    for name,(p,size,digest) in inputs.items():copy_verified(p,delta/name,size,digest)
    core_folder=new_dir(update/"core-wheel")
    copy_verified(core,core_folder/WHEEL,WHEEL_SIZE,WHEEL_SHA)
    # Original media and manifest stay at original paths.
    write_json(update/"h43-recovery-from.json",{"schema":1,"prior_recipe":STAGE_RECIPE,
       "prior_stage_ready_sha256":marker_sha,"prior_sources_sha256":sources_sha,
       "recipe_commit":RECIPE,"recipe_tree":TREE,"activation":"NOT_AUTHORIZED"})
    need(checked_stage(stage)==before,"original Stage changed")
    print("H43_REUSED_INPUTS=PASS; WHEEL_DOWNLOADS=0; SOURCE_GENERATION=0; CORE_BUILD=0",flush=True)
    phase="BUILD_VERIFY";run_update("Build",("-Approval","FER_APPROVED_H43_PRIVATE_BUILD","-Closure",str(c),"-ClosureSha256",closure_sha))
    phase="POSTCHECK";need(checked_stage(stage)==before,"original Stage changed")
    print("H43_RECOVERY_BUILD_VERIFY=PASS; SESSION=NOT_AUTHORIZED",flush=True)

def main():
    global phase,root,old,update,recipe,here,native,gitexe,env,system
    need(len(sys.argv)==5,"invocation")
    rootarg,approval,closure,closure_sha=sys.argv[1:]
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.version_info[:3]==(3,12,10) and sys.getwindowsversion().build==19045 and not ctypes.windll.shell32.IsUserAnAdmin(),"ordinary Win10 x64")
    root=plain(Path(rootarg));need(root.name=="MontaraV2Lab","baseline root");old=root/"slots"/OLD
    seal=plain(old/"installed.json");need(sha(seal)==SEAL,"baseline seal");record=read(seal)
    py=plain(old/"venv/Scripts/python.exe");need(Path(sys.executable).resolve()==py and Path(sys.prefix).resolve()==old/"venv" and sha(py)==record["files"]["venv/Scripts/python.exe"]["sha256"],"sealed interpreter")
    need(Path(sys._base_executable).resolve()==root/"runtime/python.exe" and sha(root/"runtime/python.exe")==BASE_PY,"base interpreter")
    helper=plain(old/"app/companion_h3_2/native_fs.py");need(sha(helper)==record["files"]["app/companion_h3_2/native_fs.py"]["sha256"],"sealed native helper")
    sys.path.insert(0,str(helper.parent));native=importlib.import_module("native_fs");need(Path(native.__file__).resolve()==helper,"native helper origin")
    for p in (root,old,seal,py,helper,root/"updates",root/"state",root/"state/companion.lock"):
        native.verify_private(p)
    import win32api
    need(ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor))==3 and win32api.GetVolumeInformation(str(root.anchor))[4].upper()=="NTFS","local NTFS")
    need((root/"state/companion.lock").stat().st_size==1,"existing lock")
    gitexe=plain(root/"git/cmd/git.exe");native.verify_private(gitexe);need(sha(gitexe)==GIT_SHA,"private Git")
    system=Path(os.environ["SystemRoot"]);env={k:v for k,v in os.environ.items() if not k.startswith(("GIT_","PYTHON","PIP_")) and k.lower() not in ("http_proxy","https_proxy","all_proxy","no_proxy")}
    env.update(PATH=os.pathsep.join(map(str,(root/"media",root/"runtime",gitexe.parent,system/"System32",system))),HOME=str(root/"home"),USERPROFILE=str(root/"home"),APPDATA=str(root/"appdata"),LOCALAPPDATA=str(root/"localdata"),TEMP=str(root/"tmp"),TMP=str(root/"tmp"),GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0",GIT_OPTIONAL_LOCKS="0",GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="core.autocrlf",GIT_CONFIG_VALUE_0="false")
    update=root/"updates"/RECIPE;recipe=update/"recipe";here=recipe/"release/companion-h4.3"
    free()
    need(approval=="FER_APPROVED_H43_PRIVATE_BUILD","recovery authorization")
    recover(closure,closure_sha)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print("H43_STOP_PHASE="+phase+"; ERROR="+type(e).__name__+"; PRESERVE; NO_RETRY; CONSULT_OWNER",flush=True)
        raise SystemExit(1) from None
'@
    $argsPy=@('-I','-B','-',$root,$Approval,$Closure,$ClosureSha256)
    $source | & $py @argsPy
    Need ($LASTEXITCODE -eq 0) 'recovery stopped'
}catch{
    Write-Output 'H43_BLOCK_STOP; PRESERVE; NO_RETRY; CONSULT_OWNER'
    exit 1
}
