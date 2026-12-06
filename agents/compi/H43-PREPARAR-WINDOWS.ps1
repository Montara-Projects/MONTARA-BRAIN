# H4.3 private preparation. NO Session, no activation, no installation in Stage.
# Run only after the corresponding explicit authorization. Never bypass policy.
[CmdletBinding()]
param(
    [ValidateSet('Stage','Build')][string]$Mode='Stage',
    [Parameter(Mandatory=$true)][string]$Approval,
    [string]$CoreWheel,
    [string]$Closure,
    [string]$ClosureSha256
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
    if($Mode -eq 'Stage'){
        Need ($Approval -ceq 'FER_APPROVED_H43_PRIVATE_PREPARATION' -and !$Closure -and !$ClosureSha256) 'stage authorization'
    }else{
        Need ($Approval -ceq 'FER_APPROVED_H43_PRIVATE_BUILD' -and $Closure -and $ClosureSha256 -cmatch '^[0-9a-f]{64}$') 'build authorization'
    }
    $source=@'
import ctypes, hashlib, importlib, json, os, shutil, stat, subprocess, sys
import urllib.parse, urllib.request, wave
from pathlib import Path
from fractions import Fraction

RECIPE="f066c446a188e3542d598084db088ac7797d9ece"
TREE="edc73bb3e993bc2265db522ca45e7c824a3df7d4"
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
DONORS=(("mix-wrapper-h43","https://github.com/Montara-Projects/Montara.git","7113fd2801558cc31bf9b2c1bfab360c7faa40ca"),
        ("mixer-h43","https://github.com/amehcgracia-byte/ZuckerMixer.git","f15ff91c1b80fc5f157099dcd9451d958d553ae6"))
N=180;RATE=48000;FLOOR=2*1024**3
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

def acquire(folder,url,pin,depth,tree=None):
    if os.path.lexists(folder):
        clean_checkout(folder,pin,tree);return
    new_dir(folder)
    git("-C",folder,"init","--template=")
    git("-C",folder,"fetch","--no-tags","--no-recurse-submodules","--depth="+str(depth),url,pin)
    need(git("-C",folder,"rev-parse","FETCH_HEAD")==pin,"fetched identity")
    git("-C",folder,"checkout","--detach",pin)
    for parent,dirs,files in os.walk(folder,followlinks=False):
        for name in sorted(dirs+files):native.own_new(Path(parent)/name)
    clean_checkout(folder,pin,tree);free()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):raise RuntimeError("redirect denied")

def get(url,host,limit):
    u=urllib.parse.urlsplit(url)
    need(u.scheme=="https" and u.hostname==host and not u.username and not u.password and not u.fragment and u.port in (None,443),"acquisition URL")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(urllib.request.Request(url,headers={"User-Agent":"Montara-H43-private-stage/1"}),timeout=45) as f:
        need(f.geturl()==url,"acquisition redirect");data=f.read(limit+1)
    need(len(data)<=limit,"acquisition bound");return data

def acquire_wheels(folder,plan):
    need(set(plan["additional"])==set(WHEELS),"wheel closure")
    for name,(version,file,size,digest) in WHEELS.items():
        row=plan["additional"][name]
        need((row["version"],row["file"],row["bytes"],row["sha256"])==(version,file,size,digest),"wheel plan pin")
        p=folder/file
        if os.path.lexists(p):private_file(p,size,digest);continue
        meta=json.loads(get("https://pypi.org/pypi/"+name+"/"+version+"/json","pypi.org",2*1024**2))
        matches=[x for x in meta["urls"] if x["filename"]==file and x["size"]==size and x["digests"]["sha256"]==digest and x["packagetype"]=="bdist_wheel" and not x.get("yanked")]
        need(len(matches)==1,"PyPI exact file missing")
        raw=get(matches[0]["url"],"files.pythonhosted.org",size)
        need(len(raw)==size and hashlib.sha256(raw).hexdigest()==digest,"wheel download mismatch")
        with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        native.own_new(p);private_file(p,size,digest)
    print("H43_FOUR_DELTA_WHEELS=PASS; BYTES=1569256",flush=True)

def import_core(path):
    dest=update/"core-wheel"/WHEEL
    if os.path.lexists(dest):private_file(dest,WHEEL_SIZE,WHEEL_SHA);return True
    if not path:return False
    p=Path(path);native.verify_private(p.parent)
    private_file(p,WHEEL_SIZE,WHEEL_SHA);need(p.name==WHEEL,"wheel filename")
    folder=dest.parent
    if not folder.exists():new_dir(folder)
    else:native.verify_private(folder)
    with p.open("rb") as src,dest.open("xb") as out:
        shutil.copyfileobj(src,out);out.flush();os.fsync(out.fileno())
    native.own_new(dest);private_file(dest,WHEEL_SIZE,WHEEL_SHA);return True

def make_video(p,cam):
    # Source generator from QA #92 gate.py, not its montage or validation.
    w,h=640,360
    raw=bytearray()
    for i in range(N):
        y=np.full((h,w),105,dtype=np.uint8)
        y[30:70,20+i:90+i]=170
        for bit in range(9):y[140:220,40+bit*62:80+bit*62]=220 if (i+cam*256)&(1<<bit) else 32
        raw.extend(y.tobytes());raw.extend(bytes([128])*(w*h//2))
    subprocess.run([str(ff),"-v","error","-nostdin","-n","-f","rawvideo","-pix_fmt","yuv420p","-s","640x360","-r","30","-i","pipe:0","-f","lavfi","-i",f"sine=frequency={443+cam*100}:sample_rate=48000:duration=6","-map","0:v:0","-map","1:a:0","-c:v","libx264","-threads","2","-g","60","-crf","17","-pix_fmt","yuv420p","-c:a","aac","-shortest","-movflags","+faststart",str(p)],input=bytes(raw),check=True,timeout=90,env=env,stderr=subprocess.DEVNULL)

def stem(p,hz,phase):
    t=np.arange(N*1600)/RATE
    envelope=.10+.07*(1+np.sin(2*np.pi*1.7*t+phase))
    samples=np.rint(32767*envelope*np.sin(2*np.pi*hz*t)).astype("<i2")
    with p.open("xb") as stream,wave.open(stream,"wb") as f:
        f.setparams((1,2,RATE,0,"NONE","not compressed"));f.writeframes(samples.tobytes())

def source_rows(folder):
    names=("camera-a.mp4","camera-b.mp4","stem-a.wav","stem-b.wav")
    rows=[];ids=set()
    for i,name in enumerate(names):
        p=folder/name;native.verify_private(p);st=p.stat()
        need(st.st_nlink==1 and (st.st_dev,st.st_ino) not in ids and 0<st.st_size<=8*1024**2,"source identity/bounds")
        ids.add((st.st_dev,st.st_ino))
        if i<2:
            probe=json.loads(subprocess.check_output([str(fp),"-v","error","-select_streams","v:0","-show_streams","-of","json",str(p)],env=env,timeout=30,stderr=subprocess.DEVNULL))["streams"]
            need(len(probe)==1,"camera stream")
            s=probe[0]
            need(s["codec_name"]=="h264" and (s["width"],s["height"])==(640,360) and Fraction(s["avg_frame_rate"])==30 and int(s["nb_frames"])==N and Fraction(s["duration_ts"])*Fraction(s["time_base"])==6,"camera metadata")
        else:
            with wave.open(str(p),"rb") as w:need((w.getnchannels(),w.getsampwidth(),w.getframerate(),w.getnframes())==(1,2,RATE,N*1600),"stem metadata")
        rows.append({"path":str(p),"kind":"video" if i<2 else "audio","sha256":sha(p),"size_bytes":st.st_size})
    need(sum(r["size_bytes"] for r in rows)<=16*1024**2,"source total");return rows

def run_update(mode,extra=()):
    command=[str(system/"System32/WindowsPowerShell/v1.0/powershell.exe"),"-NoProfile","-File",str(here/"update.ps1"),"-Root",str(root),"-RecipeCommit",RECIPE,"-RecipeTree",TREE,"-Mode",mode,*map(str,extra)]
    subprocess.run(command,env=env,check=True,timeout=1800)

def stage(core_input):
    global phase,np,ff,fp
    phase="ACQUIRE_RECIPE";new_dir(update)
    acquire(recipe,"https://github.com/Montara-Projects/Montara-Core.git",RECIPE,2,TREE)
    need(git("-C",recipe,"rev-parse",CORE+"^{tree}")==CORE_TREE,"protected source tree")
    git("-C",recipe,"merge-base","--is-ancestor",CORE,"HEAD")
    need(not git("-C",recipe,"diff","--name-only",CORE,"HEAD","--","src","pyproject.toml","README.md"),"runtime diff")
    native.verify_private(here/"protected-bundle-manifest.json");need(sha(here/"protected-bundle-manifest.json")==PROVENANCE,"protected manifest")
    plan=read(here/"wheel-plan.json")
    need((plan["core_commit"],plan["core_tree"],plan["core_manifest_sha256"])==(CORE,CORE_TREE,PROVENANCE),"protected plan")
    phase="ACQUIRE_DELTA";acquire_wheels(new_dir(update/"delta-wheels"),plan)
    phase="ACQUIRE_DONORS";native.verify_private(root/"checkouts")
    for name,url,pin in DONORS:acquire(root/"checkouts"/name,url,pin,1)
    phase="CUSTODY";core_ready=import_core(core_input)
    phase="PLAN";run_update("Plan")
    # Plan checks the full old slot, old wheels, actual private AV tools and donor pins.
    phase="SYNTHETIC_SOURCES";ff=root/"media/ffmpeg.exe";fp=root/"media/ffprobe.exe"
    private_file(ff,110590976,"ed8f66cb877087a96f5bbb40a2944f0e764f2ad8870d5cb647360d912e62bc07")
    private_file(fp,110374912,"df0199f606faa88e9ad192732a7c3987acfb647663534c297772e17730611a08")
    import numpy as np
    need(Path(np.__file__).resolve().is_relative_to(old/"venv/Lib/site-packages") and np.__version__=="1.26.4","sealed NumPy")
    fixture=new_dir(update/"synthetic-h43")
    make_video(fixture/"camera-a.mp4",0);native.own_new(fixture/"camera-a.mp4");free()
    make_video(fixture/"camera-b.mp4",1);native.own_new(fixture/"camera-b.mp4");free()
    stem(fixture/"stem-a.wav",181,0);native.own_new(fixture/"stem-a.wav")
    stem(fixture/"stem-b.wav",739,1);native.own_new(fixture/"stem-b.wav")
    rows=source_rows(fixture);free()
    write_json(update/"synthetic-sources.json",{"schema":1,"recipe_commit":RECIPE,"sources":rows,"generator":"qa-h42-joint-92/source-only","frames":N,"sample_rate":RATE})
    write_json(update/"h43-stage-ready.json",{"schema":1,"recipe_commit":RECIPE,"recipe_tree":TREE,"sources_sha256":sha(update/"synthetic-sources.json"),"stage":"complete","activation":"NOT_AUTHORIZED"})
    print("H43_SYNTHETIC_4=PASS; FRAMES=180; STEM_SAMPLES=288000; SOURCE_BYTES="+str(sum(r["size_bytes"] for r in rows)),flush=True)
    print("H43_CORE_WHEEL="+("PASS" if core_ready else "MISSING"),flush=True)
    print("H43_STAGE=PASS; INSTALL=0; CORE_BUILD=0; MIX=0; EXPORT=0; WAN=0",flush=True)

def build(core_input,closure,closure_sha):
    global phase
    phase="VERIFY_STAGE";native.verify_private(update);clean_checkout(recipe,RECIPE,TREE)
    marker=read(update/"h43-stage-ready.json");native.verify_private(update/"h43-stage-ready.json")
    need(marker=={"schema":1,"recipe_commit":RECIPE,"recipe_tree":TREE,"sources_sha256":sha(update/"synthetic-sources.json"),"stage":"complete","activation":"NOT_AUTHORIZED"},"stage identity")
    native.verify_private(update/"synthetic-sources.json")
    sources=read(update/"synthetic-sources.json")["sources"]
    need(len(sources)==4,"fixture cardinality")
    for row,name,kind in zip(sources,("camera-a.mp4","camera-b.mp4","stem-a.wav","stem-b.wav"),("video","video","audio","audio")):
        p=update/"synthetic-h43"/name;need(row["path"]==str(p) and row["kind"]==kind,"source scope")
        private_file(p,row["size_bytes"],row["sha256"])
    phase="RELEASE_DECISION";c=Path(closure);native.verify_private(c.parent);native.verify_private(c)
    need(len(closure_sha)==64 and sha(c)==closure_sha,"approved external decision digest")
    need(read(c)=={"schema":1,"scope":"private-synthetic-windows","status":"GO_PRIVATE_BUILD","recipe_commit":RECIPE,"recipe_tree":TREE},"release decision identity")
    phase="CUSTODY";need(import_core(core_input),"exact protected wheel missing; no local rebuild")
    phase="BUILD_VERIFY";run_update("Build",("-Approval","FER_APPROVED_H43_PRIVATE_BUILD","-Closure",str(c),"-ClosureSha256",closure_sha))
    print("H43_BUILD_VERIFY_BLOCK=PASS; SESSION=NOT_AUTHORIZED",flush=True)

def main():
    global phase,root,old,update,recipe,here,native,gitexe,env,system
    need(len(sys.argv)==7,"invocation")
    mode,rootarg,approval,core_input,closure,closure_sha=sys.argv[1:]
    core_input,closure,closure_sha=("" if x=="-" else x for x in (core_input,closure,closure_sha))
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
    if mode=="Stage":
        need(approval=="FER_APPROVED_H43_PRIVATE_PREPARATION" and not closure and not closure_sha,"stage authorization")
        stage(core_input)
    elif mode=="Build":
        need(approval=="FER_APPROVED_H43_PRIVATE_BUILD" and closure and closure_sha,"build authorization")
        build(core_input,closure,closure_sha)
    else:raise RuntimeError("unsupported mode")

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print("H43_STOP_PHASE="+phase+"; ERROR="+type(e).__name__+"; PRESERVE; NO_RETRY; CONSULT_OWNER",flush=True)
        raise SystemExit(1) from None
'@
    # Use nonempty sentinels: native argv in PS5.1 drops empty strings.
    if(!$CoreWheel){$CoreWheel='-'}
    if(!$Closure){$Closure='-'}
    if(!$ClosureSha256){$ClosureSha256='-'}
    $argsPy=@('-I','-B','-',$Mode,$root,$Approval,$CoreWheel,$Closure,$ClosureSha256)
    $source | & $py @argsPy
    Need ($LASTEXITCODE -eq 0) 'stage/build stopped'
}catch{
    Write-Output 'H43_BLOCK_STOP; PRESERVE; NO_RETRY; CONSULT_OWNER'
    exit 1
}
