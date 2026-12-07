"""H4.3 Session04: exact accepted MIX consent + Session03 handoff + new namespace.
Private attended continuation only, no installation or change to sealed slot.
Externally pin this ASCII source before executing with the sealed interpreter.
"""
import argparse
import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import time

MANIFEST="b11b73e15d317f3afed457f47f57470ebf6977525c1887e4f02f4e71ad82d73a"
SEAL="05cf6a600ec5808f02ba464c680aa523e140a9b3cb9311d7048de27eb8d171c4"
WAIT_MS=120000
BASE_PHYSICAL="f6319d566d975c1c9f2d3fe1c6f24dd4a5aac33c"
BASE_COMPOSITION="8689d453f165b4b0780c53b21cf29eea3931bd31"
BASE_BRIDGE="9249428c39253753ef92ce3bc53b669d16fb725c"
CONSENT_BRIDGE="8eac8b9d8781ec75db23fdd78ebb9ab986738fd6"
CONSENT_COMPOSITION="adcbe9e3bf1470a1143400150fd4267d763bc748"
# Fixed source, never fetched at runtime or supplied by the browser/operator.
BRIDGE04="\"use strict\";\n// Thin adapter for the existing authenticated opener. Call handle(event)\n// before the old ceremony's media-phase switch; no second listener/handshake.\n// No local RPC media operation is callable directly by the owner window.\nclass FrameOwnerBridge{\n  constructor({origin,popup,channel,scope,rpc,send,player,askPreview,onStop,askMix=null,askExport=null,cancelMixConsent=null}){\n    Object.assign(this,{origin,popup,channel,scope,rpc,send,player,askPreview,onStop,askMix,askExport,cancelMixConsent});\n    this.phase=\"media\";this.serial=0;this.choice=null;\n  }\n  fields(o,keys){return o&&typeof o===\"object\"&&!Array.isArray(o)&&Object.keys(o).sort().join(\",\")===keys.slice().sort().join(\",\");}\n  equalScope(s){return this.fields(s,[\"owner\",\"project\",\"device\",\"origin\",\"environment\"])&&\n    Object.keys(this.scope).every(k=>s[k]===this.scope[k]);}\n  correlation(b){return this.equalScope(b.scope)&&typeof b.recipe_revision_id===\"string\"&&\n    /^[0-9a-f]{64}$/.test(b.snapshot_sha256);}\n  same(b){return this.choice&&this.correlation(b)&&b.recipe_revision_id===this.choice.recipe_revision_id&&\n    b.snapshot_sha256===this.choice.snapshot_sha256;}\n  async stop(reason=null){\n    if(this.phase===\"stop\")return;\n    this.phase=\"stop\";++this.serial;\n    if(this.cancelMixConsent)this.cancelMixConsent();\n    await this.player.stop();\n    // Only local, bounded diagnostic. The wire STOP contract is unchanged.\n    this.onStop([\"MIX_REQUEST\",\"MIX_CONSENT\",\"MIX_PREPARE_RPC\",\"MIX_READY\",\n      \"MIX_ASSIGNMENT\",\"MIX_ASSIGN_RPC\",\"MIX_RESULT\"].includes(reason)?reason:null);\n  }\n  async handle(event){\n    const m=event.data;\n    if(event.source!==this.popup||event.origin!==this.origin||!this.fields(m,[\"v\",\"channel\",\"type\",\"body\"])||\n      m.v!==1||m.channel!==this.channel)return false;\n    if(![\"preview-request\",\"preview-stop\",\"prepare-export\",\"assignment\",\"prepare-mix\",\"mix-assignment\",\"stop\"].includes(m.type))return false;\n    const b=m.body;\n    try{\n      if(m.type===\"stop\"){await this.stop();return true;}\n      if(m.type===\"preview-request\"&&this.phase===\"media\"){\n        if(!this.fields(b,[\"scope\",\"recipe_revision_id\",\"snapshot_sha256\",\"snapshot\"])||!this.correlation(b))\n          throw Error(\"PREVIEW_REQUEST\");\n        this.choice={scope:b.scope,recipe_revision_id:b.recipe_revision_id,snapshot_sha256:b.snapshot_sha256};\n        const serial=++this.serial;this.phase=\"preview-pending\";\n        // askPreview is the LOCAL explicit approval, never data from owner.\n        const consent=await this.askPreview(this.choice);\n        if(serial!==this.serial)return true;\n        if(consent!==true)throw Error(\"PREVIEW_CONSENT\");\n        this.phase=\"preview-opening\";await this.player.open(b,true);\n        if(serial!==this.serial)return true;\n        this.phase=\"preview-active\";return true;\n      }\n      if(m.type===\"preview-stop\"&&[\"preview-pending\",\"preview-opening\",\"preview-active\"].includes(this.phase)){\n        if(!this.fields(b,[\"scope\",\"recipe_revision_id\",\"snapshot_sha256\"])||!this.same(b))\n          throw Error(\"PREVIEW_STOP\");\n        const before=this.phase;++this.serial;this.phase=\"preview-closing\";\n        if(before!==\"preview-pending\"&&await this.player.stop()!==true)throw Error(\"PREVIEW_CLOSE\");\n        this.phase=\"media\";this.send(\"preview-stopped\",this.choice);this.choice=null;return true;\n      }\n      if(m.type===\"prepare-mix\"&&this.phase===\"media\"&&this.player.closed){\n        if(!this.fields(b,[\"scope\",\"mix_revision_id\",\"mix_plan_sha256\"])||!this.equalScope(b.scope)||\n           !/^[0-9a-f]{64}$/.test(b.mix_plan_sha256)||typeof b.mix_revision_id!==\"string\")throw Error(\"MIX_REQUEST\");\n        this.mixChoice=b;this.phase=\"mix-preparing\";\n        if(typeof this.askMix!==\"function\"||await this.askMix(b)!==true||this.phase!==\"mix-preparing\")throw Error(\"MIX_CONSENT\");\n        let r;\n        try{r=await this.rpc(\"prepare-mix\",{...b,local_consent:true});}\n        catch{throw Error(\"MIX_PREPARE_RPC\");}\n        if(this.phase!==\"mix-preparing\")return true;\n        if(r.type!==\"mix-ready\"||!this.fields(r.body,[\"scope\",\"mix_revision_id\",\"mix_plan_sha256\"])||\n          !this.equalScope(r.body.scope)||r.body.mix_revision_id!==b.mix_revision_id||\n          r.body.mix_plan_sha256!==b.mix_plan_sha256)throw Error(\"MIX_READY\");\n        this.phase=\"mix-ready\";this.send(\"mix-ready\",r.body);return true;\n      }\n      if(m.type===\"mix-assignment\"&&this.phase===\"mix-ready\"){\n        if(!this.fields(b,[\"scope\",\"mix_revision_id\",\"mix_plan_sha256\",\"ref\",\"request_id\"])||\n          !this.equalScope(b.scope)||b.mix_revision_id!==this.mixChoice.mix_revision_id||\n          b.mix_plan_sha256!==this.mixChoice.mix_plan_sha256)throw Error(\"MIX_ASSIGNMENT\");\n        this.phase=\"mix-running\";let r;\n        try{r=await this.rpc(\"mix-assignment\",b);}\n        catch{throw Error(\"MIX_ASSIGN_RPC\");}\n        if(this.phase!==\"mix-running\")return true;\n        if(r.type!==\"mix-result\"||!this.fields(r.body,[\"scope\",\"ref\",\"status\",\"receipt_sha256\",\"binding\"])||\n           !this.equalScope(r.body.scope)||r.body.status!==\"succeeded\"||\n           !this.fields(r.body.binding,[\"representation_id\",\"mix_revision_id\",\"mix_plan_sha256\",\"sha256\",\"size_bytes\"])||\n           r.body.binding.mix_revision_id!==b.mix_revision_id||r.body.binding.mix_plan_sha256!==b.mix_plan_sha256)\n           throw Error(\"MIX_RESULT\");\n        this.mixChoice=null;this.phase=\"media\";this.send(\"mix-result\",r.body);return true;\n      }\n      if(m.type===\"prepare-export\"&&this.phase===\"media\"&&this.player.closed){\n        if(!this.fields(b,[\"scope\",\"recipe_revision_id\",\"snapshot_sha256\"])||!this.correlation(b))\n          throw Error(\"EXPORT_REQUEST\");\n        this.choice=b;this.phase=\"preparing\";\n        let local=b;\n        if(this.askExport!==null){\n          if(await this.askExport(b)!==true||this.phase!==\"preparing\")throw Error(\"EXPORT_CONSENT\");\n          local={...b,local_consent:true};\n        }\n        const r=await this.rpc(\"prepare-export\",local);\n        if(this.phase!==\"preparing\")return true;\n        if(r.type!==\"export-ready\"||!this.fields(r.body,[\"scope\",\"recipe_revision_id\",\"snapshot_sha256\"])||\n          !this.same(r.body))throw Error(\"EXPORT_READY\");\n        this.phase=\"ready\";this.send(\"export-ready\",r.body);return true;\n      }\n      if(m.type===\"assignment\"&&this.phase===\"ready\"){\n        if(!this.fields(b,[\"scope\",\"recipe_revision_id\",\"snapshot_sha256\",\"ref\",\"request_id\"])||!this.same(b))\n          throw Error(\"EXPORT_ASSIGNMENT\");\n        this.phase=\"running\";const r=await this.rpc(\"assignment\",b);\n        if(this.phase!==\"running\")return true;\n        if(r.type!==\"result\")throw Error(\"EXPORT_RESULT\");\n        this.phase=\"result\";this.send(\"result\",r.body);return true;\n      }\n      throw Error(\"FRAME_PHASE\");\n    }catch(error){await this.stop(error?.message);return true;}\n  }\n}\n\n/* Native attended MIX consent. One exact pending choice, no browser modal,\n   no owner approval path and no work or RPC inside this component. */\nclass LocalMixConsent {\n  constructor({panel,summary,approve,deny,alive,clock=()=>performance.now(),budget=30000}){\n    Object.assign(this,{panel,summary,approve,deny,alive,clock,budget});\n    this.pending=null;\n    this.approve.addEventListener(\"click\",event=>this.decide(event,true));\n    this.deny.addEventListener(\"click\",event=>this.decide(event,false));\n    this.hide();\n  }\n  hide(){this.panel.hidden=true;this.approve.disabled=true;this.deny.disabled=true;this.summary.textContent=\"\";}\n  ask(choice){\n    if(this.pending||!this.alive())return Promise.resolve(false);\n    this.summary.textContent=\"Revision \"+choice.mix_revision_id.slice(0,8)+\" / plan \"+choice.mix_plan_sha256.slice(0,12)+\n      \". Autoriza solo esta revision y los originales ya consentidos. No se subiran archivos.\";\n    this.panel.hidden=false;this.approve.disabled=false;this.deny.disabled=false;\n    const until=this.clock()+this.budget;\n    return new Promise(resolve=>{\n      this.pending={resolve,until,timer:setTimeout(()=>this.finish(false),this.budget)};\n    });\n  }\n  decide(event,approved){\n    if(!this.pending||!event.isTrusted||document.visibilityState!==\"visible\"||!document.hasFocus())return;\n    this.finish(approved===true&&this.alive()&&this.clock()<this.pending.until);\n  }\n  finish(approved){\n    const p=this.pending;if(!p)return;\n    this.pending=null;clearTimeout(p.timer);this.hide();p.resolve(approved===true);\n  }\n  cancel(){this.finish(false);}\n}\n"
LOCAL_ASSETS04="def local_assets(h41_folder,local_folder,origin,*,native_platform=None,source_labels=None):\n    \"\"\"Derive only local transport/presentation glue, preserve HMAC and pairing.\n    The exact origin comes from trusted LAB config and is never wildcard.\n    \"\"\"\n    parsed=urlsplit(origin)\n    native=native_platform in (\"win32\",\"darwin\") and native_platform==sys.platform\n    check((native_platform is None or native) and parsed.scheme==\"https\" and\n          (native or parsed.hostname in (\"localhost\",\"127.0.0.1\",\"montara.test\")) and\n          bool(parsed.hostname) and parsed.username is None and parsed.password is None and\n          origin==\"https://\"+parsed.netloc and not parsed.path and not parsed.query and not parsed.fragment,\n          \"exact synthetic HTTPS owner required\")\n    base=pinned_bytes(Path(h41_folder)/\"local.js\",H41_BLOBS[\"local.js\"]).decode()\n    base=exact_replace(base,'let key,channel,origin,popup,seq=0,phase=\"idle\",busy=false,timer=null,pending=null,linkTimer=null;',\n      'let key,channel,origin,popup,seq=0,phase=\"idle\",busy=false,timer=null,pending=null,linkTimer=null;\\\\nlet integrated=null,localPlayer=null;'.replace(\"\\\\n\",\"\\n\"))\n    base=exact_replace(base,'need(url.protocol===\"https:\"&&url.origin===origin&&!url.port);',\n      'need(url.protocol===\"https:\"&&url.origin===origin&&origin==='+json.dumps(origin)+');')\n    base=exact_replace(base,'window.open(origin+\"/pairing-auto\",\"_blank\")','window.open(origin+\"/h42/\",\"_blank\")')\n    label={\"win32\":\"Companion Windows\",\"darwin\":\"Companion Mac\"}.get(native_platform,\"Companion laboratorio Linux\")\n    base=base.replace(\"Companion Windows\",label)\n    base=exact_replace(base,'  if(m.type===\"stop\"){stop(new LocalStop(\"OWNER_STOP\",phase),false);return;}',\n      '''  if(phase===\"media\"&&integrated){\n    if(await integrated.handle(event))return;\n    stop();return;\n  }\n  if(m.type===\"stop\"){stop(new LocalStop(\"OWNER_STOP\",phase),false);return;}''')\n    base=exact_replace(base,'pending=null;phase=\"media\";send(r);$(\"status\").textContent=\"Originales registrados sin subir archivos. Esperando el trabajo de Montara.\";',\n      '''pending=null;phase=\"media\";\n    localPlayer=new LocalPreview({rpc,audio:$(\"preview-audio\"),video:$(\"preview-video\"),\n        alive:()=>phase===\"media\"&&popup&&!popup.closed,\n        report:(kind,body)=>{\n          if(kind===\"preview-ready\"){\n            $(\"preview-controls\").hidden=false;$(\"preview-seek\").max=String(localPlayer.frames-1);\n          }\n          if(kind===\"preview-state\"){\n            $(\"preview-seek\").value=String(body.frame);\n            if(body.state===\"stopped\")$(\"preview-controls\").hidden=true;\n          }\n          send(message(kind,body));\n        }});\n    integrated=new FrameOwnerBridge({origin,popup,channel,scope:r.body.scope,rpc,player:localPlayer,\n        askPreview:async()=>window.confirm(\"Autorizar esta previa local de la revisi\u00f3n guardada\"),\n        askMix:async()=>window.confirm(\"Autorizar esta revisi\u00f3n de mezcla local\"),\n        askExport:async()=>window.confirm(\"Autorizar el montaje local de la misma revisi\u00f3n de previa\"),\n        onStop:()=>stop(new LocalStop(\"LOCAL_STATE\",phase)),\n        send:(kind,body)=>{\n          send(message(kind,body));\n          if(kind===\"mix-result\")$(\"status\").textContent=\"M\u00e1ster PCM real y recibo confirmados.\";\n          if(kind===\"result\"){\n            phase=\"result\";$(\"status\").textContent=\"MP4 local y recibo confirmados.\";\n            rpc(\"delivered\",{}).catch(()=>{});\n          }\n        }});\n    send(r);$(\"status\").textContent=\"Cuatro originales registrados. Mezcla y montaje s\u00f3lo locales.\";''')\n    # Native attended MIX requires a real click in the local document,\n    # not a modal opened asynchronously from a cross-origin message.\n    if native:\n        base=exact_replace(base,'let integrated=null,localPlayer=null;',\n                           'let integrated=null,localPlayer=null,localMixConsent=null;')\n        base=exact_replace(base,'    integrated=new FrameOwnerBridge({origin,popup,channel,scope:r.body.scope,rpc,player:localPlayer,',\n          '''    localMixConsent=new LocalMixConsent({panel:$(\"mix-local-consent\"),summary:$(\"mix-local-summary\"),\n        approve:$(\"mix-local-approve\"),deny:$(\"mix-local-deny\"),\n        alive:()=>phase===\"media\"&&popup&&!popup.closed&&integrated?.phase===\"mix-preparing\"});\n    integrated=new FrameOwnerBridge({origin,popup,channel,scope:r.body.scope,rpc,player:localPlayer,''')\n        base=exact_replace(base,'askMix:async()=>window.confirm(\"Autorizar esta revisi\u00f3n de mezcla local\"),',\n          'askMix:b=>localMixConsent.ask(b),cancelMixConsent:()=>localMixConsent.cancel(),')\n        base=exact_replace(base,'onStop:()=>stop(new LocalStop(\"LOCAL_STATE\",phase)),',\n          '''onStop:reason=>{\n          stop(new LocalStop(\"LOCAL_STATE\",phase));\n          if(reason)$(\"status\").textContent+=\" Diagnostico local: \"+reason+\".\";\n        },''')\n    # Preserve the accepted one response + hashed inline JS technique.\n    base=exact_replace(base,\"boot();\",'''\n$(\"preview-play\").addEventListener(\"click\",()=>{if(localPlayer?.ready)localPlayer.play().catch(()=>stop());});\n$(\"preview-pause\").addEventListener(\"click\",()=>{if(localPlayer?.ready)localPlayer.pause();});\n$(\"preview-seek\").addEventListener(\"change\",()=>{if(localPlayer?.ready)localPlayer.seekFrame(Number($(\"preview-seek\").value)).catch(()=>stop());});\nboot();''')\n    script=\"\\n\".join([(Path(local_folder)/\"preview-player.js\").read_text(),\n                      BRIDGE04,base]).encode()\n    html=pinned_bytes(Path(h41_folder)/\"local.html\",H41_BLOBS[\"local.html\"]).decode()\n    html=exact_replace(html,\"Se utilizar\u00e1n s\u00f3lo los tres originales hist\u00f3ricos: c\u00e1mara A, c\u00e1mara B y audio maestro. No se subir\u00e1n los archivos.\",\n        \"Se utilizar\u00e1n dos c\u00e1maras y dos pistas PCM sint\u00e9ticas consentidas. El m\u00e1ster ser\u00e1 derivado por Mixer. No se subir\u00e1n archivos.\")\n    if source_labels is not None:\n        from html import escape\n        from local import locator\n        check(native and type(source_labels) is tuple and len(source_labels)==4,\"local selection labels\")\n        labels=\"\".join(\"<li>\"+escape(locator(name))+\"</li>\" for name in source_labels)\n        html=exact_replace(html,\"No se subir\u00e1n archivos.\",\"No se subir\u00e1n archivos.</p><ul>\"+labels+\"</ul><p>Confirma estos cuatro archivos y el destino local.\")\n    html=exact_replace(html,'<p id=\"result\"></p>','''<section id=\"preview-controls\" hidden>\n<h2>Previa local</h2><video id=\"preview-video\" muted preload=\"auto\"></video><audio id=\"preview-audio\" preload=\"auto\"></audio>\n<button id=\"preview-play\">Reproducir</button><button id=\"preview-pause\">Pausa</button>\n<label>Fotograma <input id=\"preview-seek\" type=\"range\" min=\"0\" max=\"0\" value=\"0\" step=\"1\"></label>\n</section><p id=\"result\"></p>''')\n    if native:\n        html=exact_replace(html,'<p id=\"result\"></p>', '''<section id=\"mix-local-consent\" hidden>\n<h2>Autorizar mezcla local</h2><p id=\"mix-local-summary\"></p>\n<button id=\"mix-local-approve\" disabled>Autorizar esta mezcla</button>\n<button id=\"mix-local-deny\" disabled>Cancelar mezcla</button></section><p id=\"result\"></p>''')\n    check(b\"</script\" not in script.lower() and b\"\\r\" not in script,\"invalid inline assets\")\n    raw=exact_replace(html,'<script src=\"/app.js\" defer></script>','<script>'+script.decode()+'</script>').encode()\n    return {\"/\":(raw,\"text/html; charset=utf-8\")},base64.b64encode(hashlib.sha256(script).digest()).decode()"
PHYSICAL04="class NativePhysical04:\n    \"\"\"No historic credential reuse, no web paths, no new authority.\"\"\"\n    def __init__(self,accepted,*,root,config):\n        check(sys.platform in (\"win32\",\"darwin\") and sys.flags.isolated and sys.flags.dont_write_bytecode,\n              \"native isolated interpreter\")\n        if sys.platform==\"win32\":\n            import ctypes\n            check(platform.machine().lower()==\"amd64\" and sys.getwindowsversion().build==19045 and\n                  not ctypes.windll.shell32.IsUserAnAdmin(),\"ordinary Windows x64 profile\")\n        else:\n            check(platform.machine()==\"arm64\" and os.getuid()!=0,\"ordinary Mac ARM64 profile\")\n        self.service=config_shape(config,int(time.time()),target=sys.platform)\n        self.accepted=accepted;self.config=config\n        self.root=private(root);self.state=private(root/\"state\").path\n        if sys.platform==\"win32\":\n            import win32api\n            check(ctypes.windll.kernel32.GetDriveTypeW(str(root.anchor))==3 and\n                  win32api.GetVolumeInformation(str(root.anchor))[4].upper()==\"NTFS\",\n                  \"local NTFS required\")\n        else:\n            import plistlib,subprocess\n            device=subprocess.check_output([\"/bin/df\",\"-P\",str(root)],text=True,timeout=10).splitlines()[-1].split()[0]\n            fs=plistlib.loads(subprocess.check_output([\"/usr/sbin/diskutil\",\"info\",\"-plist\",device],timeout=10))\n            check(fs.get(\"FilesystemType\")==\"apfs\",\"local APFS required\")\n        self.profiles=private(root/\"wan-profiles\")\n        self.trust=private(root/\"h43-trust\").path\n        self.folder=self.profiles.path/\"h43-physical-04\"\n        self.export=root/\"h43-export-04\"\n        self.environment=config[\"environment\"];self.origin=config[\"origin\"]\n        self.host,self.port,self.close_at=config[\"host\"],config[\"port\"],config[\"close_at\"]\n        self.owner,self.project=config[\"owner\"],config[\"project\"]\n        self.sources=checked_sources(config[\"sources\"])\n        # Stable state/lock, same local volume, no fallback on publication.\n        private_file(self.state/\"companion.lock\")\n        check((self.state/\"companion.lock\").stat().st_size==1 and\n              private(self.state).identity[0]==self.root.identity[0],\"stable installation state\")\n        self.scope=None;self.choice=None;self.profile=None;self.invite=None\n        with installation_lock(private(self.state)):\n            self.fresh()\n        window_anchors(self.trust,config[\"anchors\"],self.close_at)\n        check_workspace_path_budget(self.state/\"w\"/\"00000000-0000-4000-8000-000000000000\")\n        # Concrete known MIX descendants; do not assume LongPathsEnabled.\n        worker=self.state/(\"0\"*64)/\"mix-attempts\"/\"00000000-0000-4000-8000-000000000000\"/\"worker\"\n        for relative in (\"mix/pcm-artifacts/song_01_master.wav\",\"master-manifest.json\",\n                         \"donor/mixer_adapter/single_song.py\",\"tracks/track-0.wav\",\n                         \"state\",\"home/Local\"):\n            check_windows_path_budget(worker/relative)\n    def fresh(self):\n        continuation_fresh(self)\n        check(not os.path.lexists(self.folder) and not os.path.lexists(self.export),\"previous attempt preserved\")\n    def probe(self,body):\n        self.accepted.stop_need(body[\"owner\"]==self.owner and body[\"project\"]==self.project,\"SCOPE_MISMATCH\")\n        self.accepted.stop_need(self.close_at-time.time()>360,\"PROBE_WINDOW\")\n        with installation_lock(private(self.state)):\n            self.fresh()\n        self.choice=dict(body)\n    def begin(self,invite):\n        import credentials\n        scope=credentials.checked_invitation(invite,int(time.time()))\n        check(self.choice and scope[\"owner\"]==self.owner and scope[\"project\"]==self.project and\n              scope[\"origin\"]==self.origin and scope[\"environment\"]==self.environment and\n              time.time()+330<self.close_at and invite[\"expires_at\"]<self.close_at-30,\"physical invitation scope/window\")\n        with installation_lock(private(self.state)):\n            self.fresh()\n            check(scope[\"device\"]!=self.previous_device and not os.path.lexists(self.state/binding_id(scope)),\n                  \"new device and local scope required\")\n            check(time.time()+330<self.close_at and credentials.checked_invitation(invite,int(time.time()))==scope,\n                  \"invitation changed or expired\")\n            window_anchors(self.trust,self.config[\"anchors\"],self.close_at)\n            folder=new_private(self.profiles,self.folder.name)\n            new_private(self.root,self.export.name)\n            self.profile=credentials.CredentialProfile(folder.path,self.state,self.trust/\"server-ca.pem\",\n                                                       self.trust/\"client-ca.pem\",self.service)\n            packet=self.profile.prepare(invite)\n        self.scope,self.invite=scope,invite\n        return packet\n    def activate(self,bundle):\n        import credentials\n        check(time.time()+30<self.close_at,\"physical window closing\")\n        with installation_lock(private(self.state)):\n            self.accepted.complete(self.profile,self.invite,bundle,self.host,self.port,True,self.profile.now(),credentials)\n            _,scope=self.profile.selected()\n            check(scope==self.scope,\"activated scope changed\")\n        self.invite=None\n        return scope"

def need(ok,message):
    if not ok:raise RuntimeError(message)

def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def pinned(path,want):
    raw=Path(path).read_bytes()
    need(blob(raw)==want,"sealed source donor")
    return raw

def once(data,old,new):
    need(data.count(old)==1,"exact local donor")
    return data.replace(old,new)

def config_continuity(old,new):
    need(type(old) is dict and type(new) is dict and set(old)==set(new) and
         "close_at" in old and type(old["close_at"]) is int and type(new["close_at"]) is int and
         new["close_at"]>old["close_at"] and
         {k:v for k,v in old.items() if k!="close_at"}=={k:v for k,v in new.items() if k!="close_at"},
         "only a new cutoff is allowed; preserve owner/project/anchors/sources")

def continuation_fresh(p):
    """Called under the original installation lock at init, probe and begin.
    No old profile is selected, no private key/certificate is opened.
    Old ledger evidence is read only; STOP on any discrepancy.
    """
    from lifecycle import private,read,binding_id
    from client import validate_scope,uuid4_value,sha_value
    from integrated_state import IntegratedState
    root=p.root.path
    state=private(p.state)
    old_profile=private(p.profiles.path/"h43-physical")
    old_export=private(root/"h43-export")
    need({x.name for x in old_profile.path.iterdir()}=={"profile.json","g00000001"},
         "unexpected old credential history; preserve")
    generation=private(old_profile.path/"g00000001")
    active=read(generation,"active.json")
    need(type(active) is dict and set(active)=={"scope","certificate_sha256"} and
         sha_value(active["certificate_sha256"]),"old activation journal required")
    old_scope=validate_scope(active["scope"])
    context={k:old_scope[k] for k in ("owner","project","origin","environment")}
    need(context=={k:getattr(p,k) for k in context},"old scope context mismatch")
    profile=read(old_profile,"profile.json")
    expected={"schema":1,"state_identity":list(state.identity),
        "service":{"name":p.service.name,"port":p.service.port},
        "server_ca_sha256":p.config["anchors"]["server-ca.pem"]["pem_sha256"],
        "client_ca_sha256":p.config["anchors"]["client-ca.pem"]["pem_sha256"],
        "owner_context":context}
    need(profile==expected,"old profile context/state/pins changed")
    old_state=private(state.path/binding_id(old_scope))
    need(read(old_state,"scope.json")==old_scope,"old state scope mismatch")
    need(read(old_state,"destination.json")=={"root":str(old_export.path),"identity":list(old_export.identity)} and
         old_export.identity[0]==state.identity[0],"old destination changed")
    # Physical03 had 4 originals and zero Core jobs/attempts/receipts. If
    # local evidence disagrees, do not create an alternate scope to escape it.
    need(not any(old_export.path.iterdir()),"old export contains evidence; review")
    for folder in ("attempts","mix-attempts","derived-masters","reservations","work"):
        need(not any(private(old_state.path/folder).path.iterdir()),"old local work evidence; review")
    selections=private(old_state.path/"selections")
    entries={x.name for x in selections.path.iterdir()}
    ids={x[:-5] for x in entries if x.endswith(".json")}
    need(len(ids)==4 and all(uuid4_value(x) for x in ids) and
         entries=={x+ext for x in ids for ext in (".json",".registered")},
         "old selection evidence incomplete")
    observed=[];representations=set();locations=set()
    for sel in ids:
        row=read(selections,sel+".json");reg=read(selections,sel+".registered")
        need(type(row) is dict and set(row)=={"selection_id","root","identity","filename","kind","sha256","size_bytes"} and
             row["selection_id"]==sel and row["identity"]==list(private(Path(row["root"])).identity),
             "old selection identity changed")
        need(type(reg) is dict and set(reg)=={"representation_id","revision","sha256","size_bytes","kind","role","location_id"} and
             type(reg["revision"]) is int and reg["revision"]==1 and reg["role"]=="original" and
             all(reg[k]==row[k] for k in ("kind","sha256","size_bytes")) and
             uuid4_value(reg["representation_id"]) and reg["representation_id"] not in representations and
             uuid4_value(reg["location_id"]) and reg["location_id"] not in locations,
             "old registration evidence mismatch")
        representations.add(reg["representation_id"]);locations.add(reg["location_id"])
        observed.append((str(Path(row["root"])/row["filename"]),row["kind"],row["sha256"],row["size_bytes"]))
    need(sorted(observed)==sorted((str(path),kind,digest,size) for path,kind,digest,size in p.sources),
         "old selection differs from original approved bytes")
    # Reuse the accredited global guard without constructing a new State
    # (constructing State would create journals). This does not release anything.
    IntegratedState.ensure_idle_reservations(SimpleNamespace(install=state))
    p.previous_device=old_scope["device"]

def exact_class(physical):
    # The embedded class is the reviewed original class with fixed 04 paths,
    # fresh() guard and new-device check. Only execute this fixed definition.
    source=pinned(physical.__file__,BASE_PHYSICAL).decode("utf-8")
    a=source.index("class NativePhysical:")
    b=source.index("\ndef run(",a)
    original=source[a:b].rstrip()
    expected=once(original,"class NativePhysical:","class NativePhysical04:")
    expected=once(expected,'self.folder=self.profiles.path/"h43-physical"\n        self.export=root/"h43-export"',
                          'self.folder=self.profiles.path/"h43-physical-04"\n        self.export=root/"h43-export-04"')
    expected=once(expected,'        self.fresh()\n        window_anchors',
                          '        with installation_lock(private(self.state)):\n            self.fresh()\n        window_anchors')
    expected=once(expected,'        check(not os.path.lexists(self.folder) and not os.path.lexists(self.export),"previous attempt preserved")',
                          '        continuation_fresh(self)\n        check(not os.path.lexists(self.folder) and not os.path.lexists(self.export),"previous attempt preserved")')
    expected=once(expected,'            self.fresh()\n            check(time.time()+330',
                          '            self.fresh()\n            check(scope["device"]!=self.previous_device and not os.path.lexists(self.state/binding_id(scope)),\n                  "new device and local scope required")\n            check(time.time()+330')
    need(expected==PHYSICAL04,"exact class delta")
    from lifecycle import binding_id
    env={**vars(physical),"continuation_fresh":continuation_fresh,"binding_id":binding_id}
    code=ast.parse(PHYSICAL04)
    need(len(code.body)==1 and isinstance(code.body[0],ast.ClassDef) and code.body[0].name=="NativePhysical04","class-only source")
    exec(compile(code,"<approved NativePhysical04>","exec"),env)
    return env["NativePhysical04"]

def consent_assets_function(composition,local_folder):
    pinned(composition.__file__,BASE_COMPOSITION)
    pinned(Path(local_folder)/"owner-bridge.js",BASE_BRIDGE)
    need(blob(BRIDGE04.encode("utf-8"))==CONSENT_BRIDGE,"accepted consent bridge identity")
    code=ast.parse(LOCAL_ASSETS04)
    need(len(code.body)==1 and isinstance(code.body[0],ast.FunctionDef) and code.body[0].name=="local_assets","asset-only source")
    env={**vars(composition),"BRIDGE04":BRIDGE04}
    exec(compile(code,"<approved native consent assets>","exec"),env)
    return env["local_assets"]

def derive_assets(assets,old_digest):
    """Derive only the pre-effect UI, recalculate the existing CSP hash."""
    need(set(assets)=={"/"},"exact single local asset")
    html,ctype=assets["/"]
    need(ctype=="text/html; charset=utf-8" and html.count(b"<script>")==1 and html.count(b"</script>")==1,"local HTML")
    prefix,tail=html.split(b"<script>")
    script,suffix=tail.split(b"</script>")
    need(base64.b64encode(hashlib.sha256(script).digest()).decode()==old_digest,"original CSP digest")
    script=once(script,b'let integrated=null,localPlayer=null,localMixConsent=null;',
                b'let integrated=null,localPlayer=null,localMixConsent=null;\nlet handoffUntil=0,linkUntilMs=0;')
    script=once(script,b'const remaining=data.body.link_until*1000-Date.now();',
                b'linkUntilMs=data.body.link_until*1000;\n    const remaining=linkUntilMs-Date.now();')
    script=once(script,b'phase="handshake";let tries=0;',
                b'phase="handshake";let tries=0;\n  const budget=Math.min(120000,linkUntilMs-Date.now());\n  if(budget<=0){stop(new LocalStop("PROBE_WINDOW",phase));return;}\n  handoffUntil=performance.now()+budget;')
    script=once(script,b'if(++tries>30||popup.closed){stop(new LocalStop("HANDOFF_TIMEOUT",phase));return;}',
                b'if(Date.now()>=linkUntilMs){stop(new LocalStop("PROBE_WINDOW",phase));return;}\n      if(performance.now()>=handoffUntil||++tries>120||popup.closed){stop(new LocalStop("HANDOFF_TIMEOUT",phase));return;}')
    script=once(script,b'if(m.type==="ready"&&phase==="handshake"&&fields(m.body,[])){',
                b'if(m.type==="ready"&&phase==="handshake"&&fields(m.body,[])){\n      if(Date.now()>=linkUntilMs){stop(new LocalStop("PROBE_WINDOW",phase));return;}\n      if(performance.now()>=handoffUntil){stop(new LocalStop("HANDOFF_TIMEOUT",phase));return;}')
    prefix=once(prefix,b'>Vincular con Montara</button>',b'>Abrir Stage (sesion ya autenticada)</button>')
    need(b"</script" not in script.lower() and b"\r" not in script,"derived script")
    return {"/":(prefix+b"<script>"+script+b"</script>"+suffix,ctype)},base64.b64encode(hashlib.sha256(script).digest()).decode()

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for name in ("config","previous-config"):
        parser.add_argument("--"+name,required=True,type=Path)
        parser.add_argument("--"+name+"-sha256",required=True)
    parser.add_argument("--approval",required=True)
    parser.add_argument("--preauthenticated-same-browser",action="store_true")
    a=parser.parse_args()
    need(a.approval=="FER_APPROVED_H43_PHYSICAL_SESSION04" and a.preauthenticated_same_browser,
         "attended Session04 only after same-profile authentication")
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode,"sealed Windows interpreter")
    exe=Path(sys.executable).resolve();slot_dir=exe.parents[2]
    need(slot_dir.name==MANIFEST and exe==slot_dir/"venv/Scripts/python.exe" and slot_dir.parent.name=="slots","exact installed slot")
    seal=slot_dir/"installed.json";need(sha(seal)==SEAL,"sealed inventory")
    record=json.loads(seal.read_bytes())
    for name in ("venv/Scripts/python.exe","app/h43/slot_runtime.py","app/h43/physical.py",
                 "app/companion_h4_2/composition.py","app/companion_h4_2/owner-bridge.js","app/h41/local.js"):
        need(sha(slot_dir/name)==record["files"][name]["sha256"],"sealed entry identity")
    sys.path.insert(0,str(slot_dir/"app/h43"))
    import slot_runtime as slot
    need(Path(slot.__file__).resolve()==slot_dir/"app/h43/slot_runtime.py","slot import origin")
    adapter,worker=slot.preflight(MANIFEST,seal_sha=SEAL)
    import physical,composition
    for path,digest in ((a.previous_config,a.previous_config_sha256),(a.config,a.config_sha256)):
        physical.private_file(path)
        need(path.parent==slot.ROOT/"h43-trust" and path.stat().st_size<=65536 and slot.sha(path)==digest,
             "private approved configuration")
    need(a.config!=a.previous_config,"new separate configuration")
    old=slot.read(a.previous_config);config=slot.read(a.config);config_continuity(old,config)
    NativePhysical04=exact_class(physical)
    accepted=composition.accepted_bridge(slot.APP/"h41")
    p=NativePhysical04(accepted,root=slot.ROOT,config=config)
    donor=consent_assets_function(composition,slot.APP/"companion_h4_2")
    original=composition.local_assets
    def bounded(h41,local,origin,*,native_platform=None,source_labels=None):
        need(native_platform=="win32" and h41==slot.APP/"h41" and local==slot.APP/"companion_h4_2" and origin==p.origin,"exact session-only derivation")
        return derive_assets(*donor(h41,local,origin,native_platform=native_platform,source_labels=source_labels))
    composition.local_assets=bounded
    print("H43_SESSION04_FRESH=PASS; OLD_PROFILE_PRESERVED=PASS; GLOBAL_STATE_LOCK=UNCHANGED; MIX_CONSENT=LOCAL_CLICK",flush=True)
    try:physical.run(p,accepted,adapter,worker,slot.APP/"h41",slot.APP/"companion_h4_2")
    finally:composition.local_assets=original

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print("H43_SESSION04_STOP="+type(exc).__name__+"; PRESERVE; NO_RETRY; CONSULT_OWNER",flush=True)
        raise SystemExit(1) from None
