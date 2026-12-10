"""Differential IPC and actual UFW/nft gate in an ephemeral isolated runner.
No Contabo, Google, Cloudflare, real Core credentials or media.
"""
import contextlib
import json
import os
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import h44_admission_ipc as I
import h44_admission_network as N
import h44_admission_supervisor as S
import h44_window_runtime as W
# Exact source pin verified by the workflow before isolation.
core_source=Path(os.environ['H44_CORE_SOURCE']).resolve(strict=True)
sys.path.insert(0,str(core_source/'src'))
from montara_core.adapters.admission_ipc import SupervisorIPC

def u(n):return f"00000000-0000-4000-8000-{n:012x}"
def d(n):return f"{n:064x}"
A=S.Scope(u(1),u(2),u(3));B=S.Scope(u(4),u(5),u(6));WINDOW=u(7)
X="8.8.8.8";Y="9.9.9.9";DST="1.1.1.1"
CU=65534;CG=65534

def event(scope=A,mode="existing",dev=10,ip=X,i=20):
    now=int(time.time())
    return dict(window_id=WINDOW,event_id=u(i),challenge=d(i),owner=scope.owner,
        project=scope.project,association_id=scope.association_id,mode=mode,
        device_id=u(dev),certificate_sha256=d(dev),session_hash=d(100+dev),
        observed_ipv4=ip,issued_at=now,expires_at=now+120)

def confirm(a,i):
    e={k:v for k,v in a.items() if k not in ("observed_ipv4","expires_at")}
    e.update(event_id=u(i),issued_at=int(time.time()),credential_until=int(time.time())+600,
        registry_until=int(time.time())+550,ca_until=int(time.time())+900)
    return e

def retire(a,i):
    return {k:(u(i) if k=="event_id" else int(time.time()) if k=="issued_at" else a[k])
            for k in I.COMMON}

def packet(op,e):return I.frame({"schema":1,"op":op,"event":e})

def request(server,raw,*,uid=CU,gid=CG,deadline=5,check_dac=False,core_call=None):
    """Actual Unix peer with a distinct UID; no monkeypatched socket.
    Parent handles at most one connection. Child sends only sanitized result.
    """
    rd,wr=os.pipe()
    pid=os.fork()
    if pid==0:
        os.close(rd)
        # Child must not retain the root listening FD or close lock.
        server.listener.close()
        try:
            os.setgroups([]);os.setgid(gid);os.setuid(uid)
            if check_dac:
                try:server.path.unlink()
                except PermissionError:pass
                else:raise AssertionError("peer modified root-owned socket")
            start=time.monotonic()
            if core_call is not None:
                op,e=core_call
                result={"status":SupervisorIPC().call(op,e,deadline=start+deadline)}
            else:
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                    s.settimeout(deadline)
                    s.connect(str(server.path))
                    assert I.peer(s)[1]==0
                    s.sendall(raw);s.shutdown(socket.SHUT_WR)
                    left=deadline-(time.monotonic()-start)
                    if left<=0:raise TimeoutError()
                    s.settimeout(left)
                    header=s.recv(4)
                    if not header:result={"status":"peer_closed"}
                    else:
                        while len(header)<4:
                            b=s.recv(4-len(header));assert b;header+=b
                        n=struct.unpack("!I",header)[0];assert 0<n<=I.LIMIT
                        data=I._read_exact(s,n,start+deadline)
                        assert s.recv(1)==b""
                        result=json.loads(data)
            result["elapsed_ms"]=round((time.monotonic()-start)*1000)
        except PermissionError:result={"status":"dac_denied"}
        except (BrokenPipeError,ConnectionResetError):result={"status":"peer_closed"}
        except Exception as e:result={"status":"error","kind":type(e).__name__}
        try:os.write(wr,json.dumps(result).encode())
        finally:os.close(wr);os._exit(0)
    os.close(wr)
    try:
        # A DAC-denied peer may not reach accept at all.
        server.step()
        raw=os.read(rd,4096)
        _,status=os.waitpid(pid,0);assert status==0 and raw
        return json.loads(raw)
    finally:os.close(rd)

def base_fixture():
    assert os.environ.get("H44_ISOLATED_NETNS")=="1"
    assert not N.run("ip","-4","route","show","default").strip()
    assert not N.run("ip","-6","route","show","default").strip()
    # Synthetic addresses exist only on a dummy interface, no links/default route.
    N.run("ip","link","add","dummy0","type","dummy")
    N.run("ip","addr","add",DST+"/32","dev","dummy0")
    N.run("ip","link","set","dummy0","up")
    for ip in (X,Y):N.run("ip","route","add",ip+"/32","dev","dummy0","src",DST)
    table=N.TABLE
    N.batch([f"add table inet {table}",
        f"add chain inet {table} local_input {{ type filter hook input priority -10; policy accept; }}",
        f"add chain inet {table} local_output {{ type filter hook output priority -10; policy accept; }}",
        f'add rule inet {table} local_input iifname != "lo" tcp dport {{ 28080, 28443, 28444 }} counter drop',
        f'add rule inet {table} local_input iifname != "lo" tcp dport 28445 counter drop',
        f'add rule inet {table} local_output oifname "lo" tcp dport 28080 meta skuid != {{ 0, 101 }} counter reject',
        f'add rule inet {table} local_output oifname "lo" tcp dport 28443 meta skuid != {{ 0, 102 }} counter reject',
        f'add rule inet {table} local_output oifname "lo" tcp dport 28444 meta skuid != 0 counter reject',
        f'add rule inet {table} local_output meta skuid 102 oifname "lo" ip daddr 127.0.0.1 tcp dport 28443 ct state {{ new, established }} ct direction original counter accept',
        f'add rule inet {table} local_output meta skuid 102 oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport 28444 ct state established ct direction reply counter accept',
        f'add rule inet {table} local_output meta skuid 102 counter reject',
        f'add rule inet {table} local_output oifname "lo" tcp dport 28445 meta skuid != 0 counter reject'])

class FixtureNetwork(N.RootNetwork):
    # Only service process lifecycle is a double: actual UFW/nft/route/readback.
    def stop_origin(self):self.stopped=True
    def reconcile(self,desired):
        try:return super().reconcile(desired)
        except Exception as exc:
            import traceback
            for f in traceback.extract_tb(exc.__traceback__):
                print(f"H44_FIXTURE_FAILURE={Path(f.filename).name}:{f.lineno}:{f.name}",flush=True)
            print("H44_FIXTURE_ERROR_TYPE="+type(exc).__name__,flush=True)
            if self.baseline is not None:
                import difflib
                # This namespace has only synthetic fixture rules; print only diff.
                for line in difflib.unified_diff(self.baseline["v6"],N.ipt_save(6),n=0):
                    print("H44_FIXTURE_V6_DIFF="+line,flush=True)
            raise

def main():
    base_fixture()
    with tempfile.TemporaryDirectory(prefix="h44-root-",dir="/run") as temp:
        t=Path(temp);(t/"close.lock").touch(mode=0o600)
        ready=[];holder={}
        profile={"authority_mode":"private-beta-v1","environment":"h43-physical","close_at":int(time.time())+260,
                 "admission":{"schema":1,"window_id":WINDOW,"ingress":"exclusive-vpc-v1","plans":[
                     {"owner":A.owner,"project":A.project,"association_id":A.association_id,"mode":"existing","device_id":u(10)},
                     {"owner":B.owner,"project":B.project,"association_id":B.association_id,"mode":"initial","device_id":None}]}}
        cutoff=int(time.time())+240
        window_id,plans=W.load_plan(profile,profile["admission"],cutoff)
        for bad in ({**profile,"authority_mode":"legacy"},{**profile,"admission":{**profile["admission"],"window_id":u(99)}}):
            try:W.load_plan(bad,profile["admission"],cutoff)
            except S.Stopped:pass
            else:raise AssertionError("plan mismatch allowed")
        net=FixtureNetwork(workdir=t,destination=DST,interface="dummy0",
            ingress_uid=101,relay_uid=102,guard=lambda:holder["window"].guard())
        w=W.Window(workdir=t,network=net,plans=plans,window_id=window_id,cutoff=cutoff,
            core_uid=CU,core_gid=CG,guard=lambda:True,ready=lambda:ready.append(True))
        holder["window"]=w
        saved=N.clean(N.nft_all());v4=N.ipt_save();v6=N.ipt_save(6);ufw=N.ufw_added()
        times=[]
        try:
            w.start();assert ready==[True]
            assert W._private_json(t/"h44-ipc.json")["socket"]==list(w.server.identity)
            assert net.desired=={} and not net.rules
            server=w.server
            a=event()
            raw=packet("admit",a)
            # Same group, wrong UID: DAC permits connect but SO_PEERCRED denies.
            assert request(server,raw,uid=65533,gid=CG)["status"]=="peer_closed"
            # Wrong group: path traverse is denied by DAC.
            assert request(server,raw,uid=65533,gid=65533)["status"]=="dac_denied"
            assert request(server,raw,uid=0,gid=0)["status"]=="peer_closed"
            # Duplicate keys and trailing bytes are denied before any network effect.
            dup=b'{"schema":1,"schema":1,"op":"admit","event":{}}'
            assert request(server,struct.pack("!I",len(dup))+dup)["status"]=="denied"
            assert request(server,raw+b"X")["status"]=="denied"
            assert request(server,packet("admit",dict(a,issued_at=True)))["status"]=="denied"
            assert request(server,packet("admit",dict(a,owner=B.owner)))["status"]=="denied"
            assert net.desired=={} and not net.rules
            def ack(op,e,expect,deadline=5):
                ans=request(server,packet(op,e),deadline=deadline,check_dac=True,core_call=(op,e))
                assert ans["status"]==expect,(op,ans)
                times.append((op,ans["elapsed_ms"]))
                assert ans["elapsed_ms"]<deadline*1000
            ack("admit",a,"pending")
            assert set(net.desired)=={X} and net.rules=={X}
            assert request(server,raw)["status"]=="denied"
            ack("confirm",confirm(a,30),"active",3)
            b=event(B,"initial",11,Y,21)
            ack("admit",b,"pending")
            ack("confirm",confirm(b,31),"active",3)
            assert net.rules=={X,Y}
            ack("retire",retire(a,40),"retired")
            assert net.rules=={Y} and set(net.desired)=={Y}
            ack("retire",retire(b,41),"retired")
            assert net.rules==set() and net.desired=={}
            # Wrong/replayed initial cannot reopen.
            assert request(server,packet("admit",b))["status"]=="denied"
            # Admit existing again with fresh challenge, then simulate independent
            # cutoff owning the same close.lock and retiring the exact socket.
            # The supervisor must not reopen when it next observes closing.
            a2=event(i=22)
            ack("admit",a2,"pending")
            assert net.rules=={X}
            # Kernel closure runs under the same lock, independent of server loop.
            with w.transaction():
                (t/"closing").touch(mode=0o600)
                net.deny()
                W.retire_socket_only(t)
            assert not w.guard() and not I.PATH.exists()
        finally:
            w.close()
        assert net.stopped and not I.PATH.exists() and not I.PATH.parent.exists()
        assert N.elements(N.verify_aug(N.nft_table(),net.n,net.baseline["guard"])[0])=={}
        # Recover only closure from root journal; systemd query is explicitly a double.
        real=N.run
        def service_double(*a,**kw):
            if a[:2]==("systemctl","stop"):return ""
            if a[:2]==("systemctl","show"):
                return "0\n" if "MainPID" in a else "inactive\n"
            return real(*a,**kw)
        with patch.object(N,"run",side_effect=service_double):
            with open(t/"close.lock","r+") as lock:
                import fcntl
                fcntl.flock(lock,fcntl.LOCK_EX)
                W.retire_network_only(t)
        assert N.clean(N.nft_all())==saved and N.ipt_save()==v4 and N.ipt_save(6)==v6
        assert N.ufw_added()==ufw
        print("H44_IPC_UFW=PASS UID_DAC ROOT_PEER STRICT_FRAME SEALED_PLAN SCOPE_REPLAY REAL_UFW REAL_NFT READBACK EXACT_RETIRE CUTOFF_SOCKET CLOSURE_ONLY")
        print("H44_IPC_TIMINGS_MS="+",".join(f"{op}:{ms}" for op,ms in times))
        print("REAL_CORE_IPC_CLIENT=1 CORE_HTTP_MTLS=0 REAL_SYSTEMD=0 CONTABO=0 WAN=0 AV=0 ISOLATED_NETNS=1")
if __name__=="__main__":main()
