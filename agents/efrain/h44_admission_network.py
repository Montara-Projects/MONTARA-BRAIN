"""H4.4 B: concrete nft/UFW multi-source delta, derived from window08.
No executable entry point. Existing root window must own the lock, arm
independent cutoff and verify profile, relay and destination before use.
No browser/worker inputs are executable here. Never use as standalone installer.
"""
import ipaddress, json, math, os, re, shlex, stat, subprocess, time
from pathlib import Path
from h44_admission_supervisor import public_ipv4

if not __debug__:
    raise RuntimeError("guard checks must be enabled")
TABLE="montara_wan_h310b"; SET="h44_src_b"; TAG="montara-h44-b"; PORT=28444
ITAG=TAG+"-in"; OTAG=TAG+"-out"
UNITS=("montara-h43-relay.service","montara-h43-ingress.service","montara-h43-core.service")

def run(*a,timeout=20,input=None):
    if a[0] not in ("ufw","nft","iptables","ip6tables","iptables-save",
                    "ip6tables-save","ip","systemctl"):
        raise RuntimeError("unexpected command")
    return subprocess.run(("/usr/sbin/"+a[0] if a[0]!="systemctl" else "/usr/bin/systemctl",*a[1:]),
        input=input,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,
        timeout=timeout,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"}).stdout

def spec(n):return ["allow","in","on",n["iface"],"proto","tcp","from",n["src"]+"/32","to",n["dst"],"port",str(PORT),"comment",TAG]
def ufw_added():
    return [shlex.split(x) for x in run("ufw","show","added").splitlines() if x.startswith("ufw ")]
def exact_added(a,n):
    if a[:2]!=["ufw","allow"]:return False
    # UFW may omit the default "in"; "out" and "route" remain invalid.
    a=a[2:]
    if a[:1]==["in"]:a=a[1:]
    if a[:2]!=["on",n["iface"]]:return False
    a=a[2:];fields={}
    while a:
        if len(a)<2 or a[0] not in ("proto","from","to","port","comment") or a[0] in fields:return False
        k,v,*a=a;fields[k]=v
    try:
        return set(fields)=={"proto","from","to","port","comment"} and fields["proto"]=="tcp" and ipaddress.IPv4Network(fields["from"])==ipaddress.IPv4Network(n["src"]+"/32") and ipaddress.IPv4Network(fields["to"])==ipaddress.IPv4Network(n["dst"]+"/32") and fields["port"]==str(PORT) and fields["comment"]==TAG
    except ValueError:return False
def ipt_save(v=4):
    # No counter/timestamp comparisons; preserve order and all rules.
    cmd="iptables-save" if v==4 else "ip6tables-save"
    return [re.sub(r"\[\d+:\d+\]$","[0:0]",x) for x in run(cmd).splitlines() if x and not x.startswith("#")]
def filter_table(lines):
    assert lines.count("*filter")==1
    x=lines[lines.index("*filter")+1:];x=x[:x.index("COMMIT")]
    chains={};pol={}
    for l in x:
        if l.startswith(":"):
            k,p,_=l[1:].split();chains[k]=[];pol[k]=p
        elif l.startswith("-A "):
            a=shlex.split(l);assert a[1] in chains;chains[a[1]].append(a[2:])
        else:raise AssertionError("unrecognized filter entry")
    return chains,pol
def port_in(v):
    for x in v.split(","):
        a,sep,b=x.partition(":")
        if sep:
            if int(a or 0)<=PORT<=int(b or 65535):return True
        elif int(a)==PORT:return True
    return False
def match_new(a,n):
    """Conservative NEW TCP SYN path. Unknown potentially matching terminal => review."""
    assert "-j" in a and "-g" not in a
    j=a.index("-j");target=a[j+1];tail=a[j+2:];terms=a[:j]
    known=[];unknown=False;neg=False
    while terms:
        k,*terms=terms
        if k=="!":
            assert not neg;neg=True;continue
        if k in ("-s","-d","-i","-p","--dport","--dports","--ctstate","--state","--dst-type","--comment","-m","--sport","--sports","--icmp-type","--limit","--limit-burst"):
            assert terms;v,*terms=terms
            if k in ("-s","-d"):q=ipaddress.IPv4Address(n["src" if k=="-s" else "dst"]) in ipaddress.IPv4Network(v)
            elif k=="-i":q=n["iface"].startswith(v[:-1]) if v.endswith("+") else n["iface"]==v
            elif k=="-p":q=v in ("tcp","6","all","0")
            elif k in ("--dport","--dports"):q=port_in(v)
            elif k in ("--ctstate","--state"):q="NEW" in v.split(",")
            elif k=="--dst-type":q="LOCAL" in v.split(",")
            elif k=="--comment":q=True
            elif k=="-m" and v in ("tcp","conntrack","state","addrtype","comment","multiport","icmp","udp"):q=True
            else:q=None
        elif k=="--tcp-flags":
            assert len(terms)>=2;mask,val,*terms=terms
            # Do not assume SYN flag variants (ECN, ALL/NONE) equivalent. A potentially matching terminal is a STOP.
            q=None
        elif k=="--syn":q=None
        else:q=None
        if q is None:unknown=True
        else:known.append(not q if neg else q)
        neg=False
    assert not neg
    if False in known:return False,target,tail
    return (None if unknown else True),target,tail
def decision(lines,n,added=None):
    chains,pol=filter_table(lines)
    assert pol["INPUT"]=="DROP" and "ufw-user-input" in chains and "ufw-before-input" in chains
    visits=[]
    def walk(ch,stack):
        assert ch in chains and ch not in stack and len(stack)<20
        visits.append(ch)
        for a in chains[ch]:
            m,target,tail=match_new(a,n)
            if m is False or target in ("LOG","NFLOG"):continue
            assert m is True,"unknown reachable UFW expression"
            if ch=="ufw-user-input":
                # Never override a prior applicable user rule. In the new state only our rule may match.
                assert added is not None and exact_kernel(a,n) and target=="ACCEPT"
            if target in ("ACCEPT","DROP","REJECT"):
                assert not tail or target=="REJECT"
                return target,ch,a
            if target=="RETURN":
                assert not tail;return None
            assert not tail
            q=walk(target,stack+[ch])
            if q is not None:return q
        return None
    outcome=walk("INPUT",[]) or ("DROP","INPUT",[])
    assert "ufw-user-input" in visits
    if added is None:assert outcome[0] in ("DROP","REJECT")
    else:assert outcome[0]=="ACCEPT" and outcome[1]=="ufw-user-input" and exact_kernel(outcome[2],n)
def exact_kernel(a,n):
    # Exact IPv4 /32, interface, TCP dport, optional own comment. No other matches.
    fields={}
    while a:
        if len(a)<2:return False
        k,v,*a=a
        if k=="-m":
            if v not in ("tcp","comment"):return False
            continue
        if k not in ("-s","-d","-i","-p","--dport","-j","--comment") or k in fields:return False
        fields[k]=v
    try:
        return set(fields) in ({"-s","-d","-i","-p","--dport","-j"},{"-s","-d","-i","-p","--dport","-j","--comment"}) and fields.get("--comment",TAG)==TAG and fields["-i"]==n["iface"] and fields["-p"]=="tcp" and fields["--dport"]==str(PORT) and fields["-j"]=="ACCEPT" and ipaddress.IPv4Network(fields["-s"])==ipaddress.IPv4Network(n["src"]+"/32") and ipaddress.IPv4Network(fields["-d"])==ipaddress.IPv4Network(n["dst"]+"/32")
    except (ValueError,KeyError):return False
def added_delta(before,after,predicate):
    # Exact one new item, all other entries in identical order. No ambiguous ownership.
    ix=[i for i,x in enumerate(after) if predicate(x)]
    assert len(ix)==1 and not any(predicate(x) for x in before)
    i=ix[0];assert after[:i]+after[i+1:]==before
    return after[i]
def nft_table():
    return json.loads(run("nft","-a","-j","-n","list","table","inet",TABLE))["nftables"]
def nft_all():
    return json.loads(run("nft","-s","-j","-n","list","ruleset"))["nftables"]
def clean(a):
    # No metainfo, handles/index/counter values. Semantics, order and comments retained.
    import copy
    out=[]
    for x in copy.deepcopy(a):
        if "metainfo" in x:continue
        k,v=next(iter(x.items()))
        v.pop("handle",None);v.pop("index",None)
        if k=="rule":
            for e in v["expr"]:
                if "counter" in e:e["counter"]=None
        out.append(x)
    return out

BASE_SOURCE = "import json,sys,subprocess\na=guard_data;iu,ru=guard_uids\nassert len([x for x in a if \"table\" in x])==1\nassert [(x[\"table\"][\"family\"],x[\"table\"][\"name\"]) for x in a if \"table\" in x]==[(\"inet\",\"montara_wan_h310b\")]\nchains=[x[\"chain\"] for x in a if \"chain\" in x]\nassert {(c[\"name\"],c[\"hook\"],c[\"prio\"],c[\"policy\"]) for c in chains}=={(\"local_input\",\"input\",-10,\"accept\"),(\"local_output\",\"output\",-10,\"accept\")}\nassert all(set(x)=={\"metainfo\"} or set(x)=={\"table\"} or set(x)=={\"chain\"} or set(x)=={\"rule\"} for x in a)\nrules=[x[\"rule\"] for x in a if \"rule\" in x];i=[r for r in rules if r[\"chain\"]==\"local_input\"];o=[r for r in rules if r[\"chain\"]==\"local_output\"]\nassert len(rules)==9 and len(i)==2 and len(o)==7\nassert len(chains)==2\nassert all(c[\"type\"]==\"filter\" and c[\"family\"]==\"inet\" and c[\"table\"]==\"montara_wan_h310b\" for c in chains)\nassert all(r[\"family\"]==\"inet\" and r[\"table\"]==\"montara_wan_h310b\" for r in rules)\ndef m(left,right,op=\"==\"):return {\"left\":left,\"right\":right,\"op\":op}\ndef meta(k):return {\"meta\":{\"key\":k}}\ndef payload(p,k):return {\"payload\":{\"protocol\":p,\"field\":k}}\ndef ct(k):return {\"ct\":{\"key\":k}}\ndef normal(v):\n    if isinstance(v,dict) and set(v)=={\"set\"}:return {\"set\":sorted(v[\"set\"],key=str)}\n    return v\ndef check(r,expected,verdict):\n    es=r[\"expr\"];assert len(es)>=3 and set(es[-1])=={verdict}\n    assert set(es[-2])=={\"counter\"} and all(set(e)=={\"match\"} for e in es[:-2])\n    label=(\"INPUT_\" if r[\"chain\"]==\"local_input\" else \"OUTPUT_\")+str((i if r[\"chain\"]==\"local_input\" else o).index(r)+1)\n    changes=set()\n    assert all(len(e)==1 and next(iter(e)) in (\"match\",\"counter\",verdict) for e in es)\n    got=[]\n    for e in es:\n        if \"match\" not in e:continue\n        v=e[\"match\"].copy();v[\"right\"]=normal(v[\"right\"])\n        # Exact alternate encodings only. No added/removed state, UID, port or verdict.\n        # Observed in both actual host snapshots. Ubuntu noble nft(8), ct_state/ct_dir.\n        # Only the exact representations observed; preserve the match operator.\n        if v[\"left\"]==ct(\"state\") and v[\"op\"]==\"==\" and v[\"right\"]=={\"set\":[2,8]} and all(type(n) is int for n in v[\"right\"][\"set\"]):\n            v[\"right\"]=normal({\"set\":[\"established\",\"new\"]});changes.add(\"CT_STATE_SET_2_8\")\n        if v[\"left\"]==ct(\"state\") and v[\"op\"]==\"in\" and type(v[\"right\"]) is int and v[\"right\"]==2:\n            v[\"right\"]=\"established\";changes.add(\"CT_STATE_ESTABLISHED_2\")\n        if v[\"left\"]==ct(\"direction\") and v[\"op\"]==\"==\" and type(v[\"right\"]) is int and v[\"right\"] in (0,1):\n            v[\"right\"]={0:\"original\",1:\"reply\"}[v[\"right\"]];changes.add(\"CT_DIRECTION_NUMERIC\")\n        if v[\"left\"]==ct(\"state\") and v[\"op\"]==\"in\" and isinstance(v[\"right\"],list):\n            assert all(type(x) is str for x in v[\"right\"])\n            assert len(v[\"right\"])==len(set(v[\"right\"]))\n            v[\"right\"]=normal({\"set\":v[\"right\"]});changes.add(\"CT_STATE_LIST\")\n        if v[\"left\"]==meta(\"l4proto\") and v[\"op\"]==\"==\" and type(v[\"right\"]) is int and v[\"right\"]==6:\n            v[\"right\"]=\"tcp\";changes.add(\"TCP_NUMERIC_6\")\n        if v[\"left\"]==meta(\"nfproto\") and v[\"op\"]==\"==\" and type(v[\"right\"]) is int and v[\"right\"]==2:\n            v[\"right\"]=\"ipv4\";changes.add(\"IPV4_NUMERIC_2\")\n        # ct state membership may be represented as \"in\" (bitmask) or equality.\n        if v[\"left\"]==ct(\"state\") and v[\"op\"]==\"in\":v[\"op\"]=\"==\"\n        if isinstance(v[\"right\"],dict) and set(v[\"right\"])=={\"set\"} and v[\"op\"]==\"in\":v[\"op\"]=\"==\"\n        if v[\"left\"]==ct(\"state\") and v[\"right\"]=={\"set\":[\"established\"]}:v[\"right\"]=\"established\"\n        # Some nft builds explicitly serialize the implicit TCP protocol constraint.\n        if v==m(meta(\"l4proto\"),\"tcp\") and any(x[\"left\"].get(\"payload\",{}).get(\"protocol\")==\"tcp\" for x in expected):continue\n        if v==m(meta(\"nfproto\"),\"ipv4\") and any(x[\"left\"].get(\"payload\",{}).get(\"protocol\")==\"ip\" for x in expected):continue\n        got.append(v)\n    exp=[dict(x,right=normal(x[\"right\"])) for x in expected]\n    assert sorted(map(lambda v:json.dumps(v,sort_keys=True),got))==sorted(map(lambda v:json.dumps(v,sort_keys=True),exp))\n    assert sum(\"counter\" in e for e in es)==1\n    normalization[label]=sorted(changes)\n# Exact two deny rules for all non-loopback sources, IPv4/IPv6, no accept path.\ncheck(i[0],[m(meta(\"iifname\"),\"lo\",\"!=\"),m(payload(\"tcp\",\"dport\"),{\"set\":[28080,28443,28444]})],\"drop\")\ncheck(i[1],[m(meta(\"iifname\"),\"lo\",\"!=\"),m(payload(\"tcp\",\"dport\"),28445)],\"drop\")\nfor r,p,u in zip(o[:3],(28080,28443,28444),(iu,ru,0)):\n    check(r,[m(meta(\"oifname\"),\"lo\"),m(payload(\"tcp\",\"dport\"),p),m(meta(\"skuid\"),{\"set\":[0,u]} if u else 0,\"!=\")],\"reject\")\ncheck(o[3],[m(meta(\"skuid\"),ru),m(meta(\"oifname\"),\"lo\"),m(payload(\"ip\",\"daddr\"),\"127.0.0.1\"),m(payload(\"tcp\",\"dport\"),28443),m(ct(\"state\"),{\"set\":[\"new\",\"established\"]}),m(ct(\"direction\"),\"original\")],\"accept\")\ncheck(o[4],[m(meta(\"skuid\"),ru),m(meta(\"oifname\"),\"lo\"),m(payload(\"ip\",\"saddr\"),\"127.0.0.1\"),m(payload(\"ip\",\"daddr\"),\"127.0.0.1\"),m(payload(\"tcp\",\"sport\"),28444),m(ct(\"state\"),\"established\"),m(ct(\"direction\"),\"reply\")],\"accept\")\ncheck(o[5],[m(meta(\"skuid\"),ru)],\"reject\")\ncheck(o[6],[m(meta(\"oifname\"),\"lo\"),m(payload(\"tcp\",\"dport\"),28445),m(meta(\"skuid\"),0,\"!=\")],\"reject\")\n"
def base_check(a,n):
    ctx={"guard_data":a,"guard_uids":(n["iu"],n["ru"]),"normalization":{}}
    exec(compile(BASE_SOURCE,"<window08-base-exact>","exec"),ctx)
    return ctx

def split_guard(a):
    sets=[x["set"] for x in a if "set" in x]
    own=[x["rule"] for x in a if "rule" in x and x["rule"].get("comment") in (ITAG,OTAG)]
    base=[x for x in a if not ("set" in x and x["set"].get("name")==SET) and not ("rule" in x and x["rule"].get("comment") in (ITAG,OTAG))]
    return sets,own,base
def verify_aug(a,n,baseline):
    sets,own,base=split_guard(a)
    assert len(sets)==1 and len(own)==2
    s=sets[0];assert s["name"]==SET and s["family"]=="inet" and s["table"]==TABLE and s["type"]=="ipv4_addr" and s["size"]==2 and set(s["flags"])=={"timeout"}
    assert clean(base)==clean(baseline)
    ctx=base_check(base,n)
    i=[x["rule"] for x in a if "rule" in x and x["rule"]["chain"]=="local_input"]
    o=[x["rule"] for x in a if "rule" in x and x["rule"]["chain"]=="local_output"]
    assert len(i)==3 and len(o)==8 and i[0].get("comment")==ITAG and o[0].get("comment")==OTAG
    ctx["i"]=i;ctx["o"]=o
    m,meta,payload,ct,check=(ctx[x] for x in ("m","meta","payload","ct","check"))
    # Named-set reference may use == or in, both exact membership, nothing else.
    import copy
    def named(r):
        r=copy.deepcopy(r)
        for e in r["expr"]:
            q=e.get("match")
            if q and q["right"]=="@"+SET and q["left"] in (payload("ip","saddr"),payload("ip","daddr")) and q["op"]=="in":q["op"]="=="
        return r
    ni,no=named(i[0]),named(o[0]);ctx["i"]=[ni]+i[1:];ctx["o"]=[no]+o[1:]
    check(ni,[m(meta("iifname"),n["iface"]),m(payload("ip","saddr"),"@"+SET),m(payload("ip","daddr"),n["dst"]),m(payload("tcp","dport"),PORT),m(ct("state"),{"set":["new","established"]}),m(ct("direction"),"original")],"return")
    check(no,[m(meta("skuid"),n["ru"]),m(meta("oifname"),n["iface"]),m(payload("ip","saddr"),n["dst"]),m(payload("ip","daddr"),"@"+SET),m(payload("tcp","sport"),PORT),m(ct("state"),"established"),m(ct("direction"),"reply")],"return")
    return s,own
def preflight_hooks(a):
    assert "nf_tables" in run("iptables","--version") and "nf_tables" in run("ip6tables","--version")
    # Reject unexpected active IPv4 hooks/NAT rather than speculate about their effects.
    input_hooks=[x["chain"] for x in a if "chain" in x and x["chain"].get("family")=="ip" and x["chain"].get("table")=="filter" and x["chain"].get("name")=="INPUT"]
    assert len(input_hooks)==1
    h=input_hooks[0];assert (h["type"],h["hook"],h["prio"],h["policy"])==("filter","input",0,"drop")
    for x in a:
        if "flowtable" in x:raise AssertionError("flowtable review")
        c=x.get("chain")
        if not c or c.get("family") not in ("ip","inet","netdev") or c.get("hook") not in ("input","output","prerouting","postrouting","ingress","egress"):continue
        key=(c["family"],c["table"],c["name"])
        allowed={("inet",TABLE,"local_input"),("inet",TABLE,"local_output"),("inet","montara_pilot_v2","local_output"),("ip","filter","INPUT"),("ip","filter","OUTPUT")}
        if key in allowed:continue
        assert c.get("policy","accept")=="accept" and not any(y.get("rule",{}).get("family")==key[0] and y["rule"].get("table")==key[1] and y["rule"].get("chain")==key[2] for y in a),"unexpected active hook"
    for p in ("/proc/net/ip_tables_names","/proc/net/ip6_tables_names"):
        q=Path(p)
        if q.exists():assert not q.read_text().strip(),"legacy tables review"


def ordered_extra(before,after):
    """Preserve every baseline item in order, and return insertions only."""
    pos=0; extra=[]
    for item in after:
        if pos<len(before) and item==before[pos]:
            pos+=1
        else:
            extra.append(item)
    assert pos==len(before)
    return extra

def batch(lines,timeout=2):
    # One atomic transaction: no observable intermediate empty or broad set.
    data="\n".join(lines)+"\n"
    run("nft","-c","-f","-",input=data,timeout=timeout)
    run("nft","-f","-",input=data,timeout=timeout)

def set_replace(desired, mono=time.monotonic, *, ttl_limit=3600):
    assert type(ttl_limit) is int and 0<ttl_limit<=28800
    assert len(desired)<=2
    commands=[f"flush set inet {TABLE} {SET}"]
    for ip,deadline in sorted(desired.items()):
        public_ipv4(ip)
        assert type(deadline) in (int,float) and math.isfinite(deadline)
        # Both nft invocations are bounded. Shorten kernel expiry, never extend.
        ttl=math.floor(deadline-mono())-4
        assert 0<ttl<=ttl_limit
        commands.append(f"add element inet {TABLE} {SET} {{ {ip} timeout {ttl}s }}")
    batch(commands)

def elements(s, *, ttl_limit=3600):
    assert type(ttl_limit) is int and 0<ttl_limit<=28800
    out={}
    for entry in s.get("elem",[]):
        assert set(entry)=={"elem"}
        e=entry["elem"]
        ip=public_ipv4(e["val"])
        assert ip not in out and type(e["timeout"]) is int and type(e["expires"]) is int
        assert 0<=e["expires"]<=e["timeout"]<=ttl_limit
        out[ip]=e["expires"]
    assert len(out)<=2
    return out

class RootNetwork:
    """Root-owned candidate, one instance per window. Not a standalone daemon.

    The root wrapper supplies guard(): true only while its exact lock, cutoff
    and service identities are still valid. Journal is root-private and records
    requested UFW sources before mutation, for independent cutoff/recovery.
    The existing wrapper remains responsible for service/profile/DB retirement.
    """
    def __init__(self, *, workdir, destination, interface, ingress_uid, relay_uid,
                 guard, mono=time.monotonic, ttl_limit=3600, persistent=False):
        assert os.geteuid()==0
        self.t=Path(workdir)
        st=self.t.lstat()
        assert self.t.resolve()==self.t and stat.S_ISDIR(st.st_mode) and st.st_uid==0
        assert stat.S_IMODE(st.st_mode)==0o700
        assert re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",interface) and interface!="lo"
        assert type(ingress_uid) is int and type(relay_uid) is int
        assert 0<ingress_uid and 0<relay_uid and ingress_uid!=relay_uid
        self.n={"dst":public_ipv4(destination),"iface":interface,
                "iu":ingress_uid,"ru":relay_uid}
        assert type(persistent) is bool and type(ttl_limit) is int
        assert 0<ttl_limit<=28800 if persistent else ttl_limit==3600
        self.persistent,self.ttl_limit=persistent,ttl_limit
        self.guard,self.mono=guard,mono
        self.baseline=None; self.handles=None
        self.rules=set();self.requested=set();self.desired={}
        self.armed=False

    def _replace(self,desired):
        if self.persistent:set_replace(desired,self.mono,ttl_limit=self.ttl_limit)
        else:set_replace(desired,self.mono)

    def _elements(self,s):
        return elements(s,ttl_limit=self.ttl_limit) if self.persistent else elements(s)

    def _need_guard(self):
        assert self.guard() is True

    def _params(self,ip):
        public_ipv4(ip)
        assert ip!=self.n["dst"]
        return dict(self.n,src=ip)

    def _route(self,ip):
        n=self._params(ip)
        addresses=json.loads(run("ip","-j","-4","addr","show","scope","global"))
        hits=[v["ifname"] for v in addresses for q in v.get("addr_info",[])
              if q.get("local")==n["dst"] and q.get("scope")=="global"]
        assert hits==[n["iface"]]
        routes=json.loads(run("ip","-j","-4","route","get",ip,"from",n["dst"]))
        assert len(routes)==1 and routes[0].get("dev")==n["iface"]
        assert routes[0].get("type","unicast")=="unicast"
        return n

    def _write(self,name,doc):
        # Fixed names only; same root-private directory, no user-controlled path.
        assert name in ("h44-baseline.json","h44-network-journal.json")
        temp=self.t/(name+".new")
        with temp.open("x",encoding="utf-8") as f:
            os.fchmod(f.fileno(),0o600)
            json.dump(doc,f,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
        os.replace(temp,self.t/name)
        fd=os.open(self.t,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)

    def _journal(self):
        doc={"handles":self.handles,"requested":sorted(self.requested),"rules":sorted(self.rules)}
        if self.persistent:doc.update(persistent=True,ttl_limit=self.ttl_limit)
        self._write("h44-network-journal.json",doc)

    def arm(self):
        self._need_guard()
        assert not self.armed and self.baseline is None
        assert not any((self.t/name).exists() for name in
            ("h44-baseline.json","h44-network-journal.json"))
        status=run("ufw","status","verbose")
        assert "Status: active" in status.splitlines()
        assert "Default: deny (incoming), allow (outgoing)" in status
        guard=nft_table();base_check(guard,self.n)
        all_rules=nft_all();preflight_hooks(all_rules)
        v4,v6,added=ipt_save(),ipt_save(6),ufw_added()
        assert not any(any(tag in x for tag in (TAG,"montara-h43-","montara-wan73-","montara-wan77-")) for row in added for x in row)
        self.baseline={"guard":guard,"nft":all_rules,"v4":v4,"v6":v6,"added":added}
        self._write("h44-baseline.json",{"network":self.n,**self.baseline})
        self._journal()
        # Prior nine-rule barrier retained. No permission until an element exists.
        self._need_guard()
        n=self.n
        batch([
            f"add set inet {TABLE} {SET} {{ type ipv4_addr; flags timeout; size 2; }}",
            f'insert rule inet {TABLE} local_input iifname "{n["iface"]}" ip saddr @{SET} ip daddr {n["dst"]} tcp dport {PORT} ct state {{ new, established }} ct direction original counter return comment "{ITAG}"',
            f'insert rule inet {TABLE} local_output meta skuid {n["ru"]} oifname "{n["iface"]}" ip saddr {n["dst"]} ip daddr @{SET} tcp sport {PORT} ct state established ct direction reply counter return comment "{OTAG}"'
        ])
        s,rs=verify_aug(nft_table(),n,guard)
        assert not self._elements(s)
        self.handles={q["comment"]:q["handle"] for q in rs}
        assert all(type(v) is int and v>0 for v in self.handles.values())
        self._journal()
        self.armed=True
        self._verify({},set())

    def _own(self):
        s,rs=verify_aug(nft_table(),self.n,self.baseline["guard"])
        assert {q["comment"]:q["handle"] for q in rs}==self.handles
        return s,rs

    def _verify_ufw(self,ips):
        v4,v6,added=ipt_save(),ipt_save(6),ufw_added()
        assert v6==self.baseline["v6"]
        extras=ordered_extra(self.baseline["v4"],v4)
        own=ordered_extra(self.baseline["added"],added)
        assert len(extras)==len(own)==len(ips)
        for ip in ips:
            n=self._params(ip)
            assert sum(exact_added(x,n) for x in own)==1
            assert sum(x.startswith("-A ufw-user-input ") and
                exact_kernel(shlex.split(x)[2:],n) for x in extras)==1
            decision(v4,n,added=True)
        return v4

    def _verify(self,desired,ips):
        s,_=self._own()
        current=self._elements(s)
        now=self.mono()
        assert set(current)<=set(desired)
        for ip,expiry in current.items():
            assert expiry<=math.ceil(desired[ip]-now)+1
        # The conservative kernel timeout may expire before the next tick.
        assert all(ip in current or deadline-now<=8 for ip,deadline in desired.items())
        self._verify_ufw(ips)
        now_rules=clean(nft_all())
        now_rules=[x for x in now_rules if not (
            "set" in x and x["set"].get("table")==TABLE and x["set"].get("name")==SET)
            and not ("rule" in x and x["rule"].get("table")==TABLE and
                     x["rule"].get("comment") in (ITAG,OTAG))]
        extra=ordered_extra(clean(self.baseline["nft"]),now_rules)
        assert len(extra)==len(ips) and all(
            x.get("rule",{}).get("family")=="ip" and
            x["rule"].get("table")=="filter" and
            x["rule"].get("chain")=="ufw-user-input" for x in extra)
        return current

    def reconcile(self,desired):
        assert self.armed and len(desired)<=2
        self._need_guard()
        self._verify(self.desired,self.rules)
        wanted=set(desired)
        # Never allow a third source, even transiently. Remove stale barrier
        # first when a source changes, preserving shared NAT union.
        remove=self.rules-wanted
        if remove:
            kept={ip:desired[ip] for ip in self.rules & wanted}
            self._need_guard()
            self._replace(kept)
            self.desired=kept
            self._verify(kept,self.rules)
            for ip in sorted(remove):
                n=self._params(ip)
                self._need_guard()
                run("ufw","--force","delete",*spec(n))
                self.rules.remove(ip)
                self._verify(kept,self.rules)
                # In persistent mode ownership of a retired rule can be
                # forgotten ONLY after exact deletion/readback. If interrupted
                # before this journal, old intent remains safe for closure.
                if self.persistent:self.requested.discard(ip)
                self._journal()
        for ip in sorted(wanted-self.rules):
            n=self._route(ip)
            before=self._verify_ufw(self.rules)
            decision(before,n) # pre-existing applicable rule must not exist
            run("ufw","--dry-run",*spec(n))
            # Persist ownership intent before mutation, never guess after error.
            self.requested.add(ip);self._journal()
            self._need_guard()
            run("ufw",*spec(n))
            self.rules.add(ip)
            self._verify(self.desired,self.rules)
            self._journal()
        # Do not keep refreshing the same lease on ordinary ticks.
        if desired!=self.desired:
            self._need_guard()
            self._replace(desired)
            self.desired=dict(desired)
        self._verify(self.desired,self.rules)
        # Last readback is the kernel set, after the potentially slower UFW checks.
        # An element reported at 0/1s cannot justify a fresh admission ACK.
        current=self._elements(self._own()[0])
        assert set(current)<=set(desired)
        now=self.mono()
        assert all(expiry<=math.ceil(desired[ip]-now)+1 for ip,expiry in current.items())
        assert all(current.get(ip,0)>1 or deadline-now<=8 for ip,deadline in desired.items())
        return frozenset(ip for ip,expiry in current.items() if expiry>1)

    def deny(self):
        # Closure remains callable after cutoff. Exact own handles only.
        if self.baseline is None:return
        a=nft_table();sets,rs,base=split_guard(a)
        if not sets and not rs:
            assert clean(a)==clean(self.baseline["guard"])
            return
        assert len(sets)==1 and len(rs)==2
        s=sets[0]
        assert s["name"]==SET and s["family"]=="inet" and s["table"]==TABLE
        assert s["type"]=="ipv4_addr" and s["size"]==2 and set(s["flags"])=={"timeout"}
        if self.handles is not None:
            assert {q["comment"]:q["handle"] for q in rs}==self.handles
        else:
            verify_aug(a,self.n,self.baseline["guard"])
        run("nft","flush","set","inet",TABLE,SET,timeout=2)
        self.desired={}
        assert not self._elements(verify_aug(nft_table(),self.n,self.baseline["guard"])[0])

    def stop_origin(self):
        failed=False
        for unit in UNITS:
            try:run("systemctl","stop",unit)
            except Exception:failed=True
        if failed:raise RuntimeError("origin closure review")


    def retire(self):
        """Only after verified origin stop; do not touch unrelated or ambiguous rules.
        May be used after crash by a closure-only instance loaded from the journal.
        Never reopen, restore data or revoke a Companion here.
        """
        for unit in UNITS:
            assert run("systemctl","show",unit,"-p","MainPID","--value").strip()=="0"
            assert run("systemctl","show",unit,"-p","ActiveState","--value").strip()=="inactive"
        self.deny()
        assert self.baseline is not None
        added,v4=ufw_added(),ipt_save()
        extra=ordered_extra(self.baseline["added"],added)
        kernel=ordered_extra(self.baseline["v4"],v4)
        present=set()
        for row in extra:
            hits=[ip for ip in self.requested if exact_added(row,self._params(ip))]
            assert len(hits)==1 and hits[0] not in present
            present.add(hits[0])
        assert len(present)<=2 and len(kernel)==len(present)
        self._verify_ufw(present)
        for ip in sorted(present):
            run("ufw","--force","delete",*spec(self._params(ip)))
            present.remove(ip)
            self._verify_ufw(present)
        self.rules=set()
        a=nft_table();sets,own,base=split_guard(a)
        if sets or own:
            s,rs=verify_aug(a,self.n,self.baseline["guard"])
            assert not self._elements(s)
            if self.handles is not None:
                assert {q["comment"]:q["handle"] for q in rs}==self.handles
            assert all(type(q["handle"]) is int and q["handle"]>0 for q in rs)
            batch([f'delete rule inet {TABLE} {q["chain"]} handle {q["handle"]}' for q in rs]+
                  [f"delete set inet {TABLE} {SET}"])
        assert clean(nft_table())==clean(self.baseline["guard"])
        assert clean(nft_all())==clean(self.baseline["nft"])
        self._verify_ufw(set())
        self.armed=False
        self._journal()

    @classmethod
    def for_closure(cls,workdir):
        """Read only root-owned immutable baseline and root journal.
        The caller is the existing independent cutoff helper under the close lock.
        No opening guard is supplied, so this instance cannot arm or admit.
        """
        assert os.geteuid()==0
        t=Path(workdir);st=t.lstat()
        assert t.resolve()==t and stat.S_ISDIR(st.st_mode) and st.st_uid==0
        assert stat.S_IMODE(st.st_mode)==0o700
        def read(name,limit):
            fd=os.open(t/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as f:
                st=os.fstat(f.fileno())
                assert stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1
                assert stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=limit
                raw=f.read(limit+1);assert len(raw)==st.st_size
            return json.loads(raw)
        baseline=read("h44-baseline.json",2*1024*1024)
        assert set(baseline)=={"network","guard","nft","v4","v6","added"}
        n=baseline.pop("network");assert set(n)=={"dst","iface","iu","ru"}
        obj=cls(workdir=t,destination=n["dst"],interface=n["iface"],
                ingress_uid=n["iu"],relay_uid=n["ru"],guard=lambda:False)
        base_check(baseline["guard"],obj.n)
        j=read("h44-network-journal.json",32768)
        legacy={"handles","requested","rules"}
        if set(j)==legacy|{"persistent","ttl_limit"}:
            assert j["persistent"] is True and type(j["ttl_limit"]) is int and 0<j["ttl_limit"]<=28800
            obj.persistent=True;obj.ttl_limit=j["ttl_limit"]
        else:assert set(j)==legacy
        assert j["handles"] is None or (
            set(j["handles"])=={ITAG,OTAG} and
            all(type(v) is int and v>0 for v in j["handles"].values()))
        assert type(j["requested"]) is list and type(j["rules"]) is list
        assert len(j["requested"])<=(2 if obj.persistent else 128) and len(j["rules"])<=2
        obj.requested={public_ipv4(x) for x in j["requested"]}
        obj.rules={public_ipv4(x) for x in j["rules"]}
        assert obj.rules<=obj.requested and len(obj.rules)==len(j["rules"])
        assert len(obj.requested)==len(j["requested"])
        obj.handles=j["handles"];obj.baseline=baseline
        return obj
