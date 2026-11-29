"""Tests of exact staged shell bundle; never execute administrative bootstrap."""
import ast
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

D=Path(__file__).resolve().parent

class Bundle(unittest.TestCase):
    def test_shell_syntax(self):
        for n in ("activate.sh","worker-start.sh","montara-v2-ops.sh"):
            subprocess.run(["bash","-n",str(D/n)],check=True)
        code=(D/"activate.sh").read_text()
        blocks=re.findall(r"<<'PY'\n(.*?)\nPY\n",code,re.S)
        self.assertEqual(len(blocks),3)
        for b in blocks: ast.parse(b)
    def test_exact_pins(self):
        s=(D/"activate.sh").read_text()
        for n in ("ops.py","worker-start.sh","montara-v2-ops.sh","sudoers","sudoers-worker"):
            raw=(D/n).read_bytes()
            h=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
            self.assertIn('hashgit "$D/'+n+'" '+h,s)
    def test_fixed_policy(self):
        p=(D/"sudoers").read_text()
        lines=[l for l in p.splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines,["sentinelx ALL=(root) NOPASSWD: NOSETENV: "+
            ", ".join("/usr/local/sbin/montara-v2-ops-root "+a for a in ("status","start","stop","restart","backup"))])
        self.assertNotIn("*",lines[0])
        s=(D/"montara-v2-ops.sh").read_text()
        self.assertIn('test "$#" = 1',s)
        self.assertIn('status|start|stop|restart|backup',s)
    def test_worker_grant_is_separate_and_fenced(self):
        p=(D/"sudoers-worker").read_text()
        self.assertEqual([l for l in p.splitlines() if l and not l.startswith("#")],
            ["sentinelx ALL=(root) NOPASSWD: NOSETENV: /usr/local/sbin/montara-v2-ops-root worker"])
        s=(D/"worker-start.sh").read_text()
        self.assertIn('test "$#" = 0',s)
        self.assertIn("exec /usr/bin/sudo -n -- /usr/local/sbin/montara-v2-ops-root worker",s)
        self.assertNotIn("flock",s)
        self.assertNotIn("systemctl",s)
        a=(D/"activate.sh").read_text()
        cut=a.index('converted=1\nrm -f -- "$old_rule"')
        grant=a.index('install -o root -g root -m 0440 "$D/sudoers-worker"')
        self.assertLess(cut,grant)
        self.assertIn("no_direct_worker",a[cut:grant])
        self.assertNotIn('install -o root -g root -m 0755 "$admin/worker.before" "$worker"',a)
        self.assertNotIn('cp -a "$admin/old-rule.audit-only" "$old_rule"',a)
        revoke=a[a.index('if test "$mode" = revoke; then'):a.index('test "$mode" = install')]
        self.assertIn("permit worker",revoke)
        self.assertIn("no_direct_worker",revoke)
        self.assertNotIn('rm -f -- "$helper"',revoke)
        o=(D/"ops.py").read_text()
        self.assertIn("with exclusive():\n            result=Ops().perform(action)",o)
    def test_config_delta_mock_owner(self):
        # The actual program requires uid0. Adapt only that assertion for this
        # nonroot fixture; parse/semantic checks and atomic replacement are exact.
        s=(D/"activate.sh").read_text()
        block=re.findall(r"<<'PY'\n(.*?)\nPY\n",s,re.S)[0]
        self.assertEqual(block.count("st.st_uid==0"),1)
        block=block.replace("st.st_uid==0","st.st_uid==os.getuid()")
        import yaml
        orig='exec_mode: strict\nallowed_commands:\n  - uptime\n  - free -h\n  - df -h\n  - id\n  - /usr/local/bin/montara-test\n  - /usr/local/bin/montara-pilot-worker-start\n  - /usr/local/bin/montara-pilot-worker-status\n# private comment\nother: true\n'
        new="/usr/local/bin/montara-v2-ops"
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"config.yaml"; p.write_text(orig); p.chmod(0o600)
            for mode in ("add","remove"):
                subprocess.run(["python3","-I","-c",block,str(p),mode,new],check=True)
                if mode=="add":
                    expected=yaml.safe_load(orig); expected["allowed_commands"].append(new)
                    self.assertEqual(yaml.safe_load(p.read_text()),expected)
            self.assertEqual(p.read_text(),orig)
            self.assertEqual(p.stat().st_mode&0o777,0o600)

if __name__=="__main__": unittest.main(verbosity=2)
