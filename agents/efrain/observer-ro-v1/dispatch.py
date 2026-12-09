#!/usr/bin/python3 -I
"""Unprivileged SSH forced-command boundary. No shell dispatch."""
import json,os,subprocess,sys
COMMANDS={"estado":"/usr/local/sbin/montara-h43-inspect-state","conciliacion":"/usr/local/sbin/montara-h43-inspect-closed"}
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","HOME":"/"}
def select(command):
    return COMMANDS.get(command) if type(command) is str else None
def main():
    if os.geteuid()==0 or len(sys.argv)!=1 or not sys.flags.isolated:return 2
    target=select(os.environ.get("SSH_ORIGINAL_COMMAND"))
    if target is None:
        print('{"version":"observer-ro-v1","status":"DENIED"}');return 2
    try:
        # Fixed two targets, no command interpolation, no forwarded input/env.
        result=subprocess.run(["/usr/bin/sudo","-n","--",target],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,cwd="/",env=ENV,timeout=45,check=False)
        if len(result.stdout)>16384 or result.returncode not in (0,3,4):raise ValueError()
        data=json.loads(result.stdout)
        if not isinstance(data,dict) or data.get("version")!="observer-ro-v1" or data.get("operation")!=os.environ["SSH_ORIGINAL_COMMAND"] or data.get("continuation_authorized") is not False or data.get("status")!={0:"READ_ONLY",3:"BUSY",4:"STOP_PRESERVE"}[result.returncode]:raise ValueError()
        # Output only the fixed reader's structured report. Sudo logs its exact command.
        print(json.dumps(data,sort_keys=True,separators=(",",":"),allow_nan=False));return result.returncode
    except Exception:
        print('{"version":"observer-ro-v1","status":"STOP_PRESERVE"}');return 4
if __name__=="__main__":sys.exit(main())
