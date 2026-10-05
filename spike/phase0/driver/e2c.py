import os, sys, time, json
sys.path.insert(0, os.path.dirname(__file__)); from drive import Session
S = os.environ["S"]; name="e2c"
out=json.dumps({"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]}}})
env = {k:v for k,v in os.environ.items() if not k.startswith(("CLAUDE","ANTHROPIC_","SPIKE"))}
env.update(SPIKE_LOG=f"{S}/raw/{name}.ndjson", SPIKE_TAG=name, SPIKE_PERM_OUTPUT=out, SPIKE_PERM_SLEEP="8", TERM="xterm-256color")
s = Session(["claude","--settings",f"{S}/settings.spike.json","--permission-mode","default"], f"{S}/proj", env)
s.trust(); time.sleep(3)
s.send("Run exactly this bash command and nothing else: python3 -c \"open('e2c.txt','w').write('x')\""); time.sleep(1); s.send("\r")
n=s.pos(); s.wait(r"Doyouwantto",40,n); time.sleep(3); s.mark("native allow '1'"); s.send("1")
time.sleep(14)   # hook returns setMode at ~8s after start (late)
s.mark("second prompt"); s.send("Say hi in one word."); time.sleep(1); s.send("\r"); time.sleep(8)
s.send("/exit"); time.sleep(1); s.send("\r"); time.sleep(4); s.close()
