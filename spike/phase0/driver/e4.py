import os, sys, time, json
sys.path.insert(0, os.path.dirname(__file__)); from drive import Session
S = os.environ["S"]; name = sys.argv[1]
CMD = "python3 -c \"open('e4-file.txt','w').write('x')\""
P = lambda d: json.dumps({"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": d}})
SC = {
 "setmode": (P({"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]}),
   ["Run exactly this bash command and nothing else: "+CMD, "Use the Write tool to create a file named a2.txt containing hi. Nothing else."]),
 "addrules": (P({"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"session","rules":[{"toolName":"Bash","ruleContent":CMD}]}]}),
   ["Run exactly this bash command and nothing else: "+CMD, "Run exactly this bash command and nothing else: "+CMD]),
 "interrupt": (P({"behavior":"deny","message":"spike interrupt","interrupt":True}),
   ["Run exactly this bash command and nothing else: "+CMD]),
}
SC["batch"]=(P({"behavior":"allow"}), [
 "Make these Bash tool calls, each as its own separate call, sequentially, one at a time, with no commentary: (1) python3 -c \"print(1)\" (2) python3 -c \"import sys; sys.exit(3)\" (3) false (4) python3 -c \"print(2)\" (5) bash -c \"exit 3\" (6) python3 -c \"print(3)\"",
 "Now make these 3 Bash calls in parallel in a single message: python3 -c \"print('p1')\" ; python3 -c \"print('p2')\" ; python3 -c \"print('p3')\""])
out, prompts = SC[name]
env = {k:v for k,v in os.environ.items() if not k.startswith(("CLAUDE","ANTHROPIC_","SPIKE"))}
env.update(SPIKE_LOG=f"{S}/raw/{name}.ndjson", SPIKE_TAG=name, SPIKE_PERM_OUTPUT=out, TERM="xterm-256color")
s = Session(["claude","--settings",f"{S}/settings.spike.json","--permission-mode","default"], f"{S}/proj", env)
s.trust(); time.sleep(3)
for p in prompts:
    s.send(p); time.sleep(1); s.send("\r"); s.mark("sent: "+p[:40])
    n = s.pos(); s.wait(r"done\d?:\d\d[AP]M|Interrupted", 40, n); time.sleep(3)
s.dump(f"{S}/raw/{name}.screen.txt"); s.close()
