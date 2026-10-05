import os, sys, time, json
sys.path.insert(0, os.path.dirname(__file__)); from drive import Session
S = os.environ["S"]; name = "life"
env = {k:v for k,v in os.environ.items() if not k.startswith(("CLAUDE","ANTHROPIC_","SPIKE"))}
env.update(SPIKE_LOG=f"{S}/raw/{name}.ndjson", SPIKE_TAG=name, SPIKE_PERM_DECISION="allow", TERM="xterm-256color")
s = Session(["claude","--settings",f"{S}/settings.spike.json","--permission-mode","default"], f"{S}/proj", env)
s.trust(); time.sleep(3)
def prompt(p, wait=45):
    s.send(p); time.sleep(1); s.send("\r"); s.mark("sent: "+p[:50]); n = s.pos()
    s.wait(r"done\d?:\d\d[AP]M|Interrupted", wait, n); time.sleep(3)
prompt("Use the Agent tool to spawn one general-purpose subagent that reads package.json and returns its name field. Then reply ok.", 90)
prompt("Run this bash command: cd /tmp && pwd")
s.mark("SHIFT+TAB sent"); s.send("\x1b[Z"); time.sleep(25); s.mark("25s idle after shift+tab (no prompt)")
prompt("Say hi in one word.")
s.mark("/compact"); s.send("/compact"); time.sleep(1); s.send("\r"); time.sleep(25)
s.mark("/clear"); s.send("/clear"); time.sleep(1); s.send("\r"); time.sleep(5)
s.mark("idle 70s"); time.sleep(70)
s.mark("/exit"); s.send("/exit"); time.sleep(1); s.send("\r"); time.sleep(6)
s.dump(f"{S}/raw/{name}.screen.txt"); s.close()
