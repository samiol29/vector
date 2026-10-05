import os, sys, time, re
sys.path.insert(0, os.path.dirname(__file__)); from drive import Session
S = os.environ["S"]; name = "rc"
env = {k:v for k,v in os.environ.items() if not k.startswith(("CLAUDE","ANTHROPIC_","SPIKE"))}
env.update(SPIKE_LOG=f"{S}/raw/{name}.ndjson", SPIKE_TAG=name, TERM="xterm-256color")
s = Session(["claude","--settings",f"{S}/settings.spike.json","--permission-mode","default","--remote-control","vector-phase0-spike"], f"{S}/proj", env)
s.trust(); time.sleep(12)
s.send("Say hi in one word."); time.sleep(1); s.send("\r"); time.sleep(15)
s.mark("/exit"); s.send("/exit"); time.sleep(1); s.send("\r"); time.sleep(6)
s.dump(f"{S}/raw/{name}.screen.txt"); s.close()
