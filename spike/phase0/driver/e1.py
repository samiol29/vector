import os, sys, time
sys.path.insert(0, os.path.dirname(__file__)); from drive import Session
S = os.environ["S"]; tag = sys.argv[1]; sleep = sys.argv[2]; extra = sys.argv[3:]
env = dict({k:v for k,v in os.environ.items() if not k.startswith(("CLAUDE","ANTHROPIC_"))}, SPIKE_LOG=f"{S}/raw/{tag}.ndjson", SPIKE_TAG=tag, SPIKE_PERM_SLEEP=sleep, SPIKE_PERM_DECISION=os.environ.get("DEC","none"), TERM="xterm-256color")
s = Session(["claude", "--settings", f"{S}/settings.spike.json", "--permission-mode", "default"] + extra, f"{S}/proj", env)
s.trust(); time.sleep(3)
PROMPT = os.environ.get("PROMPT", "Run exactly this bash command and nothing else: python3 -c \"open('e1-file.txt','w').write('x')\"")
s.mark("typing prompt"); s.send(PROMPT); time.sleep(1); s.send("\r")
p = s.pos(); s.mark("prompt sent")
m = s.wait(r"Doyouwantto|1\.Yes", 70, p)
s.mark("DIALOG VISIBLE" if m else "dialog never seen within 70s")
AT=float(os.environ.get("ANSWER_AT","5")); KEY=os.environ.get("KEY","1")
if m:
    if AT>=0:
        time.sleep(AT); s.mark(f"answer in terminal: {KEY!r}"); s.send(KEY)
        time.sleep(float(os.environ.get("TAIL","12")))
    else:
        time.sleep(float(os.environ.get("HOLD_WATCH","45"))); s.mark("watch window over; screen follows")
s.dump(f"{S}/raw/{tag}.screen.txt"); s.close()
for t, l in s.marks: pass
