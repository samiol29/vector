"""THROWAWAY E14 compressed soak: 3 concurrent real claude sessions, shim fast path -> stubd socket; compares shim-side counts to daemon-side frames."""
import os, sys, time, threading, shutil, random
sys.path.insert(0, os.path.dirname(__file__)); from drive import Session
S = os.environ["S"]; N = int(sys.argv[1]) if len(sys.argv) > 1 else 40
for i in (1, 2, 3):
    d = f"{S}/proj{i}"
    if not os.path.exists(d): shutil.copytree(f"{S}/proj", d, ignore=shutil.ignore_patterns("*.txt"))
def run(i):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "ANTHROPIC_", "SPIKE"))}
    env.update(TERM="xterm-256color", SPIKE_FAST="1", SPIKE_SOCK=os.path.expanduser("~/.vspike/s.sock"), SPIKE_COUNT=f"{S}/raw/soak-count.txt",
               SPIKE_SPOOL=f"{S}/raw/soak-spool.jsonl", SPIKE_LOG=f"{S}/raw/soak-perm.ndjson", SPIKE_PERM_DECISION="allow", SPIKE_TAG=f"soak{i}")
    s = Session(["claude", "--settings", f"{S}/settings.spike.json", "--permission-mode", "default"], f"{S}/proj{i}", env)
    s.trust(); time.sleep(3)
    done = 0
    for k in range(N):
        p = random.choice([f"Run exactly this bash command and nothing else: python3 -c \"print({i}{k})\"", "Use the Read tool on package.json and reply with just the name field.", "Reply with the single word ok."])
        s.send(p); time.sleep(1); s.send("\r"); n = s.pos()
        if s.wait(r"done\d?:\d\d[AP]M", 60, n): done += 1
        time.sleep(1)
    s.send("/exit"); time.sleep(1); s.send("\r"); time.sleep(4); s.close()
    print(f"session {i}: {done}/{N} turns completed", flush=True)
ts = [threading.Thread(target=run, args=(i,)) for i in (1, 2, 3)]
t0 = time.time()
for t in ts: t.start(); time.sleep(2)
for t in ts: t.join()
print(f"soak wall time {time.time()-t0:.0f}s")
