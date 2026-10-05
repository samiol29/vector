"""THROWAWAY E12: a real `claude --remote-control` test session that lives across a Mac sleep; logs RC state and hook continuity."""
import os, sys, time, re
sys.path.insert(0, os.path.dirname(__file__)); from drive import Session
S = os.environ["S"]; out = open(f"{S}/raw/e12-rc.log", "a", buffering=1)
def log(m): out.write(f"{time.strftime('%H:%M:%S')} wall={time.time():.0f} mono={time.monotonic():.0f} {m}\n")
env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE", "ANTHROPIC_", "SPIKE"))}
env.update(TERM="xterm-256color", SPIKE_FAST="1", SPIKE_SOCK=os.path.expanduser("~/.vspike/s.sock"), SPIKE_COUNT=f"{S}/raw/e12-count.txt", SPIKE_TAG="e12")
s = Session(["claude", "--settings", f"{S}/settings.spike.json", "--permission-mode", "default", "--remote-control", "vector-e12-spike"], f"{S}/proj", env)
s.trust(); time.sleep(12); log("session up")
def rc_state():
    with s.lock: tail = re.sub(r"\s+", " ", s.buf[-3000:])
    m = re.findall(r"(/remote-control ?is ?active|Remote ?Control ?(?:reconnect\w*|disconnect\w*|connect\w*)|/rc (?:active|connecting|reconnecting|disconnected)\S*)", tail, re.I)
    return m[-1] if m else "?"
def turn(tag):
    s.send(f"Reply with the single word {tag}."); time.sleep(1); s.send("\r"); n = s.pos()
    ok = s.wait(r"done\d?:\d\d[AP]M", 60, n); log(f"turn {tag} completed={bool(ok)} rc={rc_state()}")
turn("before")
last_wall, last_mono = time.time(), time.monotonic(); woke = False; t0 = time.time()
while time.time() - t0 < 1200 and not (woke and time.time() - woke_at > 90):
    time.sleep(5); w, m = time.time(), time.monotonic()
    if (w - last_wall) - (m - last_mono) > 30 and not woke:
        woke = True; woke_at = w; log(f"WAKE seen by claude-session driver: wall_gap={w-last_wall:.0f}s mono_gap={m-last_mono:.0f}s rc={rc_state()}")
        time.sleep(20); log(f"20s after wake rc={rc_state()}"); turn("after")
    last_wall, last_mono = w, m
log(f"final rc={rc_state()} alive={s.alive}"); s.send("/exit"); time.sleep(1); s.send("\r"); time.sleep(4); s.close(); log("closed")
