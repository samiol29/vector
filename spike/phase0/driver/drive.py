"""THROWAWAY Phase 0 PTY driver for a *test* `claude` instance (stdlib only).
Drives only the spike session spawned here; not part of the product."""
import os, pty, re, select, sys, threading, time, signal, struct, fcntl, termios, datetime

ANSI = re.compile(r'\x1b\[[0-9;?<>=]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[()][A-Za-z0-9]|\x1b[=>]')

class Session:
    def __init__(self, argv, cwd, env, rows=50, cols=160):
        self.buf = ""; self.marks = []; self.lock = threading.Lock()
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(cwd); os.execvpe(argv[0], argv, env)
        self.pid, self.fd = pid, fd
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.alive = True
        threading.Thread(target=self._rd, daemon=True).start()
    def _rd(self):
        while True:
            try:
                r, _, _ = select.select([self.fd], [], [], 0.2)
                if r:
                    d = os.read(self.fd, 65536)
                    if not d: break
                    with self.lock: self.buf += ANSI.sub("", d.decode("utf8", "replace"))
            except OSError: break
        self.alive = False
    def send(self, s): os.write(self.fd, s.encode())
    def now(self): return datetime.datetime.now().astimezone().isoformat(timespec="milliseconds")
    def mark(self, label): self.marks.append((self.now(), label)); print(self.now(), label, flush=True)
    def wait(self, pat, timeout=60, since=0):
        end = time.time() + timeout; rx = re.compile(pat, re.S)
        while time.time() < end:
            with self.lock: m = rx.search(re.sub(r"\s+", "", self.buf[since:]))
            if m: return m
            time.sleep(0.05)
        return None
    def pos(self):
        with self.lock: return len(self.buf)
    def trust(self):
        if self.wait(r"Itrustthisfolder", 8): time.sleep(1); self.send("\x1b[B"); time.sleep(1); self.send("\r"); time.sleep(1)
    def close(self):
        try: os.kill(self.pid, signal.SIGTERM)
        except OSError: pass
    def dump(self, path):
        with self.lock: open(path, "w").write(self.buf)
