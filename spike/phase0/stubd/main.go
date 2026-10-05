// THROWAWAY Phase 0 daemon stub. Loopback-only HTTP (127.0.0.1:7317) + same-UID unix socket.
// Exercises: tailscale serve HTTPS path, owner-header check, SSE + Last-Event-ID, signed-decision verify (real Secure Enclave key),
// shim->socket frame ingest (counts/latency), wake detection (E12), HID idle presence (E13).
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ev struct {
	Seq  int64           `json:"seq"`
	Type string          `json:"type"`
	T    string          `json:"t"`
	Data json.RawMessage `json:"data,omitempty"`
}

var (
	mu      sync.Mutex
	seq     int64
	ring    []ev
	subs    = map[chan ev]bool{}
	counts  = map[string]int{}
	frames  int
	wakes   []map[string]any
	hidIdle float64
	devPub  *ecdsa.PublicKey
	owner   = os.Getenv("OWNER_LOGIN")
	devMode = os.Getenv("SPIKE_DEV") == "1"
	chals   = map[string]time.Time{}
	logf    *log.Logger
)

func publish(typ string, data any) {
	b, _ := json.Marshal(data)
	mu.Lock()
	seq++
	e := ev{Seq: seq, Type: typ, T: time.Now().Format(time.RFC3339Nano), Data: b}
	ring = append(ring, e)
	if len(ring) > 5000 {
		ring = ring[len(ring)-5000:]
	}
	for c := range subs {
		select {
		case c <- e:
		default:
		}
	}
	mu.Unlock()
}

func ownerOK(w http.ResponseWriter, r *http.Request) bool {
	login := r.Header.Get("Tailscale-User-Login")
	if login == "" && devMode {
		return true
	}
	if owner == "" || login != owner {
		logf.Printf("owner check FAILED login=%q remote=%s xff=%q", login, r.RemoteAddr, r.Header.Get("X-Forwarded-For"))
		http.Error(w, `{"error":{"code":"forbidden"}}`, 403)
		return false
	}
	return true
}

func main() {
	home := os.Getenv("STUB_HOME")
	lf, _ := os.OpenFile(home+"/stubd.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	logf = log.New(lf, "", log.LstdFlags|log.Lmicroseconds)
	// device public key (X9.63) from the SE vectors
	raw, _ := os.ReadFile(os.Getenv("SE_VECTORS"))
	var m map[string]any
	json.Unmarshal(raw, &m)
	b, _ := base64.StdEncoding.DecodeString(m["device_pub_x963"].(string))
	var err error
	if devPub, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b); err != nil {
		log.Fatal(err)
	}

	// unix socket (0600 in 0700 dir)
	sock := os.Getenv("STUB_SOCK")
	os.Remove(sock)
	ul, err := net.Listen("unix", sock)
	if err != nil {
		log.Fatal(err)
	}
	os.Chmod(sock, 0o600)
	go func() {
		for {
			c, err := ul.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 1<<20), 1<<20)
				for sc.Scan() {
					var f struct {
						Event   string `json:"event"`
						Session string `json:"session"`
					}
					json.Unmarshal(sc.Bytes(), &f)
					mu.Lock()
					frames++
					counts[f.Event]++
					mu.Unlock()
					publish("hook."+f.Event, map[string]string{"session": f.Session})
				}
			}()
		}
	}()

	// ticker: wake detection (E12) every 5 s
	go func() {
		lastWall, lastMono := time.Now(), time.Now()
		for range time.Tick(5 * time.Second) {
			now := time.Now()
			// Wall gap from UnixNano (no monotonic reading); mono gap via Sub (monotonic; mach time stops during sleep on macOS).
			wallGap := time.Duration(now.UnixNano() - lastWall.UnixNano())
			mono := now.Sub(lastMono)
			if wallGap-mono > 30*time.Second {
				w := map[string]any{"slept_seconds": (wallGap - mono).Seconds(), "wall_gap": wallGap.Seconds(), "mono_gap": mono.Seconds()}
				mu.Lock()
				wakes = append(wakes, w)
				mu.Unlock()
				logf.Printf("WAKE detected %v", w)
				publish("daemon.wake_detected", w)
			}
			lastWall, lastMono = now, now
		}
	}()
	// presence poller (E13) every 5 s
	go func() {
		for range time.Tick(5 * time.Second) {
			out, _ := exec.Command("ioreg", "-c", "IOHIDSystem").Output()
			for _, l := range strings.Split(string(out), "\n") {
				if i := strings.Index(l, `"HIDIdleTime" = `); i >= 0 {
					ns, _ := strconv.ParseFloat(strings.TrimSpace(l[i+len(`"HIDIdleTime" = `):]), 64)
					mu.Lock()
					hidIdle = ns / 1e9
					mu.Unlock()
					logf.Printf("presence hid_idle_s=%.1f", ns/1e9)
					break
				}
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if !ownerOK(w, r) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		hdr := map[string]string{}
		for _, k := range []string{"Tailscale-User-Login", "Tailscale-User-Name", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "Host", "User-Agent"} {
			hdr[k] = r.Header.Get(k)
		}
		hdr["Host"] = r.Host
		hdr["RemoteAddr"] = r.RemoteAddr
		presence := "active"
		if hidIdle >= 90 {
			presence = "away"
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "headers": hdr, "last_seq": seq, "frames": frames, "counts": counts, "wakes": wakes, "hid_idle_s": hidIdle, "presence": presence})
	})
	mux.HandleFunc("/api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		if !ownerOK(w, r) {
			return
		}
		fl := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		since, _ := strconv.ParseInt(r.Header.Get("Last-Event-ID"), 10, 64)
		c := make(chan ev, 256)
		mu.Lock()
		subs[c] = true
		var backlog []ev
		oldest := int64(0)
		if len(ring) > 0 {
			oldest = ring[0].Seq
		}
		for _, e := range ring {
			if e.Seq > since {
				backlog = append(backlog, e)
			}
		}
		last := seq
		mu.Unlock()
		defer func() { mu.Lock(); delete(subs, c); mu.Unlock() }()
		fmt.Fprintf(w, "retry: 3000\n\n")
		if since > 0 && (since < oldest-1 || since > last) {
			fmt.Fprintf(w, "event: reset\ndata: {\"reason\":\"gap\",\"last_seq\":%d}\n\n", last)
			backlog = nil
		}
		for _, e := range backlog {
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "id: %d\nevent: ev\ndata: %s\n\n", e.Seq, b)
		}
		fl.Flush()
		hb := time.NewTicker(15 * time.Second)
		defer hb.Stop()
		logf.Printf("SSE open since=%d backlog=%d", since, len(backlog))
		for {
			select {
			case e := <-c:
				b, _ := json.Marshal(e)
				fmt.Fprintf(w, "id: %d\nevent: ev\ndata: %s\n\n", e.Seq, b)
				fl.Flush()
			case <-hb.C:
				mu.Lock()
				l := seq
				mu.Unlock()
				fmt.Fprintf(w, "event: hb\ndata: {\"t\":%q,\"last_seq\":%d}\n\n", time.Now().Format(time.RFC3339), l)
				fl.Flush()
			case <-r.Context().Done():
				logf.Printf("SSE closed")
				return
			}
		}
	})
	mux.HandleFunc("/spike/challenge", func(w http.ResponseWriter, r *http.Request) {
		if !ownerOK(w, r) {
			return
		}
		b := make([]byte, 32)
		rand.Read(b)
		ch := base64.RawURLEncoding.EncodeToString(b)
		mu.Lock()
		chals[ch] = time.Now().Add(90 * time.Second)
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"challenge": ch})
	})
	mux.HandleFunc("/spike/decision", func(w http.ResponseWriter, r *http.Request) {
		if !ownerOK(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var body struct{ Statement, Signature string }
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			http.Error(w, `{"error":{"code":"bad_request"}}`, 400)
			return
		}
		st, _ := base64.RawURLEncoding.DecodeString(body.Statement)
		sig, _ := base64.StdEncoding.DecodeString(body.Signature)
		h := sha256.Sum256(st)
		okSig := ecdsa.VerifyASN1(devPub, h[:], sig)
		var s struct {
			Challenge string `json:"challenge"`
		}
		json.Unmarshal(st, &s)
		mu.Lock()
		exp, have := chals[s.Challenge]
		delete(chals, s.Challenge)
		mu.Unlock()
		valid := okSig && have && time.Now().Before(exp)
		logf.Printf("decision: sig_ok=%v challenge_ok=%v statement=%s", okSig, have, st)
		publish("spike.decision", map[string]any{"sig_ok": okSig, "challenge_ok": have})
		if !valid {
			w.WriteHeader(422)
		}
		json.NewEncoder(w).Encode(map[string]any{"verified": valid, "sig_ok": okSig, "challenge_ok": have})
	})
	srv := &http.Server{Addr: "127.0.0.1:7317", Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 120 * time.Second}
	logf.Printf("stubd listening %s sock=%s owner=%q dev=%v", srv.Addr, sock, owner, devMode)
	log.Fatal(srv.ListenAndServe())
}
