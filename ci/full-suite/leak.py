#!/usr/bin/env python3
"""Leak and reload churn check for `setura gateway run --config` on Linux, loopback only.

Rounds of HTTP load with config rewrites, aborted requests, half-sent headers, upgraded
connections, TCPRoute and UDPRoute churn. After each round the gateway is left idle and its
goroutines (--pprof), file descriptors and RSS (/proc) are sampled. Exit 1 when they stay
well above the warm baseline, when a load run reports errors, or when the gateway dies.
"""
import json, os, random, socket, struct, subprocess, sys, threading, time, urllib.request

setura, out = os.path.abspath(sys.argv[1]), sys.argv[2]
os.makedirs(out, exist_ok=True)
ROUNDS = int(os.environ.get("ROUNDS", "5"))
IDLE = int(os.environ.get("IDLE", "130"))  # longer than the 90s idle connection timeouts


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def upgrade_server(port):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port))
    ls.listen(512)

    def serve(c):
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(4096)
                if not d:
                    return
                buf += d
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            while True:
                d = c.recv(4096)
                if not d:
                    return
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = ls.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        d, a = s.recvfrom(65535)
        s.sendto(d, a)


procs = []


def spawn(name, *args):
    f = open(f"{out}/{name}.log", "w")
    p = subprocess.Popen([setura, *args], stdout=f, stderr=subprocess.STDOUT)
    procs.append(p)
    return p


e1, e2, up, udp = free_port(), free_port(), free_port(), free_port(socket.SOCK_DGRAM)
threading.Thread(target=upgrade_server, args=(up,), daemon=True).start()
threading.Thread(target=udp_echo, args=(udp,), daemon=True).start()
spawn("echo1", "echo", "--name", "a", "--listen", f"127.0.0.1:{e1}")
spawn("echo2", "echo", "--name", "b", "--listen", f"127.0.0.1:{e2}")
HTTP, TCP, UDP, ADMIN, PPROF = free_port(), free_port(), free_port(socket.SOCK_DGRAM), free_port(), free_port()


def snapshot(weight):
    return {"schema": "setura.route-specs/v1", "namespace": "n", "resources": {
        "gateways.gateway.networking.k8s.io/gw": {"gatewayClassName": "setura", "listeners": [
            {"name": "web", "protocol": "HTTP", "port": 8080},
            {"name": "tcp", "protocol": "TCP", "port": 9100},
            {"name": "udp", "protocol": "UDP", "port": 9200}]},
        "httproutes.gateway.networking.k8s.io/r": {"parentRefs": [{"name": "gw", "sectionName": "web"}], "rules": [
            {"matches": [{"path": {"type": "PathPrefix", "value": "/ws"}}], "backendRefs": [{"name": "up", "port": 80}]},
            {"matches": [{"path": {"type": "PathPrefix", "value": "/"}}], "backendRefs": [
                {"name": "a", "port": 80, "weight": weight}, {"name": "b", "port": 80, "weight": 100 - weight}]}]},
        "tcproutes.gateway.networking.k8s.io/t": {"parentRefs": [{"name": "gw", "sectionName": "tcp"}],
            "rules": [{"backendRefs": [{"name": "a", "port": 80}]}]},
        "udproutes.gateway.networking.k8s.io/u": {"parentRefs": [{"name": "gw", "sectionName": "udp"}],
            "rules": [{"backendRefs": [{"name": "dg", "port": 80}]}]}},
        "backends": {"a:80": {"endpoints": [f"127.0.0.1:{e1}"]}, "b:80": {"endpoints": [f"127.0.0.1:{e2}"]},
                     "up:80": {"endpoints": [f"127.0.0.1:{up}"]}, "dg:80": {"endpoints": [f"127.0.0.1:{udp}"]}}}


cfg = f"{out}/config.json"


def write_cfg(w):
    with open(cfg + ".new", "w") as f:
        json.dump(snapshot(w), f)
    os.replace(cfg + ".new", cfg)


write_cfg(50)
gw = spawn("gateway", "gateway", "run", "--config", cfg, "--port-map", f"8080={HTTP},9100={TCP},9200={UDP}",
           "--admin", f"127.0.0.1:{ADMIN}", "--pprof", f"127.0.0.1:{PPROF}", "--access-log", "off",
           "--udp-idle-timeout", "10s")


def get(url, timeout=5):
    return urllib.request.urlopen(url, timeout=timeout).read()


for _ in range(100):
    try:
        get(f"http://127.0.0.1:{ADMIN}/ready")
        socket.create_connection(("127.0.0.1", HTTP), 1).close()
        break
    except Exception:
        time.sleep(0.2)

failures = []


def sample(label):
    rt = json.loads(get(f"http://127.0.0.1:{PPROF}/debug/runtime"))
    fds = len(os.listdir(f"/proc/{gw.pid}/fd"))
    s = {"label": label, "goroutines": rt["goroutines"], "fds": fds,
         "rss_mib": round(rt["rss_bytes"] / 1048576, 1), "heap_inuse_mib": round(rt["heap_inuse_bytes"] / 1048576, 1)}
    print(json.dumps(s), flush=True)
    with open(f"{out}/goroutines-{label}.txt", "wb") as f:
        f.write(get(f"http://127.0.0.1:{PPROF}/debug/pprof/goroutine?debug=1", 30))
    return s


def conn(port=None):
    c = socket.create_connection(("127.0.0.1", port or HTTP), 5)
    c.settimeout(5)
    return c


def rst(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()


counts = {}


def churn(name, n, fn):
    ok = 0
    err = None
    for i in range(n):
        try:
            fn(i)
            ok += 1
        except Exception as e:
            err = repr(e)
    counts[name] = (ok, n)
    print(f"  {name}: {ok}/{n}" + (f" last error {err}" if err else ""), flush=True)
    if ok < n * 0.98:
        failures.append(f"{name}: only {ok}/{n} succeeded ({err})")


def aborted(i):
    c = conn()
    if i % 3 == 0:
        c.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n" + b"z" * 1000)
    elif i % 3 == 1:
        c.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    else:
        c.sendall(b"GET / HTTP/1.1\r\nHos")
    rst(c) if i % 2 else c.close()


def upgraded(i):
    c = conn()
    c.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += c.recv(4096) or _die()
    assert buf.startswith(b"HTTP/1.1 101"), buf[:80]
    c.sendall(b"ping")
    got = buf.split(b"\r\n\r\n", 1)[1]
    while len(got) < 4:
        got += c.recv(4096) or _die()
    rst(c) if i % 2 else c.close()


def _die():
    raise OSError("closed early")


def tcp(i):
    c = conn(TCP)
    c.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    r = c.recv(4096)
    assert r.startswith(b"HTTP/1.1 200"), r[:80]
    rst(c) if i % 2 else c.close()


def udpc(i):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(b"x%d" % i, ("127.0.0.1", UDP))
    assert s.recv(100) == b"x%d" % i
    s.close()


def load(label, secs):
    p = subprocess.Popen([setura, "load", f"http://x.test:{HTTP}/", "--address", "127.0.0.1", "--concurrency", "64",
                          "--duration", f"{secs}s", "--warmup", "1s", "--json-out", f"{out}/load-{label}.json"],
                         stdout=open(f"{out}/load-{label}.log", "w"), stderr=subprocess.STDOUT)
    return p


def finish(p, label):
    rc = p.wait()
    print(open(f"{out}/load-{label}.log").read(), flush=True)
    if rc:
        failures.append(f"load {label}: exit {rc} (config reloads were running)")


# warm up so that lazy pools and goroutines exist before the baseline
p = load("warm", 5)
finish(p, "warm")
churn("warm-tcp", 20, tcp)
churn("warm-udp", 20, udpc)
churn("warm-upgrade", 20, upgraded)
time.sleep(IDLE)
base = sample("baseline")
samples = [base]
for r in range(1, ROUNDS + 1):
    print(f"== round {r}", flush=True)
    p = load(f"r{r}", 40)
    reloads = 0
    t = time.time()
    while time.time() - t < 20:
        write_cfg(random.randint(1, 99))
        reloads += 1
        time.sleep(0.6)
    print(f"  {reloads} config rewrites", flush=True)
    churn("aborted", 900, aborted)
    churn("upgraded", 400, upgraded)
    churn("tcp", 600, tcp)
    churn("udp", 600, udpc)
    finish(p, f"r{r}")
    if gw.poll() is not None:
        failures.append(f"gateway exited {gw.returncode}")
        break
    sample(f"busy{r}")
    time.sleep(IDLE)
    samples.append(sample(f"idle{r}"))
    get(f"http://127.0.0.1:{ADMIN}/ready")

st = json.loads(get(f"http://127.0.0.1:{ADMIN}/status"))
print("status:", json.dumps(st)[:1500])
last = samples[-1]
for key, slack in (("goroutines", 25), ("fds", 20)):
    if last[key] > base[key] + slack:
        failures.append(f"{key} grew from {base[key]} to {last[key]} after idle")
if last["rss_mib"] > base["rss_mib"] * 3 + 50 and last["rss_mib"] > samples[-2]["rss_mib"] * 1.15:
    failures.append(f"RSS still growing: {[s['rss_mib'] for s in samples]}")
gw.terminate()
try:
    rc = gw.wait(60)
    print("gateway exit on SIGTERM:", rc)
    if rc:
        failures.append(f"gateway exit {rc} on SIGTERM")
except subprocess.TimeoutExpired:
    failures.append("gateway did not exit 60s after SIGTERM")
for p in procs:
    if p.poll() is None:
        p.kill()
json.dump({"samples": samples, "failures": failures}, open(f"{out}/result.json", "w"), indent=1)
print("FAIL:\n  " + "\n  ".join(failures) if failures else "PASS: no leak, no load errors")
sys.exit(1 if failures else 0)
