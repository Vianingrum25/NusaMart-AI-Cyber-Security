"""Simulator trafik lab. HANYA menarget 127.0.0.1. Tiap sesi memakai IP sumber loopback sendiri."""
import argparse, asyncio, json, random, time

PORT = 18080

async def http(ip, method="GET", body=b""):
    try:
        r, w = await asyncio.open_connection("127.0.0.1", PORT, local_addr=(ip, 0))
        w.write(f"{method} /login HTTP/1.1\r\nHost: nusamart.lab\r\nContent-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n".encode() + body)
        await w.drain(); line = await r.readline(); await r.read(); w.close()
        return int(line.split()[1])
    except (OSError, IndexError):
        return 0

async def syn(ip, port):
    try:
        _, w = await asyncio.open_connection("127.0.0.1", port, local_addr=(ip, 0)); w.close()
    except OSError:
        pass

async def session(kind, ip, rng, dur, log):
    start = time.time(); rec = {"ip": ip, "kind": kind, "start": start, "codes": []}
    log.append(rec)
    fails = rng.randint(1, 3) if kind == "benign" else 0
    if kind == "benign_forgot": fails = rng.randint(5, 9)
    ports = rng.sample(range(20000, 30000), 2000); gap = rng.uniform(.6, 2.5); i = 0
    while time.time() - start < dur:
        if kind in ("benign", "benign_forgot"):
            if i < fails: code = await http(ip, "POST", b"user=a&password=salah")
            elif i == fails: code = await http(ip, "POST", b"user=a&password=benar")
            else: code = await http(ip)
            wait = rng.uniform(.3, 1.0) if kind == "benign_forgot" else gap
        elif kind == "brute_force":
            code = await http(ip, "POST", b"user=admin&password=x%d" % i); wait = gap / 5
        elif kind == "slow_brute":
            code = await http(ip, "POST", b"user=admin&password=x%d" % i); wait = rng.uniform(3.5, 5)
        elif kind == "port_scan":
            await syn(ip, ports[i]); code = None; wait = gap / 8
        else:  # slow_scan
            await syn(ip, ports[i]); code = None; wait = rng.uniform(3.5, 5)
        if code is not None: rec["codes"].append((round(time.time(), 3), code))
        i += 1; await asyncio.sleep(wait)

async def run(plan, seed, dur, out, subnet):
    rng = random.Random(seed); log = []; jobs = []; n = 1
    for kind, count in plan.items():
        for _ in range(count):
            d = dur * 3 if kind.startswith("slow") else dur
            jobs.append(session(kind, f"127.{subnet}.0.{n}", random.Random(rng.random()), d, log)); n += 1
    await asyncio.gather(*jobs)
    with open(out, "w") as f: json.dump(log, f)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--dur", type=float, default=20); ap.add_argument("--out", required=True)
    ap.add_argument("--subnet", type=int, default=1)
    a = ap.parse_args()
    asyncio.run(run(json.loads(a.plan), a.seed, a.dur, a.out, a.subnet))
