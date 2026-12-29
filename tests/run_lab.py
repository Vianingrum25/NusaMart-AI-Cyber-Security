"""Orkestrasi: jalankan target, Suricata, layanan, lalu simulator trafik."""
import json, os, shutil, subprocess, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; os.chdir(ROOT)
os.environ["PYTHONPATH"] = str(ROOT)
PY = sys.executable

def start(cmd, log):
    return subprocess.Popen(cmd, stdout=open(log, "w"), stderr=subprocess.STDOUT)

def lab(name, plan, seed, dur, subnet, mode):
    for d in ("artifacts/eve", "artifacts/runs/" + name):
        shutil.rmtree(d, ignore_errors=True); Path(d).mkdir(parents=True)
    for f in ("blocklist.json", "siem.db", "alerts.jsonl", "soar_audit.jsonl", "windows.jsonl"):
        Path("artifacts", f).unlink(missing_ok=True)
    procs = [start([PY, "-m", "nusamart.target"], "/tmp/target.log"),
             start(["suricata", "--pcap=lo", "-k", "none", "-S", "suricata/nusamart.rules",
                    "-l", "artifacts/eve"], "/tmp/suricata.log")]
    if mode != "collect":
        for mod, port in (("ai_service", 18001), ("siem_soar", 18002)):
            procs.append(start([PY, "-m", "uvicorn", f"nusamart.{mod}:app", "--port", str(port)], f"/tmp/{mod}.log"))
    for _ in range(90):
        if "Engine started" in Path("/tmp/suricata.log").read_text(): break
        time.sleep(1)
    else: raise SystemExit(Path("/tmp/suricata.log").read_text())
    time.sleep(3)
    cmd = [PY, "-m", "nusamart.pipeline"]
    if mode == "collect": cmd += ["--collect", "data/train_windows.jsonl"]
    if mode == "tuned": cmd += ["--long-window"]
    procs.append(start(cmd, "/tmp/pipeline.log")); time.sleep(2)
    out = "data/train_sessions.json" if mode == "collect" else f"artifacts/runs/{name}/sessions.json"
    subprocess.run([PY, "tests/traffic.py", "--plan", json.dumps(plan), "--seed", str(seed),
                    "--dur", str(dur), "--out", out, "--subnet", str(subnet)], check=True)
    time.sleep(4)
    if mode != "collect":
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            b = p.chromium.launch(); g = b.new_page(viewport={"width": 1280, "height": 720})
            g.goto("http://127.0.0.1:18002/"); g.screenshot(path=f"artifacts/runs/{name}/dashboard.png"); b.close()
        for f in ("alerts.jsonl", "soar_audit.jsonl", "windows.jsonl"):
            if Path("artifacts", f).exists(): shutil.copy(f"artifacts/{f}", f"artifacts/runs/{name}/{f}")
        lines = Path("artifacts/eve/eve.json").read_text().splitlines()
        sample = [l for l in lines if '"event_type":"http"' in l][:5] + [l for l in lines if "9000001" in l][:5]
        Path(f"artifacts/runs/{name}/eve_sample.json").write_text("\n".join(sample))
    alive = [p.poll() is None for p in procs]
    for p in reversed(procs): p.terminate()
    for p in procs: p.wait()
    print(name, "selesai; proses hidup:", alive)

if __name__ == "__main__":
    what = sys.argv[1]
    attack = {"benign": 10, "benign_forgot": 3, "brute_force": 10, "port_scan": 10, "slow_brute": 5, "slow_scan": 5}
    if what == "collect":
        Path("data/train_windows.jsonl").unlink(missing_ok=True)
        lab("train", {"benign": 36, "benign_forgot": 8, "brute_force": 30, "port_scan": 30}, 7, 30, 1, "collect")
    elif what == "baseline": lab("baseline", {"benign": 20}, 11, 25, 2, "ml")
    elif what == "redteam": lab("redteam", attack, 23, 25, 3, "ml")
    elif what == "tuned": lab("tuned", attack, 47, 25, 5, "tuned")   # seed baru = validasi
