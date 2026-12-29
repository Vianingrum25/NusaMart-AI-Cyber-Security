"""Layer 1-2: membaca EVE JSON Suricata secara streaming, membentuk fitur, memanggil AI, meneruskan ke SIEM."""
import argparse, json, time
from collections import defaultdict, deque
import httpx
from nusamart.common import FEATURES, WINDOW, WEB_PORT, AI_PORT, SIEM_PORT, features

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--eve", default="artifacts/eve/eve.json")
    ap.add_argument("--collect", help="simpan window ke berkas (mode pengumpulan data latih)")
    ap.add_argument("--long-window", action="store_true", help="aturan korelasi 60 detik (tahap tuning)")
    a = ap.parse_args()
    short, long_ = defaultdict(deque), defaultdict(deque)
    dirty, last_tick = set(), 0.0
    http = httpx.Client(timeout=5)
    out = open(a.collect or "artifacts/windows.jsonl", "a")
    f = open(a.eve); buf = ""
    while True:
        line = f.readline()
        if line:
            buf += line
            if not buf.endswith("\n"): continue
            e, buf = json.loads(buf), ""
            ev = None
            if e.get("event_type") == "alert" and e["alert"]["signature_id"] == 9000001:
                ev = (e["src_ip"], "syn", e["dest_port"])
            elif e.get("event_type") == "http" and e.get("dest_port") == WEB_PORT:
                ev = (e["src_ip"], "http", e["http"].get("status", 0))
            if ev:
                ip = ev[0]; item = (time.time(), ev[1], ev[2])
                short[ip].append(item); long_[ip].append(item); dirty.add(ip)
        else:
            time.sleep(0.02)
        now = time.time()
        if now - last_tick < 0.5: continue
        last_tick = now
        for ip in list(dirty):
            for q, span in ((short[ip], WINDOW), (long_[ip], 60)):
                while q and now - q[0][0] > span: q.popleft()
            if not short[ip] and not long_[ip]: dirty.discard(ip); continue
            v = features(short[ip]); row = {"ts": now, "src_ip": ip, "values": v}
            if not a.collect and short[ip]:
                r = http.post(f"http://127.0.0.1:{AI_PORT}/predict", json={"values": v}).json()
                row.update(label=r["label"], score=r["threat_score"], inference_ms=r["inference_ms"])
                alert = None
                if r["label"] != "benign":
                    alert = {"src_ip": ip, "label": r["label"], "threat_score": r["threat_score"],
                             "explanation": r["explanation"], "window": dict(zip(FEATURES, v))}
                elif a.long_window:
                    lv = dict(zip(FEATURES, features(long_[ip])))
                    hit = ("brute_force" if lv["failed_logins"] >= 8 and lv["fail_ratio"] >= .8 else
                           "port_scan" if lv["unique_ports"] >= 8 else None)
                    if hit:
                        alert = {"src_ip": ip, "label": hit, "threat_score": 0.75,
                                 "rule": "correlation_60s", "window": lv}
                if alert:
                    alert["guard"] = a.long_window
                    res = http.post(f"http://127.0.0.1:{SIEM_PORT}/webhook", json=alert).json()
                    row.update(action=res["action"], action_ts=res["effective_ts"],
                               rule=alert.get("rule", "ml"))
            out.write(json.dumps(row) + "\n")
        out.flush()

if __name__ == "__main__":
    main()
