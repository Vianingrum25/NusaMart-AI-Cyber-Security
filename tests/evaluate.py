"""Hitung metrik per sesi dan per window dari log run."""
import json, statistics as st
from nusamart.common import pseudonym, WINDOW
ATT = {"brute_force": "brute_force", "slow_brute": "brute_force", "port_scan": "port_scan", "slow_scan": "port_scan"}
out = {}
for name in ("baseline", "redteam", "tuned"):
    d = f"artifacts/runs/{name}/"
    ses = json.load(open(d + "sessions.json"))
    win = [json.loads(l) for l in open(d + "windows.jsonl")]
    per, mttd, mttr, enforce = {}, [], [], []
    tp = fp = tn = fn = 0; fp_block = 0
    for s in ses:
        ws = [w for w in win if w["src_ip"] == s["ip"]]
        hits = [w for w in ws if "action" in w]
        att = s["kind"] in ATT; det = bool(hits)
        tp += att and det; fn += att and not det; fp += (not att) and det; tn += (not att) and not det
        p = per.setdefault(s["kind"], {"sesi": 0, "terdeteksi": 0, "tipe_benar": 0, "diblokir": 0})
        p["sesi"] += 1; p["terdeteksi"] += det
        p["tipe_benar"] += att and any(w.get("label") == ATT[s["kind"]] or w.get("rule") == "correlation_60s" for w in hits)
        blk = [w for w in hits if w["action"] == "auto_block"]
        p["diblokir"] += bool(blk)
        fp_block += bool(blk) and not att
        if att and det:
            mttd.append(hits[0]["action_ts"] - s["start"])
        if att and blk:
            mttr.append(blk[0]["action_ts"] - hits[0]["action_ts"])
            after = [t for t, c in s["codes"] if c == 403]
            if after: enforce.append(after[0] - blk[0]["action_ts"])
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    inf = sorted(w["inference_ms"] for w in win if "inference_ms" in w)
    m = lambda x: None if not x else {"mean": round(st.mean(x), 2), "median": round(st.median(x), 2), "max": round(max(x), 2), "n": len(x)}
    out[name] = {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "precision": prec and round(prec, 4),
                 "recall": rec and round(rec, 4), "f1": prec and rec and round(2*prec*rec/(prec+rec), 4),
                 "fpr": round(fp / (fp + tn), 4) if fp + tn else None, "false_blocks": fp_block,
                 "mttd_s": m(mttd), "mttr_s": m(mttr), "verified_403_after_s": m(enforce),
                 "inference_ms": {"median": inf[len(inf)//2], "p95": inf[int(len(inf)*.95)]}, "per_kind": per}
json.dump(out, open("artifacts/metrics.json", "w"), indent=2)
print(json.dumps(out))
