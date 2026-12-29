"""Latih Random Forest dari window hasil tangkapan Suricata (run latih terpisah dari run uji)."""
import json, time, joblib, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.metrics import classification_report
from nusamart.common import FEATURES

kind = {s["ip"]: s["kind"] for s in json.load(open("data/train_sessions.json"))}
rows = []
for line in open("data/train_windows.jsonl"):
    w = json.loads(line); k = kind.get(w["src_ip"])
    v = w["values"]
    if k is None or v[0] + v[2] < 3: continue          # window terlalu sedikit untuk dilabeli
    label = "benign" if k.startswith("benign") else k
    rows.append(dict(zip(FEATURES, v), label=label, group=w["src_ip"]))
df = pd.DataFrame(rows); df.to_csv("data/train_features.csv", index=False)
X, y = df[FEATURES].values, df["label"]
res = {"n_windows": len(df), "per_class": y.value_counts().to_dict()}
bench = []
for n in (120, 30):
    m = RandomForestClassifier(n_estimators=n, max_depth=8, class_weight="balanced", random_state=42)
    pred = cross_val_predict(m, X, y, cv=GroupKFold(5), groups=df["group"])
    rep = classification_report(y, pred, output_dict=True, zero_division=0)
    m.fit(X, y); m.n_jobs = 1
    t = []
    for i in range(200):
        s = time.perf_counter(); m.predict_proba(X[i % len(X):][:1]); t.append((time.perf_counter()-s)*1000)
    bench.append({"trees": n, "cv_macro_f1": round(rep["macro avg"]["f1-score"], 4),
                  "p50_ms": round(float(np.median(t)), 3)})
    if n == 30:
        joblib.dump({"model": m, "benign_median": df[df.label == "benign"][FEATURES].median().tolist()},
                    "artifacts/model.joblib")
        res["importance"] = dict(zip(FEATURES, m.feature_importances_.round(4).tolist()))
res["benchmark"] = bench
json.dump(res, open("artifacts/training_report.json", "w"), indent=2)
print(json.dumps(res, indent=2))
