"""Perbandingan model (GroupKFold) dan MTTD per jenis serangan pada run tuned/redteam."""
import json, statistics as st, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
from nusamart.common import FEATURES
df = pd.read_csv("data/train_features.csv"); out = {"models": {}, "mttd": {}}
for name, m in {"Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, class_weight="balanced")),
                "Decision Tree": DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=42),
                "Random Forest (30)": RandomForestClassifier(30, max_depth=8, class_weight="balanced", random_state=42)}.items():
    p = cross_val_predict(m, df[FEATURES].values, df.label, cv=GroupKFold(5), groups=df.group)
    pr, rc, f1, _ = precision_recall_fscore_support(df.label, p, average="macro", zero_division=0)
    out["models"][name] = [round(pr, 4), round(rc, 4), round(f1, 4)]
    if name.startswith("Random"):
        out["confusion"] = {"labels": sorted(df.label.unique()), "matrix": confusion_matrix(df.label, p).tolist()}
for run in ("redteam", "tuned"):
    ses = json.load(open(f"artifacts/runs/{run}/sessions.json"))
    win = [json.loads(l) for l in open(f"artifacts/runs/{run}/windows.jsonl")]
    for k in ("brute_force", "port_scan", "slow_brute", "slow_scan"):
        v = []
        for s in ses:
            h = [w["action_ts"] for w in win if w["src_ip"] == s["ip"] and "action" in w]
            if s["kind"] == k and h: v.append(h[0] - s["start"])
        out["mttd"].setdefault(k, {})[run] = [len(v), round(st.median(v), 2), round(max(v), 2)] if v else None
json.dump(out, open("artifacts/extra_analysis.json", "w"), indent=1); print(json.dumps(out))
