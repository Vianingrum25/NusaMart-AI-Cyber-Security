import json, matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
fig, ax = plt.subplots(figsize=(6, 6.4), dpi=220); ax.set_xlim(0, 10); ax.set_ylim(0, 11); ax.axis("off")
boxes = [("Trafik lab: pengguna sah & penyerang simulasi\nke web NusaMart (127.0.0.1:18080)", "#e5e7eb"),
 ("L1 Collection\nSuricata 7.0.3 → EVE JSON (SYN, HTTP status)", "#dbeafe"),
 ("L2 Ingestion & Preprocessing\nPython stream: window 10 dtk, 5 fitur per sumber", "#dcfce7"),
 ("L3 AI Inference (FastAPI)\nRandom Forest → skor ancaman + kontributor", "#fef9c3"),
 ("L4 SIEM ringan\nSQLite, korelasi 60 dtk, MITRE ATT&CK, dasbor", "#ffedd5"),
 ("L5 SOAR webhook\nlog / eskalasi HITL / blokir TTL; whitelist; rollback", "#fee2e2")]
for i, (t, c) in enumerate(boxes):
    y = 9.5 - i * 1.85
    ax.add_patch(FancyBboxPatch((.6, y), 8, 1.2, boxstyle="round,pad=.08", fc=c, ec="#334155"))
    ax.text(4.6, y + .6, t, ha="center", va="center", fontsize=9.5)
    if i < 5: ax.annotate("", (4.6, y - .57), (4.6, y - .08), arrowprops=dict(arrowstyle="->"))
ax.plot([8.7, 9.5, 9.5], [.85, .85, 10.1], "r--"); ax.annotate("", (8.7, 10.1), (9.5, 10.1), arrowprops=dict(arrowstyle="->", color="r"))
ax.text(9.75, 5.5, "blocklist → HTTP 403", rotation=90, va="center", color="r", fontsize=9)
plt.savefig("docs/arsitektur.png", bbox_inches="tight"); plt.close()
m = json.load(open("artifacts/metrics.json"))
fig, ax = plt.subplots(figsize=(6, 3.4), dpi=220)
for j, (k, lab) in enumerate((("redteam", "Red Teaming (ML saja)"), ("tuned", "Validasi setelah tuning"))):
    v = [m[k][x] for x in ("precision", "recall", "f1", "fpr")]
    b = ax.bar([i + j*.4 for i in range(4)], v, .38, label=lab); ax.bar_label(b, fmt="%.2f", fontsize=8)
ax.set_xticks([i + .2 for i in range(4)], ["Precision", "Recall", "F1", "FPR"]); ax.set_ylim(0, 1.25); ax.legend(fontsize=8)
plt.savefig("docs/grafik_metrik.png", bbox_inches="tight")
