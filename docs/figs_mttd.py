import json, matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
R="/home/claude/repo/"; x=json.load(open(R+"artifacts/extra_analysis.json"))["mttd"]
keys=["brute_force","port_scan","slow_brute","slow_scan"]
fig,ax=plt.subplots(figsize=(6,3.6),dpi=220)
for j,(r,l) in enumerate((("redteam","Red Teaming"),("tuned","Validation"))):
    b=ax.bar([i+j*.4 for i in range(4)],[x[k][r][1] if x[k][r] else 0 for k in keys],.38,label=l)
    ax.bar_label(b,labels=[f"{x[k][r][1]:.1f}" if x[k][r] else "lolos" for k in keys],fontsize=8)
ax.set_xticks([i+.2 for i in range(4)],["Brute force","Port scan","Brute lambat","Scan lambat"]); ax.set_ylabel("detik"); ax.set_ylim(0,36); ax.legend(fontsize=8)
plt.savefig(R+"docs/grafik_mttd.png",bbox_inches="tight")
