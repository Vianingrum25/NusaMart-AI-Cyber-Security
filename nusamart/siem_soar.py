"""Layer 4 (SIEM ringan: SQLite + korelasi + dasbor) dan Layer 5 (SOAR webhook)."""
import html, json, os, sqlite3, time
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from nusamart.common import pseudonym

MITRE = {"brute_force": ("T1110", "Credential Access", "Brute Force"),
         "port_scan": ("T1046", "Discovery", "Network Service Discovery")}
WHITELIST = {"127.0.0.1", "127.0.0.250"}   # admin / pemantau internal
AUTO, ESCALATE, TTL = 0.90, 0.60, 300
MIN_FAILS = 12   # minimum gagal login/10 dtk untuk blokir otomatis (mode tuned)
BLOCK = Path("artifacts/blocklist.json")
db = sqlite3.connect("artifacts/siem.db", check_same_thread=False, isolation_level=None)
db.execute("CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts REAL, source TEXT, label TEXT,"
           "technique TEXT, score REAL, action TEXT, hits INTEGER, doc TEXT)")
app = FastAPI(title="NusaMart SIEM + SOAR")
state, pending = {}, {}

def block(ip):
    data = json.loads(BLOCK.read_text()) if BLOCK.exists() else {}
    data[ip] = time.time() + TTL
    tmp = BLOCK.with_suffix(".tmp"); tmp.write_text(json.dumps(data)); os.replace(tmp, BLOCK)

def audit(**row):
    with open("artifacts/soar_audit.jsonl", "a") as f:
        f.write(json.dumps({"ts": round(time.time(), 3), **row}) + "\n")

@app.post("/webhook")
async def webhook(a: dict):
    ip, label, score = a["src_ip"], a["label"], a["threat_score"]
    src = pseudonym(ip); now = time.time()
    hits, last, done = state.get((ip, label), (0, 0, None))
    if now - last > 15: hits, done = 0, None       # korelasi: deret baru
    hits += 1
    if ip in WHITELIST: action = "ignored_whitelist"
    elif (a.get("guard") and label == "brute_force"
          and a.get("window", {}).get("failed_logins", 0) < MIN_FAILS):
        action = "escalate_to_analyst"          # tuning: ambigu dengan lupa password -> HITL
    elif score >= AUTO and hits >= 2: action = "auto_block"
    elif score >= ESCALATE: action = "escalate_to_analyst"
    else: action = "log_only"
    if done == "auto_block": action = "already_blocked"
    state[(ip, label)] = (hits, now, "auto_block" if action in ("auto_block", "already_blocked") else action)
    if action == "auto_block": block(ip)
    if action == "escalate_to_analyst": pending[src] = ip
    tech = MITRE.get(label, ("N/A", "N/A", "N/A"))
    doc = {"@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "source": {"id": src},
           "rule": a.get("rule", "ml_random_forest"), "label": label, "threat_score": score,
           "explanation": a.get("explanation", []),
           "mitre": {"technique_id": tech[0], "tactic": tech[1], "technique": tech[2]},
           "window": a.get("window", {}), "correlated_hits": hits, "response": action}
    if action not in (done, "already_blocked"):   # deduplikasi: simpan hanya keputusan baru
        db.execute("INSERT INTO alerts(ts,source,label,technique,score,action,hits,doc) VALUES(?,?,?,?,?,?,?,?)",
                   (now, src, label, tech[0], score, action, hits, json.dumps(doc)))
        audit(source=src, action=action, score=score, rule=doc["rule"])
        with open("artifacts/alerts.jsonl", "a") as f: f.write(json.dumps(doc) + "\n")
    return {"action": action, "effective_ts": time.time()}

@app.post("/approve/{src}")
def approve(src: str, analyst: str = "analyst"):
    ip = pending.pop(src, None)
    if not ip or ip in WHITELIST: return {"action": "not_pending"}
    block(ip); audit(source=src, action="approved_block", analyst=analyst)
    return {"action": "approved_block"}

@app.post("/rollback/{src}")
def rollback(src: str, analyst: str = "analyst"):
    data = json.loads(BLOCK.read_text()) if BLOCK.exists() else {}
    keep = {ip: t for ip, t in data.items() if pseudonym(ip) != src}
    BLOCK.write_text(json.dumps(keep)); audit(source=src, action="rollback", analyst=analyst)
    return {"removed": len(data) - len(keep)}

@app.get("/", response_class=HTMLResponse)
def dashboard():
    rows = db.execute("SELECT ts,source,label,technique,score,action,hits FROM alerts ORDER BY id DESC LIMIT 18").fetchall()
    n = lambda q: db.execute("SELECT COUNT(DISTINCT source) FROM alerts WHERE " + q).fetchone()[0]
    cards = "".join(f"<div class=c><b>{v}</b>{k}</div>" for k, v in [
        ("sumber terdeteksi", n("1")), ("diblokir otomatis", n("action='auto_block'")),
        ("T1110 Brute Force", n("technique='T1110'")), ("T1046 Discovery", n("technique='T1046'"))])
    body = "".join("<tr class='%s'>" % r[5] + "".join(f"<td>{html.escape(str(x))}</td>" for x in
           (time.strftime("%H:%M:%S", time.gmtime(r[0])), *r[1:])) + "</tr>" for r in rows)
    return ("<meta charset=utf-8><style>body{font:14px sans-serif;background:#0f172a;color:#e2e8f0;margin:24px}"
            ".c{display:inline-block;background:#1e293b;padding:12px 22px;margin:0 10px 14px 0;border-radius:8px}"
            ".c b{display:block;font-size:30px;color:#38bdf8}table{border-collapse:collapse;width:100%}"
            "td,th{padding:6px 10px;border-bottom:1px solid #334155;text-align:left}.auto_block td{color:#fca5a5}"
            ".escalate_to_analyst td{color:#fde68a}</style><h2>NusaMart SIEM: Alert Terkorelasi (UTC)</h2>"
            f"{cards}<table><tr><th>Waktu<th>Sumber (pseudonim)<th>Label<th>ATT&amp;CK<th>Skor<th>Respons SOAR<th>Hit</tr>{body}</table>")
