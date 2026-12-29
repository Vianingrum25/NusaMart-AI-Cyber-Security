"""Uji kontrol risiko: whitelist, eskalasi HITL, approve, rollback."""
import os, tempfile, pathlib, shutil
os.chdir(tempfile.mkdtemp()); pathlib.Path("artifacts").mkdir()
from fastapi.testclient import TestClient
from nusamart.siem_soar import app
from nusamart.common import pseudonym
c = TestClient(app)
a = lambda ip, s: c.post("/webhook", json={"src_ip": ip, "label": "brute_force", "threat_score": s}).json()["action"]
for name, got, want in [
    ("whitelist", a("127.0.0.250", .99), "ignored_whitelist"),
    ("skor rendah", a("127.9.0.1", .4), "log_only"),
    ("HITL", a("127.9.0.2", .75), "escalate_to_analyst"),
    ("approve", c.post("/approve/" + pseudonym("127.9.0.2")).json()["action"], "approved_block"),
    ("rollback", c.post("/rollback/" + pseudonym("127.9.0.2")).json()["removed"], 1),
    ("hit pertama skor tinggi", a("127.9.0.3", .99), "escalate_to_analyst"),
    ("hit kedua skor tinggi", a("127.9.0.3", .99), "auto_block")]:
    print(("LULUS " if got == want else "GAGAL ") + name, "->", got); assert got == want
