"""Konfigurasi bersama dan ekstraksi fitur (Layer 2)."""
import hashlib, hmac, os
FEATURES = ["syn_count", "unique_ports", "http_requests", "failed_logins", "fail_ratio"]
WINDOW = 10.0            # detik, sliding window
WEB_PORT, AI_PORT, SIEM_PORT = 18080, 18001, 18002
SALT = os.getenv("NUSAMART_SALT", "ganti-salt-ini").encode()

def pseudonym(ip: str) -> str:
    """Pseudonimisasi IP (HMAC-SHA256) sebelum disimpan di SIEM."""
    return "src-" + hmac.new(SALT, ip.encode(), hashlib.sha256).hexdigest()[:12]

def features(events):
    """events: daftar (waktu, jenis, nilai) milik satu sumber dalam satu window."""
    ports = [v for _, k, v in events if k == "syn"]
    codes = [v for _, k, v in events if k == "http"]
    failed = sum(1 for c in codes if c == 401)
    return [len(ports), len(set(ports)), len(codes), failed,
            round(failed / len(codes), 4) if codes else 0.0]
