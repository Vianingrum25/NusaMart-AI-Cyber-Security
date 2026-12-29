"""Aplikasi web tiruan NusaMart (korban). Menolak sumber yang diblokir SOAR (403)."""
import json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from nusamart.common import WEB_PORT
BLOCK = Path("artifacts/blocklist.json")

def blocked(ip):
    try:
        return json.loads(BLOCK.read_text()).get(ip, 0) > time.time()
    except (OSError, ValueError):
        return False

class H(BaseHTTPRequestHandler):
    def reply(self, code, body):
        self.send_response(code); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        ip = self.client_address[0]
        self.reply(403, b"blocked") if blocked(ip) else self.reply(200, b"NusaMart catalog")
    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if blocked(self.client_address[0]):
            return self.reply(403, b"blocked")
        ok = b"password=benar" in data
        self.reply(200 if ok else 401, b"ok" if ok else b"invalid")
    def log_message(self, *a): pass

if __name__ == "__main__":
    ThreadingHTTPServer.request_queue_size = 256
    ThreadingHTTPServer(("127.0.0.1", WEB_PORT), H).serve_forever()
