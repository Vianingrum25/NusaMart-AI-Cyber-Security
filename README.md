# NusaMart AI Security: deteksi dan pencegahan intrusi end-to-end

Tugas 4 PJ065 Cyber Security, S2 Informatika PJJ. Ayub Pangestu Ari Wibowo (25.55.1755), Vianingrum (25.55.1826), Alfreda (25.55.1788).

Video demonstrasi: ISI_TAUTAN_VIDEO_UNLISTED

## Arsitektur (docs/arsitektur.png)
| Lapisan | Implementasi |
|---|---|
| 1 Collection | Suricata 7.0.3 (pcap pada loopback), EVE JSON |
| 2 Preprocessing | `nusamart/pipeline.py`, sliding window 10 dtk, 5 fitur |
| 3 AI inference | FastAPI + Random Forest 30 pohon, penjelasan ablasi |
| 4 SIEM | SIEM ringan buatan sendiri (SQLite, korelasi, dasbor, MITRE ATT&CK); bukan Wazuh/Elastic |
| 5 SOAR | Webhook API: log, eskalasi (HITL), blokir TTL, whitelist, rollback |

## Menjalankan (Linux/WSL2 Ubuntu 24.04, root karena Suricata)
```bash
sudo apt-get install -y suricata
sudo pip install --break-system-packages -r requirements.txt
sudo playwright install --with-deps chromium
sudo bash tests/reproduce.sh      # seluruh tahap, kira-kira 6-8 menit
```
`Dockerfile` dan `docker-compose.yml` disediakan tetapi **belum diuji** (`docker compose up --build`).
Di Windows gunakan WSL2; Suricata pada paket ini tidak diuji di Windows native.

## Hasil
Ringkasan angka ada di `artifacts/metrics.json`, bukti per skenario di `artifacts/runs/`.
Waktu dan angka latensi akan sedikit berbeda setiap kali dijalankan.

## Batasan penting
- Seluruh trafik dibuat simulator di loopback; bukan trafik produksi.
- Blokir ditegakkan di lapisan aplikasi web (HTTP 403), bukan firewall. Port scan terdeteksi tetapi paketnya tidak dihentikan.
- Endpoint webhook/approve/rollback belum berautentikasi.
- SIEM menyimpan IP sebagai pseudonim HMAC; log sensor mentah masih memuat IP. Atur `NUSAMART_SALT`.

## Etika
Simulator hanya menarget 127.0.0.1. Jangan dipakai pada sistem pihak lain.
