import json, html, subprocess, base64
from pathlib import Path
from playwright.sync_api import sync_playwright
R=Path("/home/claude/repo"); V=Path("/home/claude/video")
rd=lambda p:(R/p).read_text()
m=json.loads(rd("artifacts/metrics.json")); r,t,b=m["redteam"],m["tuned"],m["baseline"]
n=lambda x:str(x).replace(".",",")
def img(p,h=520): return f"<img style='max-height:{h}px;max-width:1180px' src='data:image/png;base64,{base64.b64encode((R/p).read_bytes()).decode()}'>"
def term(lines): return "<pre>"+html.escape("\n".join(lines))+"</pre>"
def table(rows): return "<table>"+"".join("<tr>"+"".join(f"<td>{c}</td>" for c in x)+"</tr>" for x in rows)+"</table>"
al=[json.loads(l) for l in rd("artifacts/runs/tuned/alerts.jsonl").splitlines()]
ex=next(a for a in al if a["label"]=="brute_force" and a["response"]=="auto_block" and a["explanation"])
ex["explanation"]=ex["explanation"][:2]
eve=[]
for l in rd("artifacts/runs/tuned/eve_sample.json").splitlines():
    e=json.loads(l); e["timestamp"]=e["timestamp"][11:23]; eve.append(json.dumps({k:e[k] for k in ("timestamp","event_type","src_ip","dest_port") if k in e}|({"status":e["http"]["status"]} if "http" in e else {})))
tr=json.loads(rd("artifacts/training_report.json"))
def kinds(x): return [["Jenis sesi","Sesi","Terdeteksi","Diblokir"]]+[[k,v["sesi"],v["terdeteksi"],v["diblokir"]] for k,v in x["per_kind"].items()]
scenes=[
("Sistem Deteksi & Pencegahan Intrusi Berbasis AI: NusaMart", "<h3>PJ065 Cyber Security · S2 PJJ Informatika · Tugas 4</h3><h3>Ayub Pangestu Ari Wibowo (25.55.1755)<br>Vianingrum (25.55.1826)<br>Alfreda (25.55.1788)</h3><p>Tampilan diputar ulang dari keluaran program yang benar-benar dijalankan di lab terisolasi (loopback). Narasi memakai suara sintetis.</p>",
 ["Selamat datang. Ini demonstrasi Tugas 4 mata kuliah Cyber Security dari kelompok Ayub Pangestu Ari Wibowo, Vianingrum, dan Alfreda.",
  "Kami membangun prototipe deteksi dan pencegahan intrusi berbasis AI untuk skenario toko daring NusaMart.",
  "Seluruh pengujian berjalan di lingkungan lab terisolasi. Tampilan dalam video ini diputar ulang dari keluaran program yang benar benar dijalankan, dan narasinya memakai suara sintetis."]),
("Arsitektur 5 lapisan", img("docs/arsitektur.png"),
 ["Sistem terdiri atas lima lapisan.","Lapisan pertama adalah sensor Suricata yang menangkap paket dan menulis log Eve jason.",
  "Lapisan kedua, pipeline Python, mengubah aliran event menjadi lima fitur dalam jendela sepuluh detik.",
  "Lapisan ketiga adalah layanan Fast A P I dengan model Random Forest.","Lapisan keempat adalah SIEM ringan buatan sendiri dengan pemetaan MITRE ATT and CK.",
  "Lapisan kelima adalah SOAR berbasis webhook. Kami tidak memakai Wazuh atau Shuffle; keduanya digantikan implementasi ringan ini."]),
("L1–L2: dari paket menjadi fitur", term(["$ suricata --pcap=lo -k none -S suricata/nusamart.rules","$ tail eve.json   (diringkas)"]+eve[:4]+eve[5:8]+["","fitur per sumber / 10 detik:","[syn_count, unique_ports, http_requests, failed_logins, fail_ratio]"]),
 ["Suricata mencatat setiap permintaan koneksi dan setiap transaksi H T T P.","Status empat nol satu berarti login gagal.",
  "Pipeline membaca log ini secara terus menerus, lalu menghitung jumlah koneksi, port unik, permintaan, login gagal, dan rasio kegagalan.",
  "Kata sandi dan isi permintaan tidak disimpan."]),
("L3: pelatihan dan latensi model", term(["$ python nusamart/train.py"]+json.dumps({k:tr[k] for k in ("n_windows","per_class","benchmark")},indent=1).splitlines()),
 [f"Model dilatih dari {tr['n_windows']} jendela trafik yang ditangkap sensor, pada eksekusi yang terpisah dari pengujian.",
  "Validasi silang dikelompokkan per sumber, agar jendela dari satu sesi tidak bocor ke data uji.",
  "Kami mengurangi jumlah pohon dari seratus dua puluh menjadi tiga puluh. Latensi turun, sedangkan skor validasi tetap sama."]),
("L3: inferensi dan Explainable AI", term((V/"api.txt").read_text().splitlines()),
 ["Berikut contoh permintaan ke layanan inferensi.","Hasilnya berupa label, skor ancaman, dan fitur yang paling berkontribusi.",
  "Kontribusi dihitung dengan mengganti satu fitur memakai nilai normal, lalu melihat seberapa turun keyakinan model. Analis jadi tahu alasan di balik alert.",
  "Contoh kedua menunjukkan kelemahan model. Satu login sukses di antara tiga belas kegagalan membuatnya dianggap normal. Celah ini sebagian ditutup oleh aturan korelasi pada tahap tuning."]),
("L4: alert JSON terpetakan ke MITRE ATT&CK", term([f'"{k}": {json.dumps(v)}' for k,v in ex.items()]).replace("<pre>","<pre style='white-space:pre-wrap;font-size:16px'>"),
 ["Alert disimpan dalam format jason.","Alamat sumber diganti pseudonim untuk mendukung pelindungan data pribadi.",
  "Brute force dipetakan ke teknik T seribu seratus sepuluh, sedangkan port scan ke T seribu empat puluh enam."]),
("L5: Graduated Response & kontrol risiko", table([["Kondisi","Respons"],["Whitelist","diabaikan"],["skor &lt; 0,60","log"],["skor ≥ 0,60","eskalasi ke analis"],["skor ≥ 0,90 dan 2 hit","blokir otomatis, TTL 300 dtk"],["brute force, gagal &lt; 12","tetap ke analis"]])+term(["$ python tests/test_controls.py"]+rd("artifacts/test_controls.txt").strip().splitlines()),
 ["Respons dibuat bertahap. Skor rendah hanya dicatat, skor menengah dikirim ke analis, dan skor tinggi yang berulang akan diblokir sementara.",
  "Alamat dalam daftar putih tidak pernah diblokir.","Analis dapat menyetujui atau membatalkan blokir.","Ketujuh uji kontrol ini lulus."]),
("Tahap 1: Baseline (trafik normal)", table(kinds(b)),
 ["Pengujian dilakukan dalam empat tahap.",f"Tahap pertama adalah baseline dengan dua puluh pengguna normal. Tidak ada satu pun alert."]),
("Tahap 2: Red Teaming (model ML saja)", table(kinds(r)),
 ["Tahap kedua adalah serangan brute force dan port scan, cepat maupun lambat.",
  "Serangan cepat dan port scan lambat terdeteksi, tetapi seluruh brute force lambat lolos.",
  "Selain itu, tiga pengguna sah yang lupa kata sandi ikut terblokir.","Dua kegagalan ini menjadi dasar tahap tuning."]),
("Tahap 3 & 4: Tuning lalu Validation (data baru)", table(kinds(t)),
 ["Pada tahap tuning kami menambahkan korelasi enam puluh detik, serta batas minimal dua belas kegagalan sebelum blokir otomatis.",
  "Hasilnya divalidasi dengan trafik baru.","Semua sesi serangan terdeteksi dan tidak ada pengguna sah yang diblokir.",
  "Namun tiga pengguna lupa kata sandi tetap memunculkan alert, dan brute force lambat hanya dieskalasi ke analis."]),
("Dasbor SIEM (akhir Validation)", img("docs/dasbor_siem.png"),
 ["Ini dasbor SIEM pada akhir validasi.","Baris merah menunjukkan blokir otomatis, dan baris kuning menunggu keputusan analis."]),
("Metrik klasifikasi", img("docs/grafik_metrik.png"),
 [f"Sebelum tuning, F satu skor sebesar {n(r['f1'])}.",f"Sesudah tuning, precision {n(t['precision'])}, recall satu, dan F satu skor {n(t['f1'])}.",
  f"False positive rate tetap {n(t['fpr'])}, karena dihitung pada tingkat alert."]),
("Kecepatan operasional", img("docs/grafik_mttd.png",430)+table([["MTTD median",f"{n(t['mttd_s']['median'])} s"],["MTTD rata-rata",f"{n(t['mttd_s']['mean'])} s"],["MTTR otomatis median",f"{n(t['mttr_s']['median'])} s"]]),
 [f"Median waktu deteksi adalah {n(t['mttd_s']['median'])} detik, dan median waktu respons otomatis {n(t['mttr_s']['median'])} detik.",
  "Serangan lambat membutuhkan waktu jauh lebih lama, karena bukti harus terkumpul dahulu.",
  "Waktu yang dibutuhkan analis untuk mengambil keputusan tidak termasuk dalam pengukuran."]),
("Keterbatasan", "<ul><li>Trafik simulasi di loopback, jumlah sesi kecil</li><li>Blokir di aplikasi web (HTTP 403), bukan firewall</li><li>SIEM/SOAR ringan, bukan Wazuh/Shuffle</li><li>Endpoint respons belum berautentikasi</li><li>DDoS, SQL injection, adversarial ML belum diuji</li></ul>",
 ["Kami mencatat beberapa keterbatasan.","Trafiknya berupa simulasi dalam jumlah kecil, sehingga hasil ini tidak mewakili lingkungan produksi.",
  "Blokir baru berlaku di aplikasi web, belum di firewall, sehingga port scan hanya terdeteksi dan tidak dihentikan.",
  "Antarmuka respons belum memakai autentikasi, dan serangan seperti D DoS atau S Q L injection belum diuji."]),
("Penutup", "<h3>Reproduksi: <code>sudo bash tests/reproduce.sh</code></h3><p>Kode, konfigurasi, log bukti, dan README ada di repositori.</p><h3>Terima kasih</h3>",
 ["Seluruh kode, konfigurasi, dan log bukti tersedia di repositori, dan dapat dijalankan ulang dengan satu skrip.",
  "Pengembangan berikutnya adalah integrasi Wazuh dan Shuffle, blokir pada firewall, serta pengujian dengan trafik yang lebih beragam.",
  "Sekian demonstrasi kami. Terima kasih."])]
CSS="body{margin:0;width:1280px;height:720px;background:#0f172a;color:#e2e8f0;font-family:sans-serif;text-align:center;overflow:hidden}h1{font-size:30px;margin:18px;color:#38bdf8}h3{font-size:25px}p,li{font-size:22px}ul{text-align:left;display:inline-block;line-height:2}pre{text-align:left;display:inline-block;background:#020617;color:#86efac;padding:16px 22px;border-radius:8px;font-size:17px;max-width:1180px;margin:6px;white-space:pre}table{margin:6px auto;border-collapse:collapse;font-size:20px}td{border:1px solid #475569;padding:5px 18px}.sub{position:absolute;bottom:14px;left:90px;right:90px;background:#000c;padding:8px 16px;font-size:21px;border-radius:6px}.body{height:560px;overflow:hidden}"
# Ejaan khusus suara: subtitel tetap memakai ejaan normal
SHOW={"Eve jason":"EVE JSON","Fast A P I":"FastAPI","H T T P":"HTTP","format jason":"format JSON","MITRE ATT and CK":"MITRE ATT&CK","D DoS":"DDoS","S Q L":"SQL","T seribu seratus sepuluh":"T1110","T seribu empat puluh enam":"T1046","F satu skor":"F1-score"}
segs=[]; script=[]; clock=0
with sync_playwright() as p:
    br=p.chromium.launch(); pg=br.new_page(viewport={"width":1280,"height":720})
    i=0
    for title,body,says in scenes:
        script.append(f"\n[{int(clock//60):02d}:{int(clock%60):02d}] {title}")
        for s in says:
            shown=s
            for a,c in SHOW.items(): shown=shown.replace(a,c)
            script.append(shown)
            png,wav,mp4=V/f"{i:03}.png",V/f"{i:03}.wav",V/f"{i:03}.mp4"
            pg.set_content(f"<style>{CSS}</style><h1>{title}</h1><div class=body>{body}</div><div class=sub>{html.escape(shown)}</div>"); pg.screenshot(path=str(png))
            subprocess.run(["espeak-ng","-v","id","-s","138","-g","2","-w",str(wav),s],check=True)
            dur=float(subprocess.check_output(["ffprobe","-v","error","-show_entries","format=duration","-of","csv=p=0",str(wav)]))+0.7
            subprocess.run(["ffmpeg","-v","error","-y","-loop","1","-framerate","10","-i",str(png),"-i",str(wav),"-af","apad","-t",f"{dur:.2f}","-c:v","libx264","-pix_fmt","yuv420p","-tune","stillimage","-c:a","aac","-ar","44100","-ac","2",str(mp4)],check=True)
            segs.append(f"file '{mp4}'"); clock+=dur; i+=1
    br.close()
(V/"list.txt").write_text("\n".join(segs)); (V/"Naskah_Video.txt").write_text("\n".join(script))
subprocess.run(["ffmpeg","-v","error","-y","-f","concat","-safe","0","-i",str(V/"list.txt"),"-c","copy","-movflags","+faststart",str(V/"Video_Demo_NusaMart_Tugas4.mp4")],check=True)
print("durasi",clock)
