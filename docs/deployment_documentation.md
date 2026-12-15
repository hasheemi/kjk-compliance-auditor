# Dokumentasi Deployment Dashboard (`docs/deployment_documentation.md`)

**Proyek:** Compliance Auditor — Final Project KJK (Kelompok 3)  
**Target VM:** `vm-kjk-01` (`kelompok3-kjk-104749`, `199.180.128.49`, Ubuntu 22.04 LTS, Python 3.10.12)  
**Penanggung Jawab:** Viko (Person F) — selaras dengan handoff [`docs/infrastructure_setup.md`](infrastructure_setup.md) (Razana — Person B)

---

## 1. Arsitektur Keamanan Deployment (Loopback-Only & Least Privilege)

```text
[Browser Operator di Laptop]
         │ http://127.0.0.1:8000
         ▼
[SSH Local Port Forwarding: ssh -N -L 8000:127.0.0.1:8000 admin@199.180.128.49]
         │ Encrypted SSH (Port 22/tcp — satu-satunya port diizinkan UFW)
         ▼
[Gunicorn + Flask Dashboard]  (127.0.0.1:8000, systemd user: compliance:compliance)
         │ Read-only (mode 2750 / file 0640, owner auditor:compliance)
         ▼
[/opt/compliance-auditor/data/*.json] + [policy/baseline.json] + [server_inventory.json]
```

**Kenapa tidak membuka port 80/Nginx ke publik?**
- Menjaga aturan `PORT-001` (`expected: [22]`) tetap **`PASS`** dan kebijakan UFW (`22/tcp` only) tetap terjaga.
- Layanan dashboard berjalan sebagai user non-login `compliance` tanpa hak `sudo` dan akses *read-only* terhadap `/opt/compliance-auditor/data/`.

---

## 2. Langkah Deployment di VM `vm-kjk-01`

### Langkah 1 — Login sebagai `admin`
```bash
ssh -i ~/.ssh/kjk-admin -o IdentitiesOnly=yes admin@199.180.128.49
```

### Langkah 2 — Tarik kode terbaru di `/opt/compliance-auditor`
```bash
cd /opt/compliance-auditor
git pull origin main
```

### Langkah 3 — Jalankan script deployment dashboard
```bash
chmod +x deployment_config/deploy_dashboard.sh
sudo bash deployment_config/deploy_dashboard.sh
```

Script `deploy_dashboard.sh` secara otomatis:
1. Mengatur kepemilikan `data/` dan `logs/` menjadi `auditor:compliance` dengan mode `2750`.
2. Membuat virtualenv Python dan menginstal dependensi (`Flask`, `gunicorn`, `python-dotenv`).
3. Menyiapkan `.env` dalam mode `DATA_MODE=live`.
4. Memasang dan menyalakan `compliance-auditor-dashboard.service` (`--workers 1 --threads 2`, `MemoryMax=512M`, `CPUQuota=50%`, hardening `ProtectHome=true` & `RestrictSUIDSGID=true` — ringan untuk VM 1 vCPU / 1.9 GiB RAM).
5. Memverifikasi socket hanya listen di `127.0.0.1:8000` dan mengecek `/api/health` (`8/8 loaded`, `healthy: true`).

> **Catatan Izin File (`0640`):** Orkestrator `integration/run_audit.py` menulis seluruh file JSON output secara atomik dengan `os.chmod(tmp_name, 0o640)` agar grup `compliance` (user dashboard) selalu dapat membacanya secara *read-only* setiap kali audit manual maupun cron berjalan.

---

## 3. Verifikasi Pasca-Deployment

```bash
# 1. Pastikan service aktif
sudo systemctl status compliance-auditor-dashboard --no-pager

# 2. Pastikan bind hanya di loopback 127.0.0.1:8000 (agar PORT-001 tetap PASS)
ss -H -ltn | grep 8000

# 3. Pastikan status modul terintegrasi via API health
curl -s http://127.0.0.1:8000/api/health | jq .

# 4. Pastikan user 'compliance' tidak punya izin tulis ke data/
sudo -u compliance touch /opt/compliance-auditor/data/.test 2>&1 || echo "OK: read-only terjaga"
```

### Uji Akses dari Laptop (SSH Tunnel)
```bash
ssh -N -L 8000:127.0.0.1:8000 -i ~/.ssh/kjk-admin admin@199.180.128.49
```
Buka `http://127.0.0.1:8000` di browser untuk melihat dashboard live.
