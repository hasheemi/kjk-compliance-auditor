# Compliance Auditor — Final Project KJK (Kelompok 3)

Sistem pemantauan kepatuhan keamanan server Ubuntu secara otomatis berbasis *written security policy* (**Ide #5 — Automated Server Security Compliance Monitoring**). Sistem memeriksa konfigurasi server target melalui SSH, menghitung *compliance score* tertimbang, mendeteksi *configuration drift*, menghasilkan alert ke log terpusat, dan menyusun prioritas perbaikan berbasis **CVSS v3.1** dan **CISA KEV**.

![Network Topology](docs/network_topology.png)

---

## 1. Spesifikasi Lingkungan Target Aktual

| Atribut | Nilai Aktual |
|---|---|
| **Server ID** | `vm-kjk-01` (`role`: `control-plane+target`) |
| **Hostname** | `kelompok3-kjk-104749` |
| **IP Publik / Port SSH** | `199.180.128.49` / `22/tcp` (loopback pipeline `127.0.0.1:22`) |
| **Sistem Operasi** | Ubuntu 22.04 LTS (`jammy`, kernel `5.15.0-27-generic`) |
| **Runtime** | Python `3.10.12`, OpenSSH `8.9p1 Ubuntu-3ubuntu0.18` |
| **Resource VM** | 1 vCPU, 1.9 GiB RAM, 2.0 GiB Swap (`/swapfile`, `vm.swappiness=10`), 39 GiB Disk |
| **Hash Collector** | `94e7cb804a4381fb43e5cddddc99d7eddff0df60893b9a603cea289b4e68e181` |

---

## 2. Empat Aturan Keamanan & Kartu Uji Demo

Baseline kebijakan `KJK-CA-POLICY-001` ([policy/baseline.json](policy/baseline.json)) memiliki total bobot **34**:

| Rule ID | Kebijakan | Kondisi Patuh (`PASS`) | Severity | Weight | Kartu Demo PPT |
|---|---|---|---|---|---|
| `SSH-001` | Root SSH login disabled | `permitrootlogin = "no"` | `critical` | 10 | **Root login is back** (`--scenario ssh-001`) |
| `SSH-002` | Password auth disabled | `passwordauthentication = "no"` & `kbdinteractiveauthentication = "no"` | `critical` | 10 | **Passwords reopened** (`--scenario ssh-002`) |
| `SUDO-001` | Sudo hanya admin terdaftar | `full_access_users == ["admin"]` | `high` | 7 | **New sudo user** (`--scenario sudo-001`) |
| `PORT-001` | Port TCP non-loopback diizinkan | `listening_tcp ⊆ [22]` | `high` | 7 | **New open port** (`--scenario port-001`) |

---

## 3. Progress Pengerjaan & Rencana Lanjutan

| Tahap | Aktivitas | Status | Keterangan |
|---|---|---|---|
| **Tahap 1 — Individual Development** | Pengembangan seluruh 6 modul (Policy, Infrastruktur VM, Checker, Scoring & Risk, Monitoring & Alert, Dashboard) | ✅ **Selesai** | Seluruh modul A–F sudah masuk ke repo |
| **Tahap 2 — Unit Testing** | Pengujian per modul (`test_cases.json`, collector VM, unit test dashboard & monitoring) | ✅ **Selesai** | Checker 8/8 `TC-01..TC-08` lulus; VM `199.180.128.49` lulus `T-03..T-06` |
| **Tahap 3 — Module Integration** | Penyelarasan kontrak JSON & pembuatan orkestrator [integration/run_audit.py](integration/run_audit.py) | ✅ **Selesai (lokal)** | Sudah lolos uji 3 siklus *end-to-end* (`100.0 → 41.18 → 100.0`); **tinggal commit & push** |
| **Tahap 4 — System Testing (Live VM)** | Jalankan pipeline nyata di VM `199.180.128.49` + uji skenario 4 kartu gangguan & rollback | ⏳ **Berikutnya** | Dilakukan langsung setelah deploy repo ke VM |
| **Tahap 5 — Deployment** | Pasang repo ke `/opt/compliance-auditor/`, aktifkan `cron` + `systemd` dashboard loopback | ⏳ **Berikutnya** | Ikuti panduan Bagian 5 di bawah |
| **Tahap 6 — Finalization** | Finalisasi laporan, uji demo `< 5 menit`, dan verifikasi ulang kebersihan repo | ⏳ **Berikutnya** | Pastikan tidak ada private key di Git |

---

## 4. Pembagian Tugas & Modul Tim (6 Personel)

| Person | Peran | Modul & Lokasi Utama | Dokumentasi |
|---|---|---|---|
| **Person A — Hasheemi** | Security Policy & Baseline Designer | [policy/](policy/) (`baseline.json`, `test_cases.json`), `server_config/profiles/` | [security_policy.md](policy/security_policy.md), [compliance_rules.md](policy/compliance_rules.md) |
| **Person B — Razana** | Server Infrastructure Engineer | [server_inventory.json](server_inventory.json), [deployment/](deployment/), [server_config/](server_config/) (`apply-compliant.sh`, `apply-noncompliant.sh`), hardening VM `199.180.128.49` | [infrastructure_setup.md](docs/infrastructure_setup.md), [test_environment.md](docs/test_environment.md), [network_topology.png](docs/network_topology.png) |
| **Person C — Tejan / Rafi** | Compliance Engine Developer | [checker/](checker/) (`compliance_checker.py`, `checks/ssh001.py`, `ssh002.py`, `sudo001.py`, `port001.py`) | [checker_documentation.md](docs/checker_documentation.md), [checker_test_results.md](docs/checker_test_results.md) |
| **Person D — Izhar** | Risk Analysis Developer | [risk_analysis/risk_analys/](risk_analysis/risk_analys/) (`scoring_engine.py`, `risk_prioritization.py`, `risk_mapping.json`, `fix_recommendations.json`) | [scoring_documentation.md](risk_analysis/docs/scoring_documentation.md) |
| **Person E — Sultan** | Monitoring System Developer | [monitoring/](monitoring/) (`scheduler.py`, `drift_detector.py`, `alert_system.py`, `history.py`, `monitor.py`), [contracts/](contracts/), [deployment/cron/](deployment/cron/compliance-auditor) | [monitoring_documentation.md](docs/monitoring_documentation.md) |
| **Person F — Viko** | Dashboard & Integration Developer | [dashboard/](dashboard/), [integration/](integration/) (`run_audit.py`, `loader.py`, `aggregator.py`), [deployment_config/](deployment_config/) | [user_guide.md](docs/user_guide.md), [deployment_documentation.md](docs/deployment_documentation.md), [data_contract.md](docs/data_contract.md) |

### Detail Tugas & Fungsi Tiap Anggota

#### 4.1 Person A — Hasheemi (Security Policy & Baseline Designer)
*Fondasi aturan keamanan — seluruh modul membaca standar dari sini.*

- **Yang dibuat / di-setup:**
  - [policy/security_policy.md](policy/security_policy.md) — kebijakan keamanan tertulis (`KJK-CA-POLICY-001`) mencakup 5 pernyataan kebijakan (`P-01` s.d. `P-05`), ruang lingkup, dan referensi standar (CIS Benchmark Ubuntu, NIST SP 800-53, CISA KEV).
  - [policy/baseline.json](policy/baseline.json) — kontrak aturan mesin (`SSH-001`, `SSH-002`, `SUDO-001`, `PORT-001`) berisi `expected`, `severity`, `weight` (total 34), `check_type`, dan `remediation_ref`.
  - [policy/compliance_rules.md](policy/compliance_rules.md) — panduan logika evaluasi tiap rule, formula skor, dan batas klasifikasi.
  - [policy/test_cases.json](policy/test_cases.json) & [server_config/profiles/](server_config/profiles/README.md) — 8 skenario uji (`TC-01`..`TC-08`) beserta contoh konfigurasi patuh dan melanggar.
- **Fungsi:** Menyatukan definisi "aman vs tidak aman" agar Checker, Scoring, Monitoring, dan Dashboard punya acuan yang sama persis.
- **Hubungan modul:** `policy/baseline.json` → dibaca oleh Checker (Person C), Scoring/Risk (Person D), dan Dashboard (Person F).

#### 4.2 Person B — Razana (Server Infrastructure Engineer)
*Menyiapkan, mengamankan, dan membuka akses audit minimal pada VM target.*

- **Yang dibuat / di-setup di VM `199.180.128.49` & repo:**
  - **Optimasi resource OS:** Swap 2 GB (`/swapfile`), tuning `vm.swappiness=10` ([60-compliance.conf](deployment/sysctl.d/60-compliance.conf)), dan batas log `journald` `SystemMaxUse=100M` ([50-compliance.conf](deployment/journald.conf.d/50-compliance.conf)) agar VM 1 vCPU / 2 GB RAM tetap stabil.
  - **Pemisahan 3 akun (*least privilege*):**
    - `admin` (grup `sudo`, login SSH key `kjk-admin` tanpa password, [90-admin](deployment/sudoers.d/90-admin)) untuk maintenance & deployment.
    - `auditor` (grup `compliance`, kunci `kjk-auditor` & kunci internal `/home/auditor/.ssh/id_ed25519_audit` + `known_hosts` `127.0.0.1`) dikunci dengan SSH *forced command* + `restrict` (tidak mendapat shell interaktif) dan *sudo* sempit ([compliance-auditor](deployment/sudoers.d/compliance-auditor)) hanya untuk menjalankan 1 script collector.
    - `compliance` (`/usr/sbin/nologin`, tanpa sudo) khusus menjalankan proses web Dashboard secara *read-only* terhadap folder `data/`.
  - **Collector *read-only* & integritas:** [deployment/collector/compliance-collect](deployment/collector/compliance-collect) terpasang di `/usr/local/sbin/compliance-collect` (`root:root 0755`) yang membaca `sshd -T`, `/etc/sudoers*`, grup `sudo`/`adm`, dan `ss -H -ltnp` lalu mencetak 1 JSON fakta, lengkap dengan hash SHA-256 terpin di [deployment/collector.sha256](deployment/collector.sha256).
  - **Hardening SSH & Firewall UFW:** [00-compliance.conf](deployment/sshd_config.d/00-compliance.conf) mematikan `PermitRootLogin`, `PasswordAuthentication`, dan `KbdInteractiveAuthentication` (`AllowUsers admin auditor`); UFW diatur `default deny incoming` dan hanya membuka `22/tcp`.
  - **Inventaris & skrip 4 kartu uji:** [server_inventory.json](server_inventory.json), [apply-noncompliant.sh](server_config/apply-noncompliant.sh), [apply-compliant.sh](server_config/apply-compliant.sh), [infrastructure_setup.md](docs/infrastructure_setup.md), [test_environment.md](docs/test_environment.md), dan [network_topology.png](docs/network_topology.png).
- **Fungsi:** Memastikan server target aman dari awal, bisa diaudit tanpa memberi hak akses penuh ke auditor, dan bisa disimulasikan menjadi patuh/melanggar saat demo.
- **Hubungan modul:** Collector & akses SSH `auditor` + `server_inventory.json` → dipakai Checker (Person C); user `compliance` & struktur direktori → dipakai Dashboard (Person F); skrip uji → dipakai Monitoring/Demo (Person E & tim).

#### 4.3 Person C — Tejan / Rafi (Compliance Engine Developer)
*Mesin inti pemeriksa konfigurasi aktual server.*

- **Yang dibuat / di-setup:**
  - [checker/compliance_checker.py](checker/compliance_checker.py) — mengambil fakta JSON dari VM target lewat `ssh -T` (`subprocess`, timeout 10s, retry 1x) atau mode offline `--facts --no-ssh`, memverifikasi SHA-256 collector terhadap `deployment/collector.sha256`, lalu menulis `compliance_results.json` secara atomik.
  - 4 modul pemeriksaan di [checker/checks/](checker/checks/): [ssh001.py](checker/checks/ssh001.py), [ssh002.py](checker/checks/ssh002.py), [sudo001.py](checker/checks/sudo001.py) (parser `/etc/sudoers*` & grup), dan [port001.py](checker/checks/port001.py) (filter alamat loopback `127.0.0.0/8` & `::1`).
  - Pengujian otomatis: [checker/tests/test_checks.py](checker/tests/test_checks.py), [checker/run_test_cases.sh](checker/run_test_cases.sh), [checker_documentation.md](docs/checker_documentation.md), dan [checker_test_results.md](docs/checker_test_results.md).
- **Fungsi:** Membandingkan kondisi nyata server terhadap `baseline.json` dan mengeluarkan status `PASS`, `FAIL`, atau `ERROR` (fail-safe) lengkap dengan *evidence*.
- **Hubungan modul:** Membaca `baseline.json` (A) & collector via SSH (B) → menghasilkan `compliance_results.json` untuk Scoring (D), Monitoring (E), dan Dashboard (F).

#### 4.4 Person D — Izhar (Risk Analysis Developer)
*Menghitung nilai kepatuhan server dan menyusun antrean perbaikan berbasis risiko.*

- **Yang dibuat / di-setup:**
  - [scoring_engine.py](risk_analysis/risk_analys/scoring_engine.py) — menghitung jumlah `PASS`/`FAIL`/`ERROR`, *raw score*, *weighted score* (berdasarkan bobot rule di baseline), serta mengklasifikasikan server (`compliant` / `partially_compliant` / `non_compliant`) → `scoring_results.json`.
  - [risk_mapping.json](risk_analysis/risk_analys/risk_mapping.json) — memetakan tiap `rule_id` ke deskripsi dampak, skor & vektor **CVSS v3.1**, serta status **CISA KEV** + CVE terkait.
  - [fix_recommendations.json](risk_analysis/risk_analys/fix_recommendations.json) — katalog langkah perbaikan, estimasi usaha, dan perintah remediasi (`FIX-SSH-001` s.d. `FIX-PORT-001`).
  - [risk_prioritization.py](risk_analysis/risk_analys/risk_prioritization.py) — menggabungkan CVSS + bobot KEV untuk mengurutkan rule yang gagal dari prioritas `P1` hingga `P4` → `risk_prioritization.json`.
- **Fungsi:** Menjawab dua pertanyaan penting bagi admin: *"Seberapa patuh server kita?"* dan *"Pelanggaran mana yang paling berbahaya dan harus diperbaiki lebih dulu?"*
- **Hubungan modul:** Membaca `compliance_results.json` (C) & `baseline.json` (A) → menghasilkan skor & daftar prioritas perbaikan untuk Monitoring (E) dan Dashboard (F).

#### 4.5 Person E — Sultan (Monitoring System Developer)
*Mengotomatiskan audit berkala, mendeteksi perubahan konfigurasi, dan membunyikan alert.*

- **Yang dibuat / di-setup:**
  - [monitoring/scheduler.py](monitoring/scheduler.py) & [deployment/cron/compliance-auditor](deployment/cron/compliance-auditor) — menjadwalkan audit berkala (`hourly`/`daily`) via `cron` dengan penguncian `flock` agar dua audit tidak bertabrakan.
  - [monitoring/drift_detector.py](monitoring/drift_detector.py) — membandingkan hasil terbaru vs `state/last_results.json` untuk mendeteksi `PASS → FAIL` (`regression`), `FAIL → PASS` (`improvement`), perubahan nilai aktual, dan mendukung `--rebaseline` → `drift_events.json`.
  - [monitoring/alert_system.py](monitoring/alert_system.py) — membuat alert pada `alert_logs.json` (deduplikasi per server & rule) serta menutup alert otomatis (`resolved`) + mencatat alert `recovery` saat konfigurasi dipulihkan.
  - [monitoring/history.py](monitoring/history.py) & [monitoring/monitor.py](monitoring/monitor.py) — menyimpan riwayat audit ke `audit_history.json` (retensi 90 hari / 500 entri), menulis *central log* JSON lines ke `logs/audit.log`, serta validasi schema di [contracts/](contracts/).
- **Fungsi:** Menjaga server tetap terpantau terus-menerus tanpa dicek manual dan langsung memberi peringatan jika ada konfigurasi yang melenceng (*drift*).
- **Hubungan modul:** Membaca `compliance_results.json` (C) & `scoring_results.json` (D) → menghasilkan `drift_events.json`, `alert_logs.json`, `audit_history.json`, dan `logs/audit.log` untuk Dashboard (F).

#### 4.6 Person F — Viko (Dashboard & Integration Developer)
*Menyatukan seluruh modul dalam satu pipeline otomatis dan menampilkannya lewat antarmuka web.*

- **Yang dibuat / di-setup:**
  - [integration/run_audit.py](integration/run_audit.py) — orkestrator utama yang menjalankan seluruh rantai **Checker → Scoring → Risk → Monitoring → Agregasi JSON** dalam satu perintah.
  - [integration/loader.py](integration/loader.py), [integration/aggregator.py](integration/aggregator.py), & [integration/config.py](integration/config.py) — memuat dan menggabungkan seluruh file JSON dari modul A–E dengan aman (tahan data kosong/rusak).
  - [dashboard/app.py](dashboard/app.py) (`templates/` & `static/`) — aplikasi web Flask *read-only* (tanpa CDN eksternal) berisi halaman **Overview**, **Audit Details**, **Alerts**, **Risk Prioritization**, REST API `/api/*`, serta export CSV.
  - [deployment_config/](deployment_config/) (`compliance-auditor-dashboard.service`, `deploy_dashboard.sh`) — konfigurasi Gunicorn (`1 worker, 2 threads, MemoryMax=512M`) yang bind khusus di `127.0.0.1:8000` (akses via SSH tunnel).
- **Fungsi:** Menyediakan satu pintu kendali (*pipeline*) dan antarmuka visual yang rapi untuk memantau status kepatuhan, alert drift, serta langkah perbaikan saat operasional maupun demo.
- **Hubungan modul:** Mengorkestrasi modul C, D, dan E, lalu menyajikan seluruh hasilnya lewat web dashboard dengan user `compliance` milik infrastruktur B.

---

## 5. Cara Implementasi & Deployment di VM (`199.180.128.49`)

> **Catatan fleksibilitas:** Langkah teknis di bawah ini adalah **panduan referensi** yang sudah diuji sesuai kontrak data dan arsitektur VM. Selama kontrak JSON dan prinsip keamanannya tetap terjaga (*least privilege*, SSH key-only, bind loopback `127.0.0.1:8000`), cara setup maupun penyesuaian teknis di tiap modul bebas dikreasikan oleh masing-masing penanggung jawab.

> **Prasyarat VM yang sudah aktif:** User `admin`, `auditor` (*forced command* + sudo sempit), `compliance` (`/usr/sbin/nologin`), `/usr/local/sbin/compliance-collect`, SSH hardening `00-compliance.conf`, Firewall UFW (`22/tcp`), dan Swap 2 GB sudah terpasang di VM `199.180.128.49`.

### Langkah 1 — Commit & Push Integrasi dari Laptop
```bash
git checkout -b feat/integration-pipeline
git status
git add .
git commit -m "feat(integration): wire end-to-end run_audit pipeline and fix cross-module contracts"
git push -u origin feat/integration-pipeline
```
*(Lalu merge PR ke `main` di GitHub.)*

### Langkah 2 — Clone Repo & Siapkan Environment di VM
Login ke VM sebagai `admin`:
```bash
ssh -i ~/.ssh/kjk-admin -o IdentitiesOnly=yes admin@199.180.128.49
```

Jalankan di dalam VM:
```bash
# 1. Clone repo ke /opt/compliance-auditor (atau git pull jika sudah ada)
sudo mkdir -p /opt/compliance-auditor
sudo chown admin:admin /opt/compliance-auditor
git clone https://github.com/hasheemi/kjk-compliance-auditor.git /opt/compliance-auditor
cd /opt/compliance-auditor

# 2. Buat virtualenv & install dependensi Python
sudo python3 -m venv venv
sudo ./venv/bin/pip install --upgrade pip
sudo ./venv/bin/pip install -r requirements.txt -r deployment_config/requirements-dashboard.txt

# 3. Siapkan direktori data & log serta izin read-only untuk user dashboard ('compliance')
sudo install -d -o auditor -g compliance -m 2750 data logs data/state data/servers \
  data/servers/vm-kjk-01/latest data/servers/vm-kjk-01/state data/servers/vm-kjk-01/history/audits

# 4. Pastikan skrip uji bisa dieksekusi & kode dimiliki root (read-only bagi service)
sudo chmod +x server_config/apply-compliant.sh server_config/apply-noncompliant.sh
sudo chown -R root:root policy checker risk_analysis monitoring dashboard integration contracts deployment deployment_config server_config venv
sudo chmod 640 server_inventory.json
sudo chgrp compliance server_inventory.json
```

### Langkah 3 — Jalankan Audit Live Pertama (Sebagai `auditor`)
```bash
sudo -u auditor /opt/compliance-auditor/venv/bin/python /opt/compliance-auditor/integration/run_audit.py

# Cek hasil JSON dan central log
jq '{overall_status, summary}' /opt/compliance-auditor/data/servers/vm-kjk-01/latest/compliance_results.json
jq '.servers' /opt/compliance-auditor/data/scoring_results.json
tail -n 5 /opt/compliance-auditor/logs/audit.log
```

### Langkah 4 — Aktifkan Jadwal Otomatis (`cron`)
```bash
sudo /opt/compliance-auditor/venv/bin/python /opt/compliance-auditor/monitoring/scheduler.py install --system
sudo /opt/compliance-auditor/venv/bin/python /opt/compliance-auditor/monitoring/scheduler.py status
```

### Langkah 5 — Jalankan Dashboard (`systemd` Loopback Only) & Akses via SSH Tunnel
Di VM:
```bash
sudo cp /opt/compliance-auditor/deployment_config/compliance-auditor-dashboard.service /etc/systemd/system/
sudo cp /opt/compliance-auditor/deployment_config/.env.example /opt/compliance-auditor/.env
sudo sed -i 's/^DATA_MODE=.*/DATA_MODE=live/' /opt/compliance-auditor/.env
sudo systemctl daemon-reload
sudo systemctl enable --now compliance-auditor-dashboard
sudo systemctl status compliance-auditor-dashboard --no-pager

# Pastikan dashboard hanya bind di 127.0.0.1:8000 (bukan 0.0.0.0, agar PORT-001 tetap PASS!)
ss -H -ltn | grep 8000
```

Di **Laptop** (buka terminal baru):
```bash
ssh -i ~/.ssh/kjk-admin -N -L 8000:127.0.0.1:8000 admin@199.180.128.49
```
Lalu buka browser ke **`http://127.0.0.1:8000`**.

### Langkah 6 — Uji Skenario 4 Kartu Gangguan & Demo (< 5 Menit)
1. **Kondisi awal patuh:** Dashboard menampilkan `vm-kjk-01` (`kelompok3-kjk-104749`) skor `100.0` (`compliant`), `0` alert terbuka.
2. **Picu gangguan** di VM (pilih kartu yang diminta dosen):
   ```bash
   sudo bash /opt/compliance-auditor/server_config/apply-noncompliant.sh --scenario demo
   # Pilihan lain: ssh-001 | ssh-002 | sudo-001 | port-001
   ```
3. **Jalankan audit ulang** sebagai `auditor`:
   ```bash
   sudo -u auditor /opt/compliance-auditor/venv/bin/python /opt/compliance-auditor/integration/run_audit.py
   ```
   Refresh browser: status `FAIL` muncul, skor turun, alert **drift regression** tercatat di `/alerts` & `logs/audit.log`, dan **Fix List** terurut berdasarkan CVSS & CISA KEV tampil di `/risks`.
4. **Kembalikan ke kondisi aman (*rollback wajib*):**
   ```bash
   sudo bash /opt/compliance-auditor/server_config/apply-compliant.sh
   sudo -u auditor /opt/compliance-auditor/venv/bin/python /opt/compliance-auditor/integration/run_audit.py
   ```
   Refresh browser: alert otomatis `resolved`, alert `recovery` tercatat, dan skor kembali `100.0`.

---

## 6. Pengujian Lokal (Offline / Tanpa VM)

```bash
# Unit test integration layer
PYTHONPATH=. python3 -m unittest discover -s tests -p "test_dashboard_integration.py" -v

# Jalankan seluruh test case checker (TC-01 s.d. TC-08)
bash checker/run_test_cases.sh

# Jalankan dashboard lokal dengan mock data
python3 run_dashboard.py
```

---

## 7. Catatan Keamanan Penting

- **Jangan pernah commit private key** (`ssh-key-*`, `kjk-admin`, `kjk-auditor`, `*.pem`, `*.key`) atau file `.env` ke Git. Simpan kunci hanya di `~/.ssh/` dengan izin baca pemilik (`chmod 400` di Linux/WSL atau `icacls` read-only di Windows).
- Seluruh proses audit otomatis berjalan sebagai user `auditor` dengan hak `sudo` sempit hanya ke `/usr/local/sbin/compliance-collect`, sedangkan dashboard berjalan sebagai user `compliance` secara *read-only*.
