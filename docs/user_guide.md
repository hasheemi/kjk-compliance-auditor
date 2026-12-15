# Panduan Pengguna Dashboard Compliance Auditor (`docs/user_guide.md`)

**Proyek:** Compliance Auditor — Final Project KJK (Kelompok 3)  
**Modul:** Person F — Dashboard & Integration Developer (Viko)

---

## 1. Ringkasan Fitur Dashboard

Dashboard membaca policy asli [`policy/baseline.json`](../policy/baseline.json) (`KJK-CA-POLICY-001`) dan inventori [`server_inventory.json`](../server_inventory.json) (`vm-kjk-01` / `kelompok3-kjk-104749`), lalu menggabungkannya dengan output runtime dari modul Compliance Checker (Rafi), Scoring & Risk Prioritization (Izhar), serta Monitoring & Drift Alert (Sultan).

### Halaman Utama — Overview (`/`)
- **KPI Grid (3×2):** Total Server, Rata-rata Weighted Compliance Score, Total Rule PASS, Total Rule FAIL, Active Alerts & Drift, serta Risiko CISA KEV.
- **Grafik Visual:** Donut chart rasio PASS/FAIL dan grafik tren compliance score dari `audit_history.json`.
- **Tabel Server & Compliance Score:** Menampilkan hostname, IP, peran, PASS/FAIL, skor berbobot, klasifikasi (`Compliant` / `Partially Compliant` / `Non-Compliant`), jumlah drift aktif, dan tombol **Detail Audit**.
- **Panel Status Integrasi Modul Tim (Person A–E):** Verifikasi live status 8 file JSON (`LOADED`, `MISSING`, `ERROR`).

### Halaman Audit Details (`/audit`)
- Menampilkan perbandingan **Expected Value** vs **Actual Value** untuk setiap rule (`SSH-001`, `SSH-002`, `SUDO-001`, `PORT-001`) dengan status `PASS`, `FAIL`, atau `ERROR`.
- Filter berdasarkan Server, Status, Severity, serta pencarian bebas.
- Fitur **Download CSV** (`/api/export/audit.csv`) untuk bahan laporan.

### Halaman Alerts & Drift (`/alerts`)
- Menampilkan notifikasi `drift_regression` (`PASS → FAIL`), `recovery` (`FAIL → PASS`, status `Resolved`), dan `violation`.
- Menampilkan perbandingan **Nilai Sebelumnya → Nilai Saat Ini** serta tabel **Audit History** kronologis.

### Halaman Risk Prioritization (`/risks`)
- Urutan prioritas perbaikan berdasarkan CVSS v3.1, badge **CISA KEV**, `remediation_ref` (`FIX-SSH-001` s.d. `FIX-PORT-001`), server terdampak, langkah perbaikan, dan tombol **Copy Command**.

---

## 2. Menjalankan Secara Lokal (Mode Mock)

```bash
python3 run_dashboard.py
# Buka di browser: http://127.0.0.1:8000
```

## 3. Mengakses Dashboard di VM Production (Via SSH Tunnel)

Sesuai [`docs/infrastructure_setup.md`](infrastructure_setup.md), dashboard di VM hanya bind ke loopback `127.0.0.1:8000` (port eksternal tetap tertutup kecuali `22/tcp`). Buka SSH tunnel dari laptop:

```bash
ssh -N -L 8000:127.0.0.1:8000 -i ~/.ssh/kjk-admin admin@199.180.128.49
```

Lalu buka **`http://127.0.0.1:8000`** di browser lokal.
