# Dokumentasi Sistem Compliance Scoring & Risk Prioritization

## 1. Ringkasan Arsitektur
Sistem ini dirancang untuk mengevaluasi postur keamanan server Linux secara *non-destruktif* (*read-only*), menghitung tingkat kepatuhan berbasis kontrol konfigurasi, serta menyusun antrean prioritas remediasi berdasarkan tingkat keparahan teknis (**CVSS v3.1**) dan status eksploitasi aktif (**CISA Known Exploited Vulnerabilities / KEV Catalog**).

### Alur Data (*Pipeline*)
1. `risk_analysis/scoring_engine.py` melakukan inspeksi sistem dan menyimpan evaluasi mentah ke `risk_analysis/compliance_score_report.json`.
2. `risk_analysis/risk_prioritization.py` membaca hasil evaluasi, mencocokkan aturan berstatus `FAIL` dengan `risk_mapping.json` serta `fix_recommendations.json`, lalu menghasilkan `risk_analysis/risk_prioritization_report.json`.

---

## 2. Metodologi Perhitungan Compliance Score (`scoring_engine.py`)

### Formula Persentase Kepatuhan
$$\text{Compliance Percentage} = \left( \frac{\text{Jumlah Rule PASS}}{\text{Total Rule Dievaluasi}} \right) \times 100\%$$

### Klasifikasi Kepatuhan Server
| Rentang Persentase | Klasifikasi | Interpretasi Operasional |
| :--- | :--- | :--- |
| **$\ge 85.0\%$** | `compliant` | Server memenuhi standar *hardening* minimum; hanya memerlukan pemeliharaan rutin. |
| **$50.0\% - 84.9\%$** | `partially compliant` | Terdapat beberapa celah konfigurasi signifikan yang memerlukan jadwal remediasi terstruktur. |
| **$< 50.0\%$** | `non-compliant` | Postur keamanan server berisiko tinggi dan rentan terhadap kompromi langsung; wajib dilakukan *hardening* segera. |

---

## 3. Metodologi Risk Prioritization (`risk_prioritization.py`)

Untuk menghindari jebakan hanya mengurutkan perbaikan berdasarkan skor CVSS statis, sistem ini menggabungkan **CVSS v3.1 Base Score** dengan **CISA KEV Catalog** guna memprioritaskan kerentanan yang terbukti dieksploitasi di dunia nyata.

### Formula Priority Risk Score
$$\text{Priority Risk Score} = \min\left(15.0,\; \text{CVSS Base Score} + \text{KEV Boost}\right)$$

* **$\text{CVSS Base Score}$**: Nilai keparahan standar industri ($0.0 - 10.0$).
* **$\text{KEV Boost}$**: Tambahan bobot **$+3.5$ poin** apabila pelanggaran berkaitan langsung dengan pola kerentanan/CVE yang terdaftar pada **CISA KEV Catalog** ($0.0$ jika tidak terdaftar).

### Matriks Tingkatan Prioritas & SLA Perbaikan
| Tier Prioritas | Kriteria Penentuan | Target SLA Remediasi |
| :--- | :--- | :--- |
| **P1 - CRITICAL / IMMEDIATE** | `is_kev_related == True` dengan $\text{CVSS} \ge 7.0$, **ATAU** $\text{Priority Risk Score} \ge 10.5$ | **$< 24$ Jam** (Darurat) |
| **P2 - HIGH** | $\text{Priority Risk Score}$ antara $8.0 - 10.4$ | **$< 72$ Jam** |
| **P3 - MEDIUM** | $\text{Priority Risk Score}$ antara $5.0 - 7.9$ | **$< 7$ Hari** |
| **P4 - LOW** | $\text{Priority Risk Score} < 5.0$ | **$< 30$ Hari** |

---

## 4. Daftar Kontrol Keamanan yang Dievaluasi
1. **FW-001**: Aktivasi Host Firewall dengan kebijakan *default-deny*.
2. **FW-002**: Hardening parameter kernel jaringan (`tcp_syncookies`, `accept_redirects`).
3. **SSH-001**: Pembatasan login langsung pengguna `root` via SSH.
4. **SSH-002**: Kewajiban autentikasi berbasis SSH Public Key (`PasswordAuthentication no`).
5. **IAM-001**: Audit penyalahgunaan `NOPASSWD` pada konfigurasi `sudoers`.
6. **SVC-001**: Penutupan layanan *cleartext* (Telnet, FTP, HTTP tanpa HTTPS).
7. **DB-001**: Isolasi layanan database & cache agar tidak *listen* pada alamat publik (`0.0.0.0`).
8. **DNS-001**: Pencegahan eksposur *Open DNS Resolver* (port 53) pada host non-router.
9. **MON-001**: Ketersediaan layanan *Intrusion Prevention* (`fail2ban` / `crowdsec` / `sshguard`).
10. **FS-001**: Integritas *permission* `/etc/shadow` ($\le 640$) dan pencegahan file *world-writable* di `/etc`.
11. **PATCH-001**: Keterkinian *security updates* sistem operasi dan konfigurasi *unattended upgrades*.

---

## 5. Cara Menjalankan Sistem
```bash
# 1. Jalankan audit kepatuhan server
sudo python3 risk_analysis/scoring_engine.py

# 2. Jalankan analisis risiko & prioritas perbaikan
python3 risk_analysis/risk_prioritization.py
```
