## Cara Menjalankan di Server
### A. Eksekusi Manual (Standalone / Testing)
Sesuai arsitektur least privilege pada security_policy.md dan runner.py, proses audit dijalankan oleh user layanan auditor (bukan root, dan bukan user dashboard compliance yang bersifat read-only):

1. Masuk ke direktori proyek dan pastikan hasil pengecekan dari Person C (data/compliance_results.json) sudah tersedia:

```Bash
cd /opt/compliance-auditor   # sesuaikan dengan path repo di server
ls -l data/compliance_results.json
```

2. Jalankan Weighted Scoring Engine (tidak membutuhkan sudo karena hanya memproses file JSON):

```bash
DATA_MODE=live python3 scoring/scoring_engine.py
```

3. Jalankan Risk Prioritization Engine:
```bash
DATA_MODE=live python3 scoring/risk_prioritization.py
```

### B. Eksekusi Terpadu via run_audit.py atau Cron (Otomatisasi)
Jika tim menggunakan skrip orkestrator run_audit.py, pastikan urutannya adalah:compliance_checker.py (Rafi) $\rightarrow$ scoring_engine.py (Izhar) $\rightarrow$ risk_prioritization.py (Izhar) $\rightarrow$ drift_detector.py (Sultan).Untuk penjadwalan otomatis di server (crontab -e milik user auditor):Cuplikan kode0 * * * * cd /opt/compliance-auditor && /usr/bin/python3 run_audit.py >> /var/log/compliance-audit.log 2>&1
Jika terjadi perubahan sengaja pada policy/baseline.json:
Jalankan pipeline dengan flag --rebaseline agar state drift diselaraskan dan tidak memicu false-positive alert massal.

4. Verifikasi Hasil & Kesehatan Modul
Setelah kedua skrip dijalankan, pastikan file JSON terbaca dengan status "loaded" oleh ComplianceAggregator.get_module_health():

```bash
python3 -c "
from integration.aggregator import ComplianceAggregator
agg = ComplianceAggregator()
print(agg.get_module_health())
"
```

link githu referensi data :
[lhttps://github.com/t0sche/cvss-bt/releases/tag/v2026.12.14](https://github.com/t0sche/cvss-bt/releases/tag/v2026.12.14)