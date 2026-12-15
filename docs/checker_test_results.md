# Checker Test Results — Compliance Auditor

**Pelaksana:** Person C — Rafi (Compliance Checker)  
**Tanggal:** 2026-12-15  
**Baseline:** `policy/baseline.json` (`KJK-CA-POLICY-001`, versi 1.0.0, 4 rule, total weight 34)  
**Test case:** `policy/test_cases.json` (TC-01 s.d. TC-08)  
**Checker:** `checker/compliance_checker.py`  
**Cara menjalankan:** `./checker/run_test_cases.sh`

---

## 1. Ringkasan

| Item | Hasil |
|---|---|
| Jumlah test case | 8 |
| Lulus | 8 |
| Gagal | 0 |
| Mode | Fixture (`--facts`, `--no-ssh`) |
| Hasil keseluruhan | **LULUS** |

---

## 2. Hasil per Test Case

| Case | Nama | Hasil | Status Rule | Overall | Summary |
|---|---|---|---|---|---|
| TC-01 | Fully compliant | LULUS | `SSH-001` PASS, `SSH-002` PASS, `SUDO-001` PASS, `PORT-001` PASS | `pass` | 4/0/0 |
| TC-02 | Root login enabled | LULUS | `SSH-001` FAIL, lainnya PASS | `fail` | 3/1/0 |
| TC-03 | Password auth enabled | LULUS | `SSH-002` FAIL, lainnya PASS | `fail` | 3/1/0 |
| TC-04 | Excessive sudo | LULUS | `SUDO-001` FAIL, lainnya PASS | `fail` | 3/1/0 |
| TC-05 | Unexpected port | LULUS | `PORT-001` FAIL, lainnya PASS | `fail` | 3/1/0 |
| TC-06 | Loopback only | LULUS | Semua PASS | `pass` | 4/0/0 |
| TC-07 | Collector error | LULUS | Semua ERROR | `error` | 0/0/4 |
| TC-08 | Two critical failures | LULUS | `SSH-001` FAIL, `SSH-002` FAIL, lainnya PASS | `fail` | 2/2/0 |

Format Summary: `pass/fail/error`.

---

## 3. Bukti Output

Contoh TC-05 (PORT-001 FAIL):

```json
{
  "overall_status": "fail",
  "summary": {"pass": 3, "fail": 1, "error": 0, "total": 4},
  "results": [
    {"rule_id": "SSH-001", "status": "PASS", "actual": "no"},
    {"rule_id": "SSH-002", "status": "PASS", "actual": {"passwordauthentication": "no", "kbdinteractiveauthentication": "no"}},
    {"rule_id": "SUDO-001", "status": "PASS", "actual": ["admin"]},
    {"rule_id": "PORT-001", "status": "FAIL", "actual": [22, 8080], "evidence": "unexpected non-loopback listening TCP: 8080 (0.0.0.0, python3)"}
  ]
}
```

Contoh TC-07 (collector error):

```json
{
  "overall_status": "error",
  "summary": {"pass": 0, "fail": 0, "error": 4, "total": 4},
  "results": [
    {"rule_id": "SSH-001", "status": "ERROR", "error": "permitrootlogin not found in collector facts: sshd -T failed"},
    {"rule_id": "SSH-002", "status": "ERROR", "error": "missing collector fact(s): passwordauthentication, kbdinteractiveauthentication: sshd -T failed"},
    {"rule_id": "SUDO-001", "status": "ERROR", "error": "sudoers files not available in collector facts: unable to read sudoers"},
    {"rule_id": "PORT-001", "status": "ERROR", "error": "collector ports step failed: ss -ltnp failed"}
  ]
}
```

---

## 4. Exit Code

| Kondisi | Exit Code | Contoh |
|---|---|---|
| Audit selesai tanpa ERROR | 0 | TC-01, TC-02, TC-03, TC-04, TC-05, TC-06, TC-08 |
| Audit selesai dengan ERROR | 1 | TC-07 |
| Input/konfigurasi tidak valid (baseline hilang, rule tidak dikenal, server tidak ada) | 2 | `--baseline /nope.json` |

---

## 5. Catatan Implementasi

1. **SSH-001** membaca `sshd.effective.permitrootlogin` dan membandingkan case-insensitive dengan `no`.
2. **SSH-002** membaca `passwordauthentication` dan `kbdinteractiveauthentication`; PASS hanya jika keduanya `no`.
3. **SUDO-001** mem-parse baris sudoers non-komentar:
   - `%sudo ALL=(ALL:ALL) ALL` → seluruh anggota grup `sudo` dihitung full access.
   - `auditor ALL=(root) NOPASSWD: /usr/local/sbin/compliance-collect` → bukan full access.
   - `root` diabaikan.
   - User specification `%sudo ALL` dinormalisasi menjadi grup `%sudo`.
4. **PORT-001** memfilter loopback `127.0.0.0/8` dan `::1`; wildcard `0.0.0.0`/`::` dihitung terbuka; `actual` berupa port unik terurut.
5. **ERROR** untuk rule terdampak jika langkah collector terkait gagal; semua rule ERROR jika SSH gagal total atau hash collector tidak cocok.
6. **Integritas collector**: SHA-256 dari facts dibandingkan dengan `deployment/collector.sha256` pada mode SSH (bukan fixture).
7. **Output atomik**: tulis ke file sementara di direktori tujuan lalu `os.replace`.
8. **`audit_id`**: `<UTC compact>-<server_id>` atau `<UTC compact>-fixture` pada mode fixture; dapat di-override dengan `--audit-id`.

---

## 6. Keterbatasan dan Tindak Lanjut

| Item | Status |
|---|---|
| Unit test pytest terpisah | Belum dibuat; verifikasi saat ini melalui `run_test_cases.sh` dan fixture `test_cases.json` |
| Uji live SSH ke VM | Belum dapat dijalankan dari laptop karena key `/home/auditor/.ssh/id_ed25519_audit` dan host loopback hanya ada di dalam VM |
| Validasi schema `compliance_results.json` | Belum ada file `contracts/*.schema.json`; validasi dilakukan manual terhadap PRD Bagian 10.6 |
| `overall_status` | `error` jika ada ERROR; `fail` jika ada FAIL tanpa ERROR; `pass` jika semua PASS |

### Cara Uji Live di VM

```bash
# Di dalam VM sebagai auditor
cd /opt/compliance-auditor
sudo -u auditor ./venv/bin/python checker/compliance_checker.py \
  --baseline policy/baseline.json \
  --server vm-kjk-01 \
  --inventory server_inventory.json \
  --out /tmp/compliance_results.json
```

Atau dari laptop setelah key `kjk-admin` tersedia:

```bash
ssh -i ~/.ssh/kjk-admin admin@199.180.128.49 \
  'cd /opt/compliance-auditor && sudo -u auditor ./venv/bin/python checker/compliance_checker.py --baseline policy/baseline.json --server vm-kjk-01 --inventory server_inventory.json --out /tmp/compliance_results.json'
```
