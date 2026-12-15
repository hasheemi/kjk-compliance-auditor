# Checker Documentation — Compliance Auditor

**Modul:** Compliance Checker (Person C — Rafi)  
**File utama:** `checker/compliance_checker.py`  
**Implementasi rule:** `checker/checks/`  
**Kontrak input:** `policy/baseline.json`, `server_inventory.json`, collector facts  
**Kontrak output:** `compliance_results.json` (PRD Bagian 10.6)

---

## 1. Tujuan

Checker membaca baseline keamanan, mengambil fakta konfigurasi server target melalui SSH (atau fixture), mengevaluasi setiap rule, lalu menulis `compliance_results.json` secara atomik.

Checker tidak melakukan perbaikan konfigurasi dan tidak menghitung skor; scoring dan prioritasi dilakukan modul Person D.

---

## 2. Arsitektur

```text
checker/
├── compliance_checker.py     # CLI, load baseline, collect facts, evaluasi, tulis hasil
├── run_test_cases.sh         # Otomasi fixture TC-01..TC-08
└── checks/
    ├── __init__.py           # CHECKERS registry
    ├── ssh001.py             # PermitRootLogin
    ├── ssh002.py             # PasswordAuthentication + KbdInteractiveAuthentication
    ├── sudo001.py            # full-access sudo users
    └── port001.py            # non-loopback listening TCP ports
```

Alur:

```text
baseline.json ─┐
               ├─► validate_baseline ─► enabled rules
facts (SSH/fixture) ─► evaluate_rule ─► compliance_results.json (atomic)
```

---

## 3. CLI

```bash
python3 checker/compliance_checker.py \
  --baseline policy/baseline.json \
  --server vm-kjk-01 \
  --inventory server_inventory.json \
  --out /tmp/compliance_results.json
```

### Opsi

| Opsi | Wajib | Default | Keterangan |
|---|---|---|---|
| `--baseline` | Ya | — | Path `baseline.json` |
| `--server` | Ya untuk mode SSH | — | `server_id` pada inventory |
| `--inventory` | Tidak | `<project>/server_inventory.json` | Path inventory |
| `--out` | Tidak | stdout | Path output `compliance_results.json` |
| `--facts` | Tidak | — | File fixture facts; mengaktifkan mode tanpa SSH |
| `--no-ssh` | Tidak | `false` | Jangan membuka koneksi SSH |
| `--collector-hash` | Tidak | `deployment/collector.sha256` | Hash collector yang dipin |
| `--timeout` | Tidak | `10` | Timeout SSH (detik) |
| `--audit-id` | Tidak | dibuat otomatis | Override `audit_id` |

### Mode

1. **Mode SSH (default)** — membaca `server_inventory.json`, menjalankan collector melalui SSH ke `ssh_host` (`127.0.0.1`) sebagai `audit_user` (`auditor`), memverifikasi hash collector, lalu mengevaluasi rule.
2. **Mode fixture** — `--facts <file> --no-ssh` memakai facts JSON untuk unit/integration test tanpa SSH.

### Exit Code

| Code | Arti |
|---|---|
| `0` | Audit selesai, tidak ada ERROR |
| `1` | Audit selesai, ada rule ERROR |
| `2` | Error input/konfigurasi (baseline tidak valid, rule tidak dikenal, server tidak ditemukan) |

---

## 4. Perintah SSH

Checker membangun perintah berikut dari inventory:

```text
ssh -i <audit_key_path> \
    -o BatchMode=yes \
    -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=yes \
    -o ConnectTimeout=<timeout> \
    -o UserKnownHostsFile=<known_hosts_path> \
    -p <ssh_port> <audit_user>@<ssh_host> -- <collector_path>
```

- `BatchMode=yes` mencegah prompt password.
- `StrictHostKeyChecking=yes` menolak host key yang tidak dikenal.
- Collector dijalankan sebagai forced command oleh `authorized_keys` akun `auditor`; argumen `--` tidak mengubah perilaku collector.
- Timeout total `timeout + 5` detik, retry 1×.

Jika SSH gagal, facts berisi `errors: [{"step":"ssh","message":"..."}]` dan seluruh rule berstatus `ERROR`.

---

## 5. Verifikasi Integritas Collector

Pada mode SSH:

1. Collector mengirim `collector.sha256` (hash file collector itu sendiri).
2. Checker membandingkan dengan `deployment/collector.sha256`.
3. Jika berbeda atau hash tidak ada → seluruh rule `ERROR` dengan pesan `collector sha256 mismatch` / `collector sha256 missing in facts`.

Pada mode fixture, verifikasi ini dilewati karena fixture tidak memuat collector.

---

## 6. Logika Rule

### 6.1 SSH-001

| Item | Nilai |
|---|---|
| Target | `sshd.effective.permitrootlogin` |
| Expected | `no` |
| Status | `PASS` jika nilai efektif `no`; selain itu `FAIL` |
| ERROR | Jika fakta tidak ada atau langkah `sshd` collector gagal |

### 6.2 SSH-002

| Item | Nilai |
|---|---|
| Target | `sshd.effective.passwordauthentication`, `sshd.effective.kbdinteractiveauthentication` |
| Expected | `no` untuk keduanya |
| Status | `PASS` jika keduanya `no`; `FAIL` jika salah satu `yes` |
| ERROR | Jika salah satu fakta tidak ada atau langkah `sshd` gagal |

`actual` berupa objek `{passwordauthentication, kbdinteractiveauthentication}`.

### 6.3 SUDO-001

| Item | Nilai |
|---|---|
| Target | `sudo.full_access_users` (diturunkan checker dari `sudo.files` dan `sudo.groups`) |
| Expected | `["admin"]` |
| Status | `PASS` jika himpunan user full-access sama persis dengan expected |
| ERROR | Jika `sudo.files` kosong atau langkah `sudo` gagal |

Aturan parsing:

- Baris kosong, komentar `#`, dan directive `@` diabaikan.
- `user ... = (ALL...) ALL` atau `user ... = (ALL:ALL) ALL` → full access.
- `%group ... = (ALL...) ALL` → seluruh anggota grup full access.
- Entri dengan command spesifik (mis. `auditor ALL=(root) NOPASSWD: /usr/local/sbin/compliance-collect`) → bukan full access.
- `root` (UID 0) diabaikan.
- User specification `user host` dinormalisasi: token terakhir adalah host, token sebelumnya adalah user/grup.
- `actual` berupa daftar user terurut.

### 6.4 PORT-001

| Item | Nilai |
|---|---|
| Target | `ports.listening_tcp` |
| Expected | `[22]` |
| Status | `PASS` jika seluruh port non-loopback ⊆ expected; `FAIL` jika ada port tambahan |
| ERROR | Jika `listening_tcp` tidak ada atau langkah `ports` gagal |

Aturan:

- Alamat loopback `127.0.0.0/8` dan `::1` diabaikan.
- Wildcard `0.0.0.0` dan `::` dihitung terbuka.
- `actual` berupa daftar port unik non-loopback terurut.
- `evidence` menyebut port yang tidak diizinkan beserta alamat dan proses.

### 6.5 ERROR

- Jika satu langkah collector gagal, rule yang terkait berstatus `ERROR` dengan pesan.
- Jika SSH gagal total atau hash collector tidak cocok, semua rule `ERROR`.
- `overall_status` = `error` jika ada ERROR; `fail` jika ada FAIL tanpa ERROR; `pass` jika semua PASS.

---

## 7. Format Output

Output mengikuti PRD Bagian 10.6:

```json
{
  "schema_version": "1.0",
  "audit_id": "20261215T130000Z-vm-kjk-01",
  "server_id": "vm-kjk-01",
  "hostname": "kelompok3-kjk-104749",
  "target": {"ip": "199.180.128.49", "ssh_port": 22, "ssh_user": "auditor"},
  "baseline_version": "1.0.0",
  "policy_id": "KJK-CA-POLICY-001",
  "started_at": "2026-12-15T13:00:00Z",
  "finished_at": "2026-12-15T13:00:02Z",
  "overall_status": "fail",
  "summary": {"pass": 3, "fail": 1, "error": 0, "total": 4},
  "results": [
    {
      "rule_id": "PORT-001",
      "title": "Open TCP ports match allowlist",
      "severity": "high",
      "weight": 7,
      "actual": [22, 8080],
      "expected": [22],
      "status": "FAIL",
      "evidence": "unexpected non-loopback listening TCP: 8080 (0.0.0.0, python3)",
      "checked_at": "2026-12-15T13:00:02Z",
      "error": null
    }
  ]
}
```

Penulisan atomik: file sementara di direktori tujuan lalu `os.replace`.

---

## 8. Menambah Rule

1. Buat `checker/checks/<rule>.py` dengan fungsi `check_<rule>(facts, expected, now)` yang mengembalikan dict berisi `actual`, `status`, `evidence`, `error`, `checked_at`.
2. Daftarkan di `checker/checks/__init__.py` pada `CHECKERS`.
3. Tambahkan rule di `policy/baseline.json` dengan `rule_id`, `expected`, `severity`, `weight`, `check_type`, `remediation_ref`.
4. Tambahkan test case di `policy/test_cases.json`.
5. Perbarui `policy/compliance_rules.md`, `scoring/risk_mapping.json`, dan `scoring/fix_recommendations.json`.
6. Jalankan `./checker/run_test_cases.sh`.

---

## 9. Menjalankan Test

```bash
./checker/run_test_cases.sh
```

Script:

1. Mengekstrak `facts` dari `policy/test_cases.json` ke `/tmp/kjk-tc/TC-xx.json`.
2. Menjalankan checker dengan `--facts ... --no-ssh`.
3. Membandingkan `expected_status` setiap case dengan hasil aktual.
4. Gagal (exit 1) jika ada mismatch.

Hasil lengkap: `docs/checker_test_results.md`.

---

## 10. Catatan Operasional

- Mode SSH membutuhkan `ssh` client dan akses key `auditor` ke `127.0.0.1:22`; keduanya tersedia di dalam VM.
- Dari laptop, gunakan `kjk-admin` untuk masuk VM lalu jalankan checker di dalam VM, atau arahkan `--inventory` ke salinan inventory dengan `ssh_host` dan `audit_key_path` yang sesuai.
- Jangan menaruh private key di repositori.
- Checker tidak menulis ke direktori `policy/` atau `deployment/`.
