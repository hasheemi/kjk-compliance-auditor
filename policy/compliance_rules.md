# Compliance Rules — Compliance Auditor

| Atribut          | Nilai                                       |
| ---------------- | ------------------------------------------- |
| Policy ID        | KJK-CA-POLICY-001                           |
| Baseline version | 1.0.0                                       |
| Pemilik          | Person A — Hasheemi                         |
| Berlaku untuk    | `policy/baseline.json`                      |
| Schema hasil     | `compliance_results.json` (PRD Bagian 10.6) |

## 1. Cara Membaca Dokumen Ini

Setiap rule memiliki:

- **Rule ID** — identitas unik yang tidak boleh berubah tanpa koordinasi.
- **Policy ref** — pernyataan kebijakan di `security_policy.md`.
- **Target fakta** — field pada collector facts JSON yang dibaca checker.
- **Expected** — nilai yang harus dipenuhi.
- **Check type** — operator perbandingan yang dipakai checker.
- **Severity dan weight** — bobot untuk compliance score dan prioritas risiko.
- **Contoh compliant/non-compliant** — konfigurasi nyata untuk pengujian.
- **Verification** — perintah yang dijalankan untuk memverifikasi nilai efektif.

### Operator `check_type`

| `check_type` | Arti                                                                |
| ------------ | ------------------------------------------------------------------- |
| `equals`     | Nilai aktual harus sama dengan `expected`.                          |
| `all_equals` | Semua field pada `targets` harus sama dengan `expected`.            |
| `set_equals` | Himpunan nilai aktual harus sama persis dengan himpunan `expected`. |
| `subset_of`  | Setiap nilai aktual harus ada di dalam himpunan `expected`.         |

## 2. Ringkasan Rule

| Rule ID    | Policy | Judul                                                   | Target Fakta                                                                           | Expected              | Check Type   | Severity | Weight | Remediation    |
| ---------- | ------ | ------------------------------------------------------- | -------------------------------------------------------------------------------------- | --------------------- | ------------ | -------- | ------ | -------------- |
| `SSH-001`  | P-01   | Root SSH login disabled                                 | `sshd.effective.permitrootlogin`                                                       | `"no"`                | `equals`     | critical | 10     | `FIX-SSH-001`  |
| `SSH-002`  | P-02   | Password authentication disabled                        | `sshd.effective.passwordauthentication`, `sshd.effective.kbdinteractiveauthentication` | `"no"` untuk keduanya | `all_equals` | critical | 10     | `FIX-SSH-002`  |
| `SUDO-001` | P-03   | Sudo privileges restricted to registered administrators | `sudo.full_access_users`                                                               | `["admin"]`           | `set_equals` | high     | 7      | `FIX-SUDO-001` |
| `PORT-001` | P-04   | Open TCP ports match allowlist                          | `ports.listening_tcp` (non-loopback)                                                   | `[22]`                | `subset_of`  | high     | 7      | `FIX-PORT-001` |

Total weight = **34**.

## 3. Detail Rule

### 3.1 SSH-001 — Root SSH Login Disabled

| Atribut      | Nilai                            |
| ------------ | -------------------------------- |
| Rule ID      | `SSH-001`                        |
| Policy ref   | P-01                             |
| Severity     | `critical`                       |
| Weight       | 10                               |
| Target fakta | `sshd.effective.permitrootlogin` |
| Expected     | `"no"`                           |
| Check type   | `equals`                         |
| Remediation  | `FIX-SSH-001`                    |

**Tujuan:** memastikan login SSH sebagai `root` tidak dimungkinkan.

**Cara evaluasi:**

1. Collector menjalankan `sshd -T` dan mengambil nilai efektif `permitrootlogin`.
2. Nilai dibandingkan persis dengan `no` (case-insensitive setelah trim).
3. `PASS` hanya jika nilai efektif `no`.
4. Nilai `yes`, `prohibit-password`, `without-password`, atau `forced-commands-only` → `FAIL`.
5. Jika fakta tidak tersedia atau `sshd -T` gagal → `ERROR`.

**Compliant:**

```sshdconfig
PermitRootLogin no
```

**Non-compliant:**

```sshdconfig
PermitRootLogin yes
```

atau:

```sshdconfig
PermitRootLogin prohibit-password
```

**Evidence:** `sshd -T: permitrootlogin <nilai>`.

**Verification:**

```bash
sudo sshd -T | grep -i '^permitrootlogin'
```

**Catatan implementasi:** `sshd -T` sudah memperhitungkan drop-in `/etc/ssh/sshd_config.d/*.conf`.
OpenSSH memakai nilai pertama yang ditemukan, sehingga drop-in kebijakan harus bernama
`00-compliance.conf` agar dibaca sebelum `50-cloud-init.conf`.

---

### 3.2 SSH-002 — Password Authentication Disabled

| Atribut      | Nilai                                                                                     |
| ------------ | ----------------------------------------------------------------------------------------- |
| Rule ID      | `SSH-002`                                                                                 |
| Policy ref   | P-02                                                                                      |
| Severity     | `critical`                                                                                |
| Weight       | 10                                                                                        |
| Target fakta | `sshd.effective.passwordauthentication` dan `sshd.effective.kbdinteractiveauthentication` |
| Expected     | `"no"` untuk keduanya                                                                     |
| Check type   | `all_equals`                                                                              |
| Remediation  | `FIX-SSH-002`                                                                             |

**Tujuan:** memastikan autentikasi SSH hanya memakai kunci publik, bukan password atau
keyboard-interactive.

**Cara evaluasi:**

1. Collector mengambil dua nilai efektif dari `sshd -T`: `passwordauthentication` dan
   `kbdinteractiveauthentication`.
2. Kedua nilai harus `no`.
3. Jika salah satu `yes` → `FAIL` dengan `actual` berupa objek kedua nilai.
4. Jika salah satu fakta tidak tersedia → `ERROR`.

**Compliant:**

```sshdconfig
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
```

**Non-compliant:**

```sshdconfig
PasswordAuthentication yes
```

atau:

```sshdconfig
KbdInteractiveAuthentication yes
```

**Evidence:** `sshd -T: passwordauthentication <nilai>; kbdinteractiveauthentication <nilai>`.

**Verification:**

```bash
sudo sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication)'
```

**Catatan implementasi:** mematikan `PasswordAuthentication` saja tidak cukup bila
PAM/keyboard-interactive masih menerima password.

---

### 3.3 SUDO-001 — Sudo Privileges Restricted to Registered Administrators

| Atribut      | Nilai                                                                           |
| ------------ | ------------------------------------------------------------------------------- |
| Rule ID      | `SUDO-001`                                                                      |
| Policy ref   | P-03                                                                            |
| Severity     | `high`                                                                          |
| Weight       | 7                                                                               |
| Target fakta | `sudo.full_access_users` (dihitung checker dari `sudo.files` dan `sudo.groups`) |
| Expected     | `["admin"]`                                                                     |
| Check type   | `set_equals`                                                                    |
| Remediation  | `FIX-SUDO-001`                                                                  |

**Tujuan:** memastikan hanya akun `admin` yang memiliki sudo penuh.

**Cara evaluasi:**

1. Collector mengirim isi `/etc/sudoers` dan `/etc/sudoers.d/*` (lewati nama yang mengandung `.`
   atau berakhiran `~`) serta keanggotaan grup (`sudo`, `adm`).
2. Checker mem-parse baris non-komentar dan menentukan **full-access user**:
    - `user ... = (ALL...) ALL` (opsional `NOPASSWD:`) → user tersebut full access.
    - `%group ... = (ALL...) ALL` → seluruh anggota grup tersebut full access.
    - Entri dengan command spesifik, misalnya
      `auditor ALL=(root) NOPASSWD: /usr/local/sbin/compliance-collect`, **bukan** full access.
    - User dengan UID 0 (`root`) diabaikan karena tidak memakai sudo.
3. `actual` = daftar user full-access terurut.
4. `PASS` jika himpunan aktual sama persis dengan `["admin"]`; selain itu `FAIL`.
5. Jika data sudo tidak tersedia → `ERROR`.

**Compliant:**

`/etc/sudoers`:

```sudoers
%sudo ALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
```

`/etc/sudoers.d/compliance-auditor`:

```sudoers
auditor ALL=(root) NOPASSWD: /usr/local/sbin/compliance-collect
```

Keanggotaan grup:

```text
sudo: admin
```

**Non-compliant:**

```sudoers
developer ALL=(ALL:ALL) ALL
```

atau grup `sudo` berisi lebih dari `admin`:

```text
sudo: admin, developer
```

**Evidence:** daftar file sudoers yang dipindai dan baris yang menghasilkan keputusan, misalnya
`full-access entries: %sudo ALL=(ALL:ALL) ALL -> members: admin`.

**Verification:**

```bash
getent group sudo
sudo grep -REv '^[[:space:]]*(#|$)' /etc/sudoers /etc/sudoers.d/
```

**Catatan implementasi:** akun bawaan provider/Ubuntu yang masuk grup `sudo` (misalnya `ubuntu`)
harus dikeluarkan agar `SUDO-001` dapat PASS. Razana perlu memastikan kondisi ini saat hardening.

---

### 3.4 PORT-001 — Open TCP Ports Match Allowlist

| Atribut      | Nilai                 |
| ------------ | --------------------- |
| Rule ID      | `PORT-001`            |
| Policy ref   | P-04                  |
| Severity     | `high`                |
| Weight       | 7                     |
| Target fakta | `ports.listening_tcp` |
| Expected     | `[22]`                |
| Check type   | `subset_of`           |
| Remediation  | `FIX-PORT-001`        |

**Tujuan:** memastikan tidak ada layanan TCP yang tidak diizinkan mendengarkan di antarmuka
non-loopback.

**Cara evaluasi:**

1. Collector menjalankan `ss -H -ltnp` dan mengembalikan daftar socket TCP listening (`address`,
   `port`, `process`).
2. Checker memfilter alamat loopback: `127.0.0.0/8` dan `::1`.
3. Alamat wildcard `0.0.0.0` dan `::` dianggap terbuka ke jaringan.
4. `actual` = daftar port unik non-loopback terurut.
5. `PASS` jika `actual ⊆ expected` (`[22]`); port lain → `FAIL`.
6. Jika data port tidak tersedia → `ERROR`.

**Compliant:**

```text
LISTEN 0 4096 0.0.0.0:22    0.0.0.0:*    users:(("sshd",pid=812,fd=3))
LISTEN 0 4096 127.0.0.1:8000 0.0.0.0:*   users:(("gunicorn",pid=1040,fd=5))
LISTEN 0 4096 127.0.0.53:53 0.0.0.0:*    users:(("systemd-resolve",pid=511,fd=13))
```

Hasil: `actual = [22]`, `PASS`.

**Non-compliant:**

```text
LISTEN 0 4096 0.0.0.0:22    0.0.0.0:*    users:(("sshd",pid=812,fd=3))
LISTEN 0 4096 0.0.0.0:8080  0.0.0.0:*    users:(("python3",pid=2201,fd=3))
```

Hasil: `actual = [22, 8080]`, `FAIL`, evidence
`unexpected non-loopback listening TCP: 8080 (0.0.0.0, python3)`.

**Evidence:** daftar port aktual dan detail port yang tidak diizinkan.

**Verification:**

```bash
ss -H -ltn
sudo ss -H -ltnp
```

**Catatan implementasi:** UDP dan port loopback tidak diperiksa pada versi ini.

---

## 4. Penanganan `ERROR`

- Jika collector gagal total (SSH gagal, exit code bukan 0, JSON tidak valid, hash collector tidak
  cocok), seluruh rule berstatus `ERROR`.
- Jika satu langkah collector gagal, rule yang terdampak berstatus `ERROR` dengan `error` berisi
  pesan singkat.
- `ERROR` dihitung sebagai `FAIL` untuk scoring (fail-safe) dan membuat `overall_status` audit
  menjadi `error`.
- Alert `audit_error` dibuat dan ditutup saat audit berikutnya sukses.

## 5. Perhitungan Skor dan Klasifikasi

### 5.1 Formula

```text
weight_total   = Σ weight(rule) untuk semua rule enabled = 34
weight_earned  = Σ weight(rule) untuk rule berstatus PASS
raw_score      = (jumlah PASS / jumlah rule) × 100
weighted_score = (weight_earned / weight_total) × 100, dibulatkan 2 desimal
```

`FAIL` dan `ERROR` tidak memperoleh bobot.

### 5.2 Klasifikasi

| Klasifikasi           | Kondisi                                                                                   |
| --------------------- | ----------------------------------------------------------------------------------------- |
| `compliant`           | `weighted_score ≥ 90` dan tidak ada `FAIL`/`ERROR` dengan severity `critical` atau `high` |
| `partially_compliant` | Tidak memenuhi `compliant` dan `weighted_score ≥ 70`                                      |
| `non_compliant`       | `weighted_score < 70`                                                                     |

### 5.3 Contoh Perhitungan

| Kondisi                      | weight_earned | weighted_score | Klasifikasi           |
| ---------------------------- | ------------- | -------------- | --------------------- |
| Semua PASS                   | 34            | 100,00         | `compliant`           |
| `SSH-001` FAIL               | 24            | 70,59          | `partially_compliant` |
| `SSH-002` FAIL               | 24            | 70,59          | `partially_compliant` |
| `SUDO-001` FAIL              | 27            | 79,41          | `partially_compliant` |
| `PORT-001` FAIL              | 27            | 79,41          | `partially_compliant` |
| `SUDO-001` + `PORT-001` FAIL | 20            | 58,82          | `non_compliant`       |
| `SSH-001` + `SSH-002` FAIL   | 14            | 41,18          | `non_compliant`       |
| Semua ERROR                  | 0             | 0,00           | `non_compliant`       |

## 6. Versioning dan Perubahan Baseline

1. Perubahan aturan, expected value, severity, atau weight wajib menaikkan `policy_version` (semver)
   di `baseline.json`.
2. Perubahan wajib diikuti pembaruan `compliance_rules.md`, `test_cases.json`, `risk_mapping.json`,
   dan `fix_recommendations.json`.
3. Perubahan wajib disetujui Hasheemi, Rafi, dan pemilik modul terdampak.
4. Setelah perubahan baseline yang disengaja, jalankan pipeline dengan `--rebaseline` agar
   `state/last_results.json` diselaraskan dan tidak memicu alert drift massal.
5. Rule ID tidak boleh diubah tanpa migrasi data historis dan koordinasi seluruh tim.

## 7. Matriks Test Case

| Case    | Nama                  | Kondisi                                                                   | Hasil Diharapkan                                                       |
| ------- | --------------------- | ------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `TC-01` | Fully compliant       | Semua nilai sesuai baseline                                               | Semua PASS, `compliant`, score 100                                     |
| `TC-02` | Root login enabled    | `permitrootlogin=yes`                                                     | `SSH-001` FAIL, lainnya PASS, `partially_compliant`, score 70,59       |
| `TC-03` | Password auth enabled | `passwordauthentication=yes`, `kbdinteractiveauthentication=yes`          | `SSH-002` FAIL, lainnya PASS, `partially_compliant`, score 70,59       |
| `TC-04` | Excessive sudo        | `full_access_users=["admin","developer"]`                                 | `SUDO-001` FAIL, lainnya PASS, `partially_compliant`, score 79,41      |
| `TC-05` | Unexpected port       | Listening TCP `22` dan `8080` di `0.0.0.0`                                | `PORT-001` FAIL, lainnya PASS, `partially_compliant`, score 79,41      |
| `TC-06` | Loopback only         | Listening TCP `22` (`0.0.0.0`), `8000` (`127.0.0.1`), `53` (`127.0.0.53`) | Semua PASS, `compliant`, score 100                                     |
| `TC-07` | Collector error       | Fakta gagal dikumpulkan                                                   | Semua ERROR, `non_compliant`, score 0                                  |
| `TC-08` | Two critical failures | `permitrootlogin=yes`, password auth aktif                                | `SSH-001` + `SSH-002` FAIL, lainnya PASS, `non_compliant`, score 41,18 |

## 8. Referensi

- `policy/security_policy.md`
- `policy/baseline.json`
- `policy/test_cases.json`
- PRD Compliance Auditor Bagian 8, 10, dan 11.
