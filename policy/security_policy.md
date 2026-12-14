# Security Policy — Compliance Auditor

| Atribut           | Nilai                                                                                                             |
| ----------------- | ----------------------------------------------------------------------------------------------------------------- |
| Policy ID         | KJK-CA-POLICY-001                                                                                                 |
| Versi             | 1.0.0                                                                                                             |
| Tanggal berlaku   | 2026-12-15                                                                                                        |
| Pemilik kebijakan | Person A — Hasheemi                                                                                               |
| Ruang lingkup     | Server Ubuntu 24.04 LTS target audit `vm-kjk-01` (`199.180.128.49`)                                               |
| Dokumen terkait   | `baseline.json`, `compliance_rules.md`, `test_cases.json`                                                         |
| Acuan             | CIS Benchmark Ubuntu Linux 24.04, NIST SP 800-53 (AC-6, IA-5, SC-7), CISA Known Exploited Vulnerabilities Catalog |

## 1. Tujuan

Dokumen ini menetapkan standar keamanan minimum untuk server Ubuntu yang diaudit oleh sistem
Compliance Auditor. Kebijakan ini menjadi acuan untuk:

1. Menilai konfigurasi keamanan server secara otomatis dan konsisten.
2. Menghasilkan status `PASS`, `FAIL`, atau `ERROR` untuk setiap aturan.
3. Menghitung compliance score dan klasifikasi kepatuhan server.
4. Mendeteksi configuration drift dan menghasilkan alert.
5. Memberikan rekomendasi perbaikan berdasarkan prioritas risiko.

## 2. Ruang Lingkup

Kebijakan ini berlaku untuk:

- Server target audit `vm-kjk-01` dengan alamat IP `199.180.128.49`, port SSH `22/tcp`.
- Konfigurasi efektif SSH server (`sshd -T`).
- Konfigurasi sudo dan keanggotaan grup administrator.
- TCP listening socket non-loopback yang aktif pada saat audit.
- Proses audit yang dijalankan melalui SSH oleh akun layanan `auditor`.

Kebijakan ini tidak mencakup:

- Audit UDP port, vulnerability scanning, dan audit paket terpasang.
- Auto-remediation; sistem hanya memberi rekomendasi perbaikan.
- Server dengan sistem operasi selain Ubuntu 24.04 LTS.
- Aplikasi atau data pengguna di luar konfigurasi keamanan server.

## 3. Definisi

| Istilah                 | Definisi                                                                                                           |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Baseline                | Himpunan aturan dan nilai yang diharapkan sebagai acuan kepatuhan (`baseline.json`).                               |
| Rule                    | Satu aturan keamanan dengan ID unik, expected value, severity, dan weight.                                         |
| Effective configuration | Nilai konfigurasi yang benar-benar dipakai layanan, bukan sekadar teks file.                                       |
| PASS                    | Nilai aktual sesuai expected value.                                                                                |
| FAIL                    | Nilai aktual tidak sesuai expected value.                                                                          |
| ERROR                   | Nilai aktual tidak dapat dievaluasi karena kegagalan pengumpulan fakta.                                            |
| Compliance score        | Persentase bobot rule yang PASS terhadap total bobot rule aktif.                                                   |
| Configuration drift     | Perubahan konfigurasi aktual yang menyebabkan status rule berubah atau nilai aktual berbeda dari audit sebelumnya. |
| Administrator terdaftar | Akun bernama yang secara eksplisit diizinkan memiliki sudo penuh. Untuk kebijakan ini: `admin`.                    |
| Akun layanan            | Akun non-administrator yang hanya boleh menjalankan fungsi tertentu, dalam hal ini `auditor` dan `compliance`.     |

## 4. Pernyataan Kebijakan

### 4.1 P-01 — Root SSH Login Dilarang

Login SSH sebagai `root` harus dinonaktifkan. Administrator wajib login menggunakan akun bernama,
lalu melakukan eskalasi hak akses melalui `sudo`.

- Rule terkait: `SSH-001`
- Expected value: `PermitRootLogin no` (nilai efektif `permitrootlogin = no`)
- Severity: `critical`
- Nilai efektif `yes`, `prohibit-password`, `without-password`, atau `forced-commands-only`
  dinyatakan tidak patuh.

### 4.2 P-02 — Autentikasi SSH Hanya Berbasis Kunci Publik

Autentikasi password dan keyboard-interactive harus dinonaktifkan. Pengguna hanya boleh login
menggunakan kunci publik SSH yang terdaftar.

- Rule terkait: `SSH-002`
- Expected value: `PasswordAuthentication no` dan `KbdInteractiveAuthentication no`
- Severity: `critical`
- Mematikan `PasswordAuthentication` saja tidak cukup jika `KbdInteractiveAuthentication` masih
  `yes`.

### 4.3 P-03 — Hak Sudo Terbatas pada Administrator Terdaftar

Hak sudo penuh hanya boleh dimiliki oleh administrator terdaftar, yaitu akun `admin`. Akun lain
tidak boleh memiliki entri sudo yang memberikan akses penuh ke semua perintah.

- Rule terkait: `SUDO-001`
- Expected value: daftar user dengan sudo penuh tepat `["admin"]`
- Severity: `high`
- Akun layanan `auditor` hanya boleh memiliki aturan sudo sempit untuk menjalankan collector:
  `auditor ALL=(root) NOPASSWD: /usr/local/sbin/compliance-collect`.
- Akun `compliance` tidak boleh memiliki hak sudo dan tidak boleh login SSH.
- Akun `root` (UID 0) tidak dihitung sebagai pengguna sudo.

### 4.4 P-04 — Port Jaringan Terbuka Dibatasi

Hanya port TCP yang tercantum dalam daftar izin yang boleh mendengarkan di antarmuka non-loopback.
Port yang hanya mendengarkan di loopback (`127.0.0.0/8`, `::1`) tidak dianggap terbuka ke jaringan.

- Rule terkait: `PORT-001`
- Expected value: `[22]` (SSH)
- Severity: `high`
- Alamat wildcard `0.0.0.0` dan `::` dianggap terbuka ke jaringan.
- Port tambahan seperti `8080` pada `0.0.0.0` dinyatakan tidak patuh.
- Audit UDP berada di luar ruang lingkup versi ini.

### 4.5 P-05 — Perubahan Konfigurasi Wajib Terdeteksi

Setiap penyimpangan konfigurasi harus terdeteksi melalui audit berkala, dicatat sebagai
configuration drift, dan menghasilkan alert.

- Audit dijalankan otomatis minimal setiap jam melalui pipeline Compliance Auditor.
- Perubahan status `PASS → FAIL` harus menghasilkan alert `drift_regression`.
- Perubahan status `FAIL → PASS` harus menutup alert terbuka dan mencatat alert `recovery`.
- Setiap pelanggaran harus memiliki rekomendasi perbaikan yang dapat diverifikasi.

## 5. Pemetaan Kebijakan ke Rule

| Policy | Rule ID    | Judul Rule                                              | Expected Value                                                        | Severity | Weight |
| ------ | ---------- | ------------------------------------------------------- | --------------------------------------------------------------------- | -------- | ------ |
| P-01   | `SSH-001`  | Root SSH login disabled                                 | `permitrootlogin = no`                                                | critical | 10     |
| P-02   | `SSH-002`  | Password authentication disabled                        | `passwordauthentication = no` dan `kbdinteractiveauthentication = no` | critical | 10     |
| P-03   | `SUDO-001` | Sudo privileges restricted to registered administrators | `full_access_users = ["admin"]`                                       | high     | 7      |
| P-04   | `PORT-001` | Open TCP ports match allowlist                          | `listening_tcp_non_loopback ⊆ [22]`                                   | high     | 7      |
| P-05   | Semua rule | Deteksi perubahan konfigurasi                           | Drift terdeteksi dan alert tercatat                                   | —        | —      |

Total weight rule aktif = **34**.

## 6. Peran dan Tanggung Jawab

| Peran                                         | Tanggung Jawab                                                                               |
| --------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Policy Owner (Person A — Hasheemi)            | Menyusun dan memelihara kebijakan, baseline, dan test case.                                  |
| Infrastructure Engineer (Person B — Razana)   | Menerapkan konfigurasi yang patuh, menyediakan akun `admin` dan `auditor`, serta profil uji. |
| Compliance Engine Developer (Person C — Rafi) | Mengevaluasi rule terhadap fakta server dan menghasilkan status PASS/FAIL/ERROR.             |
| Risk Analysis Developer (Person D — Izhar)    | Memetakan rule ke risiko, CVSS, KEV, dan rekomendasi perbaikan.                              |
| Monitoring Developer (Person E — Sultan)      | Menjadwalkan audit, mendeteksi drift, dan menghasilkan alert.                                |
| Dashboard Developer (Person F — Viko)         | Menampilkan hasil audit, skor, alert, dan prioritas perbaikan.                               |
| Administrator Server (`admin`)                | Melakukan perbaikan konfigurasi berdasarkan rekomendasi.                                     |

## 7. Pengecualian

1. Pengecualian hanya diberikan secara tertulis oleh pemilik kebijakan.
2. Setiap pengecualian wajib mencantumkan rule ID, alasan, kompensasi kontrol, masa berlaku, dan
   penanggung jawab.
3. Pengecualian tidak menghapus rule dari baseline. Status rule tetap dihitung `FAIL` sampai
   konfigurasi diperbaiki atau baseline diubah melalui proses versioning.
4. Pengecualian untuk rule `critical` hanya boleh diberikan sementara dengan kompensasi kontrol yang
   disetujui.

## 8. Penanganan Pelanggaran

| Status        | Tindakan                                                                                                             |
| ------------- | -------------------------------------------------------------------------------------------------------------------- |
| `FAIL`        | Alert dibuat, rule masuk daftar prioritas risiko, dan rekomendasi perbaikan ditampilkan di dashboard.                |
| `ERROR`       | Diperlakukan sebagai gagal untuk scoring (fail-safe), alert `audit_error` dibuat, dan audit berikutnya mencoba lagi. |
| `PASS → FAIL` | Alert `drift_regression` dibuat dan perubahan nilai aktual dicatat.                                                  |
| `FAIL → PASS` | Alert terbuka ditutup (`resolved`) dan alert `recovery` dicatat.                                                     |

Perbaikan mengikuti urutan prioritas risiko: `P1` (segera, ≤ 24 jam), `P2` (minggu berjalan), `P3`
(terjadwal), `P4` (rutin).

## 9. Peninjauan Kebijakan

- Kebijakan ditinjau minimal sekali per siklus proyek atau setiap ada perubahan baseline.
- Perubahan aturan, expected value, severity, atau weight wajib menaikkan `policy_version` (semver).
- Perubahan wajib dikoordinasikan dengan Person C (checker), Person D (risk mapping), dan Person E
  (drift).
- Setelah perubahan baseline yang disengaja, pipeline dijalankan dengan `--rebaseline` agar state
  drift diselaraskan.

## 10. Referensi

- CIS Benchmark for Ubuntu Linux 24.04 LTS — SSH Server Configuration, Sudo, Network.
- NIST SP 800-53 Rev. 5 — AC-6 (Least Privilege), IA-5 (Authenticator Management), SC-7 (Boundary
  Protection).
- CISA Known Exploited Vulnerabilities Catalog —
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- OpenSSH `sshd_config(5)` dan `sshd(8)` — urutan pembacaan drop-in dan `sshd -T`.
- PRD Compliance Auditor — Bagian 8 (Kebijakan Keamanan dan Baseline) dan Bagian 11 (Risk Scoring).
