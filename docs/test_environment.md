# Dokumentasi Lingkungan Uji (*Test Environment*) — Compliance Auditor

Dokumen ini menjelaskan cara mengubah VM `vm-kjk-01` (`199.180.128.49`) secara aman antara kondisi **compliant** dan **non-compliant** untuk pengujian integrasi, deteksi *configuration drift*, dan demonstrasi akhir (PRD Bagian 17.5).

---

## 1. Struktur File Uji (`server_config/`)

| Path | Fungsi |
|---|---|
| [`server_config/apply-compliant.sh`](../server_config/apply-compliant.sh) | Mengembalikan VM ke kondisi aman & patuh terhadap semua 4 rule (*idempoten*). |
| [`server_config/apply-noncompliant.sh`](../server_config/apply-noncompliant.sh) | Menerapkan skenario pelanggaran terkontrol untuk uji coba/demo. |
| [`server_config/profiles/compliant/`](../server_config/profiles/compliant) | Template konfigurasi patuh (`00-compliance.conf`, `sudoers.d-compliance-auditor`). |
| [`server_config/profiles/noncompliant/`](../server_config/profiles/noncompliant) | Template pelanggaran per rule (`ssh-001.conf`, `ssh-002.conf`, `sudo-001.sudoers`, `open-8080.service`). |

---

## 2. Matriks Skenario Uji

Profil uji diselaraskan dengan baseline `KJK-CA-POLICY-001` (total bobot = `34`: `SSH-001=10`, `SSH-002=10`, `SUDO-001=7`, `PORT-001=7`):

| Skenario (`--scenario`) | Perubahan yang Diterapkan di VM | Rule `FAIL` | Expected Score | Klasifikasi | Pemetaan Test Case |
|---|---|---|---|---|---|
| *(kondisi normal)* | `apply-compliant.sh` | Tidak ada (4 `PASS`) | `100.00` | `compliant` | `TC-01` / `T-21` |
| `ssh-001` | `PermitRootLogin yes` pada `00-compliance.conf` | `SSH-001` | `70.59` | `partially_compliant` | `TC-02` |
| `ssh-002` | `PasswordAuthentication yes` & `KbdInteractiveAuthentication yes` | `SSH-002` | `70.59` | `partially_compliant` | `TC-03` |
| `sudo-001` | Menambah `/etc/sudoers.d/99-test-developer` (`developer ALL=(ALL:ALL) ALL`) | `SUDO-001` | `79.41` | `partially_compliant` | `TC-04` |
| `port-001` | Menjalankan `open-8080.service` (`python3 -m http.server 8080 --bind 0.0.0.0`) | `PORT-001` | `79.41` | `partially_compliant` | `TC-05` / `T-13` |
| `demo` | Gabungan `ssh-001` + `port-001` (`PermitRootLogin yes` & port `8080`) | `SSH-001`, `PORT-001` | `50.00` | `non_compliant` | Demo PRD 17.5 / `T-22` |

> **Jaminan Anti-Lockout:** Profil `ssh-001.conf` dan `ssh-002.conf` tetap mempertahankan `PubkeyAuthentication yes` dan `AllowUsers admin auditor` sehingga koneksi `admin` dan `auditor` tidak pernah terputus saat pengujian.

---

## 3. Cara Menjalankan Pengujian di VM

Login ke VM sebagai `admin` terlebih dahulu:
```bash
ssh -i ~/.ssh/kjk-admin -o IdentitiesOnly=yes admin@199.180.128.49
```

### 3.1 Mengaktifkan Kondisi Non-Compliant
```bash
# Contoh: memicu PORT-001 FAIL (port 8080 terbuka)
sudo bash /opt/compliance-auditor/server_config/apply-noncompliant.sh --scenario port-001

# Atau skenario demo lengkap (SSH-001 + PORT-001 FAIL)
sudo bash /opt/compliance-auditor/server_config/apply-noncompliant.sh --scenario demo
```

### 3.2 Verifikasi Manual Sebelum Audit
```bash
# Cek output collector sebagai auditor
ssh -T -i ~/.ssh/kjk-auditor -o IdentitiesOnly=yes auditor@199.180.128.49 | jq '{
  sshd: {
    permitrootlogin: .sshd.effective.permitrootlogin,
    passwordauthentication: .sshd.effective.passwordauthentication,
    kbdinteractiveauthentication: .sshd.effective.kbdinteractiveauthentication
  },
  sudo_files: (.sudo.files | keys),
  ports: .ports.listening_tcp
}'
```

### 3.3 Mengembalikan ke Kondisi Compliant (*Rollback* Wajib)
Setiap kali pengujian atau demo selesai, **wajib** kembalikan VM ke kondisi aman:
```bash
sudo bash /opt/compliance-auditor/server_config/apply-compliant.sh
```

Script `apply-compliant.sh` akan otomatis:
1. Memulihkan `/etc/ssh/sshd_config.d/00-compliance.conf` (validasi `sshd -t`, lalu `systemctl reload ssh`).
2. Memulihkan `/etc/sudoers.d/compliance-auditor` (validasi `visudo -cf`).
3. Menghapus `/etc/sudoers.d/99-test-developer` dan mengeluarkan `developer` dari grup `sudo` bila ada.
4. Menghentikan, menonaktifkan, dan menghapus `/etc/systemd/system/open-8080.service`.
5. Menampilkan ringkasan status `sshd -T`, `getent group sudo`, `ss -H -ltn`, dan `ufw status`.

---

## 4. Alur Uji Drift & Recovery (Untuk Person E — Sultan & Demo Tim)

1. Pastikan kondisi awal **compliant** (`apply-compliant.sh`), lalu jalankan audit pertama (`run_audit.py`) -> skor `100.00`, status `compliant`, belum ada alert terbuka.
2. Jalankan `apply-noncompliant.sh --scenario port-001` (atau `demo`).
3. Jalankan audit kedua -> checker mendeteksi `PORT-001` berubah `PASS -> FAIL`, drift detector mencatat `drift_regression`, alert terbuka dibuat, skor turun (`79.41` atau `50.00`), dan rekomendasi `FIX-PORT-001` muncul di dashboard.
4. Jalankan `apply-compliant.sh` untuk memulihkan server.
5. Jalankan audit ketiga -> checker mencatat `FAIL -> PASS`, alert terbuka berubah menjadi `resolved`, alert `recovery` tercatat, dan skor kembali `100.00`.

---

## 5. Catatan Lingkungan Target Aktual

- `ufw` tetap mengizinkan hanya `22/tcp` dari luar selama skenario `port-001` berjalan, sehingga port uji `8080` hanya terdeteksi oleh audit internal (`ss -H -ltnp`) tanpa membuka akses publik melalui firewall.
- Gunakan perintah `chmod +x server_config/apply-compliant.sh server_config/apply-noncompliant.sh` setelah `git clone` di VM Ubuntu agar skrip bisa dipanggil langsung.
