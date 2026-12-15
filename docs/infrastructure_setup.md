# Dokumentasi Setup Infrastruktur — Compliance Auditor

| Atribut | Nilai |
|---|---|
| Proyek | Compliance Auditor — Final Project KJK (Kelompok 3) |
| Modul | Person B — Server Infrastructure Engineer (Razana) |
| Server ID | `vm-kjk-01` |
| Hostname Aktual | `kelompok3-kjk-104749` |
| IP Publik / Port SSH | `199.180.128.49` / `22/tcp` (loopback pipeline `127.0.0.1:22`) |
| Sistem Operasi | Ubuntu 22.04 LTS (`jammy`), kernel `5.15.0-27-generic` |
| Runtime | Python `3.10.12`, OpenSSH `8.9p1 Ubuntu-3ubuntu0.18` |
| Resource | 1 vCPU, 1.9 GiB RAM, 2.0 GiB Swap (`/swapfile`), 39 GiB Disk |

---

## 1. Ringkasan Arsitektur dan Topologi Jaringan

VM CloudRaya `199.180.128.49` berfungsi ganda sebagai **control plane** (menjalankan checker, scoring, monitoring, dan dashboard) sekaligus **target audit** yang diakses melalui **SSH loopback (`auditor@127.0.0.1:22`)**.

![Network Topology](network_topology.png)

### Batas Keamanan (*Trust Boundaries*)

1. **Firewall UFW (Batas Eksternal):** `default deny incoming`, `default allow outgoing`, hanya mengizinkan `22/tcp` (SSH) IPv4 & IPv6.
2. **SSH Hardening (`00-compliance.conf`):** login `root` dimatikan, autentikasi password dan keyboard-interactive dimatikan, hanya user `admin` dan `auditor` yang boleh masuk dengan SSH key.
3. **Pemisahan Akun (*Least Privilege*):** `admin` untuk operasional, `auditor` terkunci pada *forced command* collector, `compliance` non-login untuk membaca JSON dashboard.
4. **Dashboard Terisolasi:** Gunicorn/Flask hanya bind di `127.0.0.1:8000` dan diakses dari laptop melalui SSH tunnel (`ssh -N -L 8000:127.0.0.1:8000 admin@199.180.128.49`).

---

## 2. Daftar Akun, Grup, dan Hak Akses

| User | UID | Grup | Shell | Login SSH | Hak `sudo` | Fungsi |
|---|---|---|---|---|---|---|
| `root` | `0` | `root` | `/bin/bash` | **Ditolak** (`PermitRootLogin no`) | — | Konsol darurat CloudRaya (*break-glass*) saja |
| `admin` | `1000` | `admin`, `sudo` | `/bin/bash` | Ya (key `kjk-admin`) | Penuh (`/etc/sudoers.d/90-admin`) | Administrasi, deployment, perbaikan manual |
| `auditor` | `1001` | `auditor`, `compliance` | `/bin/bash` | Ya (key `kjk-auditor` & `id_ed25519_audit`) + **forced command** | **Sempit**: hanya `/usr/local/sbin/compliance-collect` (`NOPASSWD`) | Menjalankan collector & cron audit |
| `compliance` | `998` | `compliance` | `/usr/sbin/nologin` | **Tidak bisa login** | **Tidak ada** | Menjalankan service dashboard (*read-only* terhadap `data/`) |

> **Catatan `SUDO-001`:** Anggota grup `sudo` hanya `["admin"]` (verified via `getent group sudo`). Password seluruh akun dikunci (`passwd -l`).

---

## 3. Paket Terpasang dan Optimasi Resource

### 3.1 Paket Sistem
Terpasang melalui `apt-get install`: `python3`, `python3-venv`, `python3-pip`, `openssh-server`, `openssh-client`, `sudo`, `ufw`, `iproute2` (`ss`), `cron`, `util-linux` (`flock`), `logrotate`, `git`, `curl`, `ca-certificates`, `jq`, `tar`, `gzip`.

### 3.2 Tuning Memori & Log (Untuk VM 1 vCPU / 2 GB RAM)
- **Swap:** `/swapfile` ukuran `2G` aktif dan terdaftar di `/etc/fstab`.
- **Sysctl (`deployment/sysctl.d/60-compliance.conf` -> `/etc/sysctl.d/60-compliance.conf`):** `vm.swappiness=10` agar Linux memprioritaskan RAM fisik sebelum swap.
- **Journald (`deployment/journald.conf.d/50-compliance.conf` -> `/etc/systemd/journald.conf.d/50-compliance.conf`):** `SystemMaxUse=100M` agar log systemd tidak memenuhi disk.

---

## 4. Konfigurasi SSH, Collector, dan Firewall

### 4.1 SSH Hardening (`/etc/ssh/sshd_config.d/00-compliance.conf`)
Sumber file di repo: [`deployment/sshd_config.d/00-compliance.conf`](../deployment/sshd_config.d/00-compliance.conf)

```sshdconfig
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers admin auditor
```

Awalan `00-` memastikan aturan ini dibaca sebelum drop-in bawaan cloud (`50-cloud-init.conf`).

### 4.2 Collector Read-Only & Integritas SHA-256
- Lokasi di VM: `/usr/local/sbin/compliance-collect` (`root:root`, mode `0755`).
- Sumber di repo: [`deployment/collector/compliance-collect`](../deployment/collector/compliance-collect).
- Hash SHA-256 terpin ([`deployment/collector.sha256`](../deployment/collector.sha256)):
  ```text
  94e7cb804a4381fb43e5cddddc99d7eddff0df60893b9a603cea289b4e68e181
  ```
- Output collector (`errors: []`) mencakup `host`, `sshd.effective` (`sshd -T`), `sshd.version`, `sudo.files` (`/etc/sudoers` & `/etc/sudoers.d/*`), `sudo.groups` (`sudo`, `adm`), dan `ports.listening_tcp` (`ss -H -ltnp` dengan normalisasi alamat IPv6 `[::]` dan suffix interface `%lo`).

### 4.3 Sudo Sempit & Forced Command `auditor`
- `/etc/sudoers.d/compliance-auditor` (`0440`):
  ```sudoers
  auditor ALL=(root) NOPASSWD: /usr/local/sbin/compliance-collect
  ```
- `/home/auditor/.ssh/authorized_keys` (`0600`) menggunakan prefix:
  ```text
  command="sudo -n /usr/local/sbin/compliance-collect",restrict <public_key>
  ```
- Kunci internal pipeline di VM: `/home/auditor/.ssh/id_ed25519_audit` + `/home/auditor/.ssh/known_hosts` (terdaftar host key `127.0.0.1` agar `StrictHostKeyChecking=yes` berjalan otomatis tanpa prompt).

### 4.4 Firewall UFW
```text
Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
22/tcp     ALLOW IN    Anywhere
22/tcp (v6) ALLOW IN   Anywhere (v6)
```

---

## 5. Hasil Verifikasi Aktual di VM (T-03 s.d. T-06)

| ID Uji (PRD) | Skenario | Hasil Aktual Terverifikasi | Status |
|---|---|---|---|
| **T-03** | Login `admin` dengan key, `root` & password ditolak | `admin` sukses login & `sudo whoami` -> `root`; `root@199.180.128.49` -> `Permission denied (publickey)` | **LULUS** |
| **T-04** | `ssh -T auditor@199.180.128.49` tanpa argumen | Langsung mencetak JSON fakta collector lalu koneksi ditutup (tanpa shell interaktif) | **LULUS** |
| **T-05** | `sudo -u auditor sudo -n -l` | Hanya mengizinkan `(root) NOPASSWD: /usr/local/sbin/compliance-collect` | **LULUS** |
| **T-06** | Collector + konfigurasi compliant VM | `permitrootlogin=no`, `passwordauthentication=no`, `kbdinteractiveauthentication=no`, `sudo=[admin]`, listening non-loopback `[22]`, `errors=[]`, UFW `active` | **LULUS** |

---

## 6. Prosedur Darurat (*Break-Glass*) dan Keamanan Kunci

1. **Terkunci dari SSH (*Lockout*):** Gunakan konsol web / VNC di panel CloudRaya untuk login lokal sebagai `root` dan memeriksa `/etc/ssh/sshd_config.d/00-compliance.conf` atau status `ufw`.
2. **Penanganan Private Key:**
   - File `ssh-key-fp-kjk-kelompok-3`, `kjk-admin`, dan `kjk-auditor` **tidak boleh** berada di folder repositori Git.
   - Simpan hanya di `~/.ssh/` masing-masing operator yang berwenang (`chmod 400` di Linux/WSL atau `icacls` read-only di Windows).
   - Pola `ssh-key-*`, `*.pem`, `*.key` diblokir oleh [`.gitignore`](../.gitignore).

---

## 7. Handoff ke Tim

- **Ke Rafi (Person C — Compliance Checker):**
  - Gunakan [`server_inventory.json`](../server_inventory.json) (`server_id: vm-kjk-01`, `ssh_host: 127.0.0.1`, `audit_user: auditor`, `audit_key_path: /home/auditor/.ssh/id_ed25519_audit`).
  - Cocokkan hash collector terhadap [`deployment/collector.sha256`](../deployment/collector.sha256) (`94e7cb804a4381fb43e5cddddc99d7eddff0df60893b9a603cea289b4e68e181`).
  - Catatan penting: OS VM adalah **Ubuntu 22.04 LTS** dengan **Python 3.10.12** (pastikan kode checker tidak memakai fitur eksklusif Python 3.12).
- **Ke Viko (Person F — Dashboard & Integration):**
  - User service dashboard `compliance` dan grup `compliance` sudah siap.
  - Pastikan folder `data/` dan `logs/` di `/opt/compliance-auditor/` dimiliki `auditor:compliance` mode `2750` (file `0640`), serta Gunicorn bind di `127.0.0.1:8000` (akses via `ssh -N -L 8000:127.0.0.1:8000 admin@199.180.128.49`).
