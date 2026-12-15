cat << 'EOF' > /tmp/vuln_audit.sh
#!/usr/bin/env bash
# Universal Linux Server Security & Vulnerability Audit (Read-Only)
# Kompatibel untuk Ubuntu/Debian/RHEL/Rocky/Alpine tanpa mengubah konfigurasi sistem

python3 - << 'PY'
import subprocess, os, re, socket

skor = 0
total_maks = 100
temuan = []

def run(cmd):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return p.returncode, (p.stdout + "\n" + p.stderr).strip()

def check(kategori, nama, bobot, aman, level, detail, remedi):
    global skor
    if aman:
        skor += bobot
        print(f"[PASS] (+{bobot:02d} poin) {nama}")
    else:
        print(f"[VULN] (+00/{bobot:02d}) [{level}] {nama}")
        temuan.append({
            "kategori": kategori,
            "level": level,
            "nama": nama,
            "detail": detail,
            "remedi": remedi
        })

hostname = socket.gethostname()
_, kernel_ver = run("uname -r")
_, os_info = run("grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'\"' -f2")

print("=" * 72)
print(f"   UNIVERSAL SERVER VULNERABILITY & HARDENING AUDIT (0-100)")
print(f"   Host: {hostname} | OS: {os_info or 'Linux'} | Kernel: {kernel_ver}")
print("=" * 72)

# ==============================================================================
# [1] FIREWALL & FILTERING PERIMETER (20 POIN)
# ==============================================================================
print("\n[1] Audit Firewall & Filtering Jaringan (20 Poin)")

rc_nft, out_nft = run("nft list ruleset 2>/dev/null")
rc_ufw, out_ufw = run("ufw status 2>/dev/null")
rc_ipt, out_ipt = run("iptables -S 2>/dev/null")
rc_fwd, out_fwd = run("firewall-cmd --state 2>/dev/null")

fw_aktif = (
    ("table " in out_nft and ("drop" in out_nft or "reject" in out_nft)) or
    ("Status: active" in out_ufw) or
    ("running" in out_fwd) or
    ("-P INPUT DROP" in out_ipt)
)
check("Firewall", "Host Firewall aktif dengan default-deny / rule filtering", 12, fw_aktif, "CRITICAL",
      "Tidak ditemukan aturan firewall aktif (nftables/ufw/firewalld/iptables) yang memblokir trafik masuk.",
      "Aktifkan firewall host (ufw enable / nftables / firewalld) dengan kebijakan default DROP pada chain INPUT.")

_, sysctl_syncookies = run("sysctl -n net.ipv4.tcp_syncookies 2>/dev/null")
_, sysctl_redirects = run("sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null")
_, sysctl_rpfilter = run("sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null")
kernel_net_ok = (sysctl_syncookies.strip() == "1") and (sysctl_redirects.strip() == "0")
check("Firewall", "Proteksi Kernel Network (SYN Cookies & Anti-ICMP Redirect)", 8, kernel_net_ok, "MEDIUM",
      f"tcp_syncookies={sysctl_syncookies}, accept_redirects={sysctl_redirects}, rp_filter={sysctl_rpfilter}.",
      "Set net.ipv4.tcp_syncookies=1 dan net.ipv4.conf.all.accept_redirects=0 di /etc/sysctl.d/99-hardening.conf.")

# ==============================================================================
# [2] HARDENING SSH & KONTROL AKSES PRIVILEGE (25 POIN)
# ==============================================================================
print("\n[2] Audit Konfigurasi SSH & Kontrol Akses Privilege (25 Poin)")

_, sshd_cfg = run("sshd -T 2>/dev/null || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null")
sshd_lower = sshd_cfg.lower()

root_login_ok = ("permitrootlogin no" in sshd_lower) or ("permitrootlogin prohibit-password" in sshd_lower)
check("SSH & Akses", "Root login via SSH dibatasi (no / prohibit-password)", 10, root_login_ok, "HIGH",
      "PermitRootLogin masih mengizinkan login root langsung atau belum dikunci secara eksplisit.",
      "Atur 'PermitRootLogin no' di /etc/ssh/sshd_config lalu reload layanan sshd.")

pass_auth_ok = ("passwordauthentication no" in sshd_lower)
check("SSH & Akses", "Autentikasi SSH berbasis SSH Key (PasswordAuthentication no)", 10, pass_auth_ok, "HIGH",
      "Login SSH berbasis password masih aktif sehingga rentan terhadap brute-force dan credential stuffing.",
      "Gunakan SSH Public Key, lalu set 'PasswordAuthentication no' di /etc/ssh/sshd_config.")

_, nopass_sudo = run("grep -rnE 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v '^#'")
check("SSH & Akses", "Tidak ada konfigurasi sudo tanpa password (NOPASSWD) berisiko", 5, len(nopass_sudo) == 0, "MEDIUM",
      f"Ditemukan aturan NOPASSWD di sudoers: {nopass_sudo[:120]}",
      "Hapus flag NOPASSWD dari /etc/sudoers atau /etc/sudoers.d/ kecuali untuk perintah spesifik yang diaudit.")

# ==============================================================================
# [3] PORT TERBUKA, ENKRIPSI WEB (HTTP/HTTPS), & ISOLASI DATABASE (25 POIN)
# ==============================================================================
print("\n[3] Audit Port Terbuka, Enkripsi Layanan Web, & Eksposur Database (25 Poin)")

_, ss_out = run("ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null")
open_ports = []
for line in ss_out.splitlines():
    m = re.search(r'(0\.0\.0\.0|\*|\[::\]):(\d+)\b', line)
    if m:
        open_ports.append((int(m.group(2)), line.strip()))

port_nums = {p for p, _ in open_ports}

# Cek layanan cleartext berbahaya (Telnet 23, FTP 21, HTTP 80 tanpa HTTPS 443)
cleartext_bad = []
if 23 in port_nums: cleartext_bad.append("Telnet (23)")
if 21 in port_nums: cleartext_bad.append("FTP (21)")
if (80 in port_nums or 8080 in port_nums) and (443 not in port_nums and 8443 not in port_nums):
    cleartext_bad.append("HTTP Cleartext (80/8080) tanpa HTTPS (443)")

check("Layanan & Port", "Tidak ada layanan cleartext terbuka tanpa enkripsi TLS", 10, len(cleartext_bad) == 0, "HIGH",
      f"Layanan tanpa enkripsi terdeteksi listen di semua interface: {', '.join(cleartext_bad)}.",
      "Nonaktifkan Telnet/FTP dan paksa HTTPS (443) dengan redirect/HSTS untuk layanan web.")

# Cek apakah Database (3306 MySQL, 5432 PostgreSQL, 27017 Mongo, 6379 Redis) terekspos ke 0.0.0.0
db_ports = {3306: "MySQL/MariaDB", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis"}
exposed_dbs = [f"{name} ({p})" for p, name in db_ports.items() if p in port_nums]
check("Layanan & Port", "Port Database & Cache terikat ke localhost/internal (bukan 0.0.0.0)", 15, len(exposed_dbs) == 0, "CRITICAL",
      f"Database/Cache terbuka ke seluruh jaringan (0.0.0.0): {', '.join(exposed_dbs)}.",
      "Ubah bind-address ke 127.0.0.1 atau IP private internal, serta blokir akses publik lewat firewall.")

# ==============================================================================
# [4] KEAMANAN DNS RESOLVER & KONTROL EGRESS (10 POIN)
# ==============================================================================
print("\n[4] Audit Konfigurasi DNS & Egress Jaringan (10 Poin)")

_, resolv = run("grep -E '^nameserver' /etc/resolv.conf 2>/dev/null")
_, ip_fwd = run("sysctl -n net.ipv4.ip_forward 2>/dev/null")
# Jika bukan router (ip_forward=0), pastikan tidak ada open DNS resolver (port 53 listen di 0.0.0.0)
open_dns_server = (53 in port_nums) and (ip_fwd.strip() == "0")
check("DNS & Egress", "Server tidak mengekspos Open DNS Resolver (Port 53 publik)", 10, not open_dns_server, "HIGH",
      "Port 53 (DNS) terbuka pada 0.0.0.0 di host non-router; berisiko dipakai untuk DNS Amplification DDoS.",
      "Batasi DNS daemon (systemd-resolved/bind/dnsmasq) hanya pada 127.0.0.53 atau interface internal.")

# ==============================================================================
# [5] LOGGING, INTRUSION PREVENTION, PERMISSION & PATCHING (20 POIN)
# ==============================================================================
print("\n[5] Audit Logging, Intrusion Prevention, File Permission & Patching (20 Poin)")

# Fail2ban / CrowdSec / SSHGuard
rc_f2b, out_f2b = run("systemctl is-active fail2ban crowdsec sshguard 2>/dev/null")
ips_aktif = "active" in out_f2b.splitlines()
check("Monitoring & IPS", "Intrusion Prevention (Fail2ban / CrowdSec / SSHGuard) aktif", 7, ips_aktif, "MEDIUM",
      "Tidak ada daemon pemblokir brute-force otomatis yang aktif di server.",
      "Instal dan aktifkan fail2ban atau crowdsec untuk memblokir IP penyerang secara otomatis.")

# Permission file sensitif (/etc/shadow, /etc/passwd, SSH private keys)
shadow_ok = True
if os.path.exists("/etc/shadow"):
    st = os.stat("/etc/shadow").st_mode & 0o777
    shadow_ok = (st <= 0o640)
_, world_writable = run("find /etc -xdev -type f -perm -0002 2>/dev/null | head -n 5")
perm_ok = shadow_ok and (len(world_writable) == 0)
check("Monitoring & IPS", "Permission file kritikal (/etc/shadow & /etc/*) aman", 6, perm_ok, "HIGH",
      f"Permission /etc/shadow={oct(st) if os.path.exists('/etc/shadow') else 'N/A'}, world-writable={world_writable or 'none'}.",
      "Pastikan chmod 640 /etc/shadow dan hapus izin write publik (chmod o-w) pada file di /etc.")

# Unattended upgrades / Security updates
_, sec_upd = run("apt-get -s upgrade 2>/dev/null | grep -iE 'Inst .*security' | wc -l")
unattended_on = os.path.exists("/etc/apt/apt.conf.d/20auto-upgrades") or os.path.exists("/etc/dnf/automatic.conf")
patch_ok = (sec_upd.strip().isdigit() and int(sec_upd.strip()) == 0) or unattended_on
check("Monitoring & IPS", "Security Patching mutakhir atau Auto-Update aktif", 7, patch_ok, "MEDIUM",
      f"Terdapat {sec_upd.strip() or 'beberapa'} paket security update tertunda / auto-upgrade belum aktif.",
      "Jalankan update keamanan (apt update && apt upgrade) dan aktifkan unattended-upgrades.")

# ==============================================================================
# RINGKASAN SKOR & DAFTAR TEMUAN CELAH
# ==============================================================================
print("\n" + "=" * 72)
print(f"   SKOR KEAMANAN SERVER ({hostname}) : {skor} / {total_maks}")
if skor >= 85:
    status = "BAIK (Hardening dasar terpenuhi)"
elif skor >= 60:
    status = "SEDANG (Ada beberapa celah konfigurasi yang perlu ditutup)"
else:
    status = "RENTAN / HIGH RISK (Segera lakukan hardening prioritas)"
print(f"   STATUS POSTUR KEAMANAN         : {status}")
print("=" * 72)

if temuan:
    print("\nDAFTAR TEMUAN CELAH (VULNERABILITY) & REKOMENDASI PERBAIKAN:")
    urut = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3}
    for i, t in enumerate(sorted(temuan, key=lambda x: urut.get(x["level"], 9)), 1):
        print(f"\n{i}. [{t['level']}] {t['nama']} ({t['kategori']})")
        print(f"   - Temuan    : {t['detail']}")
        print(f"   - Perbaikan : {t['remedi']}")
else:
    print("\nTidak ditemukan celah konfigurasi dasar pada pemeriksaan ini.")
PY
EOF
chmod +x /tmp/vuln_audit.sh && sudo bash /tmp/vuln_audit.sh