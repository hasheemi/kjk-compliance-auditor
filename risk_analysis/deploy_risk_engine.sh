mkdir -p ~/risk-analysis-engine && cd ~/risk-analysis-engine

# ==============================================================================
# FILE 1: risk_mapping.json (Mapping Rule -> Risiko -> CVSS -> CISA KEV)
# ==============================================================================
cat << 'EOF' > risk_mapping.json
{
  "metadata": {
    "schema_version": "1.0.0",
    "framework": "CIS Linux Benchmark & NIST SP 800-53",
    "kev_catalog_reference": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
  },
  "rules": {
    "FW-001": {
      "title": "Host Firewall Aktif dengan Kebijakan Default-Deny",
      "category": "Network Perimeter",
      "risk_description": "Tanpa host firewall aktif, seluruh layanan internal dan port manajemen terekspos langsung ke jaringan eksternal maupun lateral movement.",
      "cvss": {
        "version": "3.1",
        "base_score": 8.6,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"
      },
      "cisa_kev": {
        "is_kev_related": false,
        "cve_ids": [],
        "exploit_status": "Configuration Weakness (CWE-284: Improper Access Control)"
      }
    },
    "FW-002": {
      "title": "Hardening Parameter Kernel Network (SYN Cookies & Anti-ICMP Redirect)",
      "category": "Kernel & Network Stack",
      "risk_description": "Rentan terhadap serangan SYN Flood DoS dan manipulasi tabel routing melalui paket ICMP Redirect.",
      "cvss": {
        "version": "3.1",
        "base_score": 5.3,
        "severity": "MEDIUM",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"
      },
      "cisa_kev": {
        "is_kev_related": false,
        "cve_ids": [],
        "exploit_status": "Configuration Weakness (CWE-400)"
      }
    },
    "SSH-001": {
      "title": "Pembatasan Root Login via SSH (PermitRootLogin no)",
      "category": "Identity & Access Management",
      "risk_description": "Mengizinkan login langsung sebagai root mempermudah serangan brute-force pada akun dengan hak akses tertinggi tanpa jejak akuntabilitas user.",
      "cvss": {
        "version": "3.1",
        "base_score": 8.1,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
      },
      "cisa_kev": {
        "is_kev_related": true,
        "cve_ids": ["CVE-2024-6387", "CVE-2023-38408"],
        "exploit_status": "Actively Exploited in Wild (OpenSSH Remote Pre-Auth / Forwarding)"
      }
    },
    "SSH-002": {
      "title": "Autentikasi SSH Berbasis Public Key (PasswordAuthentication no)",
      "category": "Identity & Access Management",
      "risk_description": "Autentikasi berbasis kata sandi rentan terhadap serangan credential stuffing dan automated SSH brute-force.",
      "cvss": {
        "version": "3.1",
        "base_score": 7.5,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
      },
      "cisa_kev": {
        "is_kev_related": false,
        "cve_ids": [],
        "exploit_status": "Configuration Weakness (CWE-307: Improper Restriction of Excessive Auth Attempts)"
      }
    },
    "IAM-001": {
      "title": "Pembatasan Hak Akses Sudo Tanpa Password (NOPASSWD)",
      "category": "Privilege Escalation",
      "risk_description": "Akun kompromi dengan izin NOPASSWD dapat langsung melakukan eskalasi hak akses ke root tanpa verifikasi kredensial.",
      "cvss": {
        "version": "3.1",
        "base_score": 7.8,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
      },
      "cisa_kev": {
        "is_kev_related": true,
        "cve_ids": ["CVE-2021-3156", "CVE-2023-22809"],
        "exploit_status": "Sudo Privilege Escalation Vector in CISA KEV"
      }
    },
    "SVC-001": {
      "title": "Enkripsi Layanan Web & Penutupan Protokol Cleartext (Telnet/FTP/HTTP-Only)",
      "category": "Data-in-Transit Security",
      "risk_description": "Kredensial dan data sesi ditransmisikan dalam bentuk plain-text sehingga rentan disadap (MITM / Packet Sniffing).",
      "cvss": {
        "version": "3.1",
        "base_score": 7.4,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
      },
      "cisa_kev": {
        "is_kev_related": false,
        "cve_ids": [],
        "exploit_status": "Configuration Weakness (CWE-319: Cleartext Transmission of Sensitive Information)"
      }
    },
    "DB-001": {
      "title": "Isolasi Port Database & Cache (Bind ke Localhost / Internal)",
      "category": "Data Security & Segmentation",
      "risk_description": "Port database (3306/5432/27017/6379) yang listen di 0.0.0.0 membuka akses langsung terhadap pencurian basis data dan eksekusi perintah jarak jauh.",
      "cvss": {
        "version": "3.1",
        "base_score": 9.8,
        "severity": "CRITICAL",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
      },
      "cisa_kev": {
        "is_kev_related": true,
        "cve_ids": ["CVE-2022-0543", "CVE-2020-14750"],
        "exploit_status": "Critical Unauthenticated RCE / Data Breach Vector in CISA KEV"
      }
    },
    "DNS-001": {
      "title": "Pencegahan Open DNS Resolver pada Host Non-Router",
      "category": "Network Abuse & DDoS Prevention",
      "risk_description": "Layanan DNS pada port 53 yang terbuka ke publik dapat disalahgunakan sebagai reflektor serangan DNS Amplification DDoS.",
      "cvss": {
        "version": "3.1",
        "base_score": 7.5,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
      },
      "cisa_kev": {
        "is_kev_related": false,
        "cve_ids": [],
        "exploit_status": "Configuration Weakness (CWE-406: Insufficient Control of Network Message Volume)"
      }
    },
    "MON-001": {
      "title": "Intrusion Prevention System (Fail2ban / CrowdSec / SSHGuard) Aktif",
      "category": "Detection & Response",
      "risk_description": "Tidak ada mekanisme pemblokiran otomatis terhadap IP sumber yang melakukan pemindaian port maupun brute-force berulang.",
      "cvss": {
        "version": "3.1",
        "base_score": 5.3,
        "severity": "MEDIUM",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
      },
      "cisa_kev": {
        "is_kev_related": false,
        "cve_ids": [],
        "exploit_status": "Monitoring Gap (CWE-778: Insufficient Logging & Response)"
      }
    },
    "FS-001": {
      "title": "Integritas Permission File Kritikal (/etc/shadow & World-Writable Files)",
      "category": "Filesystem Hardening",
      "risk_description": "Permission /etc/shadow yang terlalu longgar atau file world-writable di /etc memungkinkan pengguna lokal membaca hash password atau menyisipkan konfigurasi berbahaya.",
      "cvss": {
        "version": "3.1",
        "base_score": 7.8,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
      },
      "cisa_kev": {
        "is_kev_related": false,
        "cve_ids": [],
        "exploit_status": "Configuration Weakness (CWE-732: Incorrect Permission Assignment)"
      }
    },
    "PATCH-001": {
      "title": "Keterkinian Security Patching & Pembaruan Keamanan OS",
      "category": "Vulnerability Management",
      "risk_description": "Paket sistem operasi dan library inti yang tertinggal pembaruan keamanannya mengandung kerentanan publik yang siap dieksploitasi.",
      "cvss": {
        "version": "3.1",
        "base_score": 8.8,
        "severity": "HIGH",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
      },
      "cisa_kev": {
        "is_kev_related": true,
        "cve_ids": ["CVE-2024-3094", "CVE-2023-4911", "CVE-2021-4034"],
        "exploit_status": "Linux Core Library / Kernel Privilege Escalation in CISA KEV"
      }
    }
  }
}
EOF

# ==============================================================================
# FILE 2: fix_recommendations.json (Rekomendasi Perbaikan Tiap Pelanggaran)
# ==============================================================================
cat << 'EOF' > fix_recommendations.json
{
  "FW-001": {
    "remediation_title": "Aktifkan Host Firewall dengan Kebijakan Default-Deny",
    "estimated_effort": "15 Menit",
    "downtime_risk": "LOW (Pastikan port SSH diizinkan sebelum mengaktifkan)",
    "steps": [
      "Izinkan port manajemen SSH terlebih dahulu: sudo ufw allow 22/tcp",
      "Tetapkan kebijakan default: sudo ufw default deny incoming && sudo ufw default allow outgoing",
      "Aktifkan firewall: sudo ufw --force enable",
      "Verifikasi aturan aktif: sudo ufw status verbose"
    ]
  },
  "FW-002": {
    "remediation_title": "Terapkan Parameter Hardening Kernel Network (sysctl)",
    "estimated_effort": "10 Menit",
    "downtime_risk": "NONE",
    "steps": [
      "Buat file konfigurasi sysctl: echo -e 'net.ipv4.tcp_syncookies = 1\\nnet.ipv4.conf.all.accept_redirects = 0\\nnet.ipv4.conf.all.rp_filter = 1' | sudo tee /etc/sysctl.d/99-net-hardening.conf",
      "Muat ulang konfigurasi kernel: sudo sysctl --system"
    ]
  },
  "SSH-001": {
    "remediation_title": "Nonaktifkan Login Root Langsung via SSH",
    "estimated_effort": "5 Menit",
    "downtime_risk": "LOW (Pastikan tersedia akun non-root dengan hak sudo)",
    "steps": [
      "Pastikan akun administrator biasa sudah memiliki akses sudo.",
      "Ubah konfigurasi sshd: sudo sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config",
      "Validasi sintaks dan reload layanan: sudo sshd -t && sudo systemctl reload sshd"
    ]
  },
  "SSH-002": {
    "remediation_title": "Migrasi ke Autentikasi SSH Key & Matikan Password Login",
    "estimated_effort": "15 Menit",
    "downtime_risk": "MEDIUM (Kunci akses jika SSH key belum terpasang)",
    "steps": [
      "Salin public key klien ke ~/.ssh/authorized_keys di server dan uji login berbasis key.",
      "Nonaktifkan autentikasi password: sudo sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config",
      "Validasi sintaks dan reload layanan: sudo sshd -t && sudo systemctl reload sshd"
    ]
  },
  "IAM-001": {
    "remediation_title": "Hapus Konfigurasi Sudo NOPASSWD yang Tidak Terbatas",
    "estimated_effort": "15 Menit",
    "downtime_risk": "LOW (Periksa dampak pada skrip otomasi/CI-CD sebelum mengubah)",
    "steps": [
      "Identifikasi baris NOPASSWD: sudo grep -rn 'NOPASSWD' /etc/sudoers /etc/sudoers.d/",
      "Edit menggunakan visudo (sudo visudo -f /etc/sudoers.d/<nama_file>) dan ganti NOPASSWD: ALL menjadi perintah spesifik yang dibutuhkan saja."
    ]
  },
  "SVC-001": {
    "remediation_title": "Matikan Protokol Cleartext & Paksa HTTPS (TLS 1.2/1.3)",
    "estimated_effort": "30 Menit",
    "downtime_risk": "LOW",
    "steps": [
      "Hentikan layanan Telnet/FTP jika terpasang: sudo systemctl disable --now telnet.socket vsftpd 2>/dev/null || true",
      "Pasang sertifikat TLS (Let's Encrypt / Internal CA) pada reverse proxy (Nginx/Apache) di port 443.",
      "Atur redirect permanen (301) dari HTTP port 80 ke HTTPS port 443 serta aktifkan header HSTS."
    ]
  },
  "DB-001": {
    "remediation_title": "Ikat Layanan Database ke Localhost / Interface Internal",
    "estimated_effort": "20 Menit",
    "downtime_risk": "MEDIUM (Memerlukan restart layanan database)",
    "steps": [
      "MySQL/MariaDB: Atur 'bind-address = 127.0.0.1' (atau IP interface internal) di /etc/mysql/mysql.conf.d/mysqld.cnf.",
      "PostgreSQL: Atur \"listen_addresses = 'localhost'\" di postgresql.conf dan batasi subnet pada pg_hba.conf.",
      "Redis: Atur 'bind 127.0.0.1 -::1' dan 'protected-mode yes' di /etc/redis/redis.conf.",
      "Restart layanan database dan verifikasi ulang menggunakan perintah: ss -tulnp"
    ]
  },
  "DNS-001": {
    "remediation_title": "Tutup Eksposur Open DNS Resolver pada Antarmuka Publik",
    "estimated_effort": "15 Menit",
    "downtime_risk": "LOW",
    "steps": [
      "Periksa proses yang mendengarkan port 53: sudo ss -tulnp | grep ':53 '",
      "Jika menggunakan systemd-resolved, pastikan DNSStubListener hanya mengikat 127.0.0.53.",
      "Blokir akses masuk UDP/TCP port 53 dari interface publik melalui firewall host."
    ]
  },
  "MON-001": {
    "remediation_title": "Instal dan Aktifkan Intrusion Prevention (Fail2ban)",
    "estimated_effort": "15 Menit",
    "downtime_risk": "NONE",
    "steps": [
      "Instal paket fail2ban: sudo apt-get update && sudo apt-get install -y fail2ban",
      "Aktifkan jail bawaan untuk SSH: sudo cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local",
      "Jalankan layanan: sudo systemctl enable --now fail2ban && sudo fail2ban-client status sshd"
    ]
  },
  "FS-001": {
    "remediation_title": "Perketat Permission File Sistem Kritikal",
    "estimated_effort": "10 Menit",
    "downtime_risk": "NONE",
    "steps": [
      "Perbaiki permission /etc/shadow: sudo chown root:shadow /etc/shadow && sudo chmod 640 /etc/shadow",
      "Cari dan hapus izin world-writable di direktori /etc: sudo find /etc -xdev -type f -perm -0002 -exec chmod o-w {} +"
    ]
  },
  "PATCH-001": {
    "remediation_title": "Terapkan Security Updates & Aktifkan Unattended Upgrades",
    "estimated_effort": "20 Menit",
    "downtime_risk": "LOW (Mungkin memerlukan reboot jika ada pembaruan kernel)",
    "steps": [
      "Perbarui repositori dan instal patch keamanan: sudo apt-get update && sudo apt-get upgrade -y",
      "Aktifkan pembaruan keamanan otomatis: sudo apt-get install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"
    ]
  }
}
EOF

# ==============================================================================
# FILE 3: scoring_engine.py (Audit Host & Perhitungan Compliance Score)
# ==============================================================================
cat << 'EOF' > scoring_engine.py
#!/usr/bin/env python3
"""
scoring_engine.py
Mesin audit kepatuhan keamanan server Linux (read-only) untuk menghitung:
- Jumlah rule PASS & FAIL
- Persentase kepatuhan (0.0% - 100.0%)
- Klasifikasi status: compliant / partially compliant / non-compliant
"""

import json
import os
import re
import socket
import subprocess
from datetime import datetime, timezone


def run_cmd(cmd: str):
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return proc.returncode, (proc.stdout + "\n" + proc.stderr).strip()


def evaluate_server_rules():
    """Mengevaluasi 11 kontrol keamanan dasar server secara non-destruktif."""
    results = []

    # 1. FW-001: Host Firewall Aktif
    _, out_nft = run_cmd("nft list ruleset 2>/dev/null")
    _, out_ufw = run_cmd("ufw status 2>/dev/null")
    _, out_ipt = run_cmd("iptables -S 2>/dev/null")
    _, out_fwd = run_cmd("firewall-cmd --state 2>/dev/null")
    fw_ok = (
        ("table " in out_nft and ("drop" in out_nft or "reject" in out_nft))
        or ("Status: active" in out_ufw)
        or ("running" in out_fwd)
        or ("-P INPUT DROP" in out_ipt)
    )
    results.append({
        "rule_id": "FW-001",
        "status": "PASS" if fw_ok else "FAIL",
        "evidence": "Host firewall aktif dengan aturan filtering." if fw_ok else "Tidak ada firewall aktif dengan default-deny."
    })

    # 2. FW-002: Kernel Network Hardening
    _, syncookies = run_cmd("sysctl -n net.ipv4.tcp_syncookies 2>/dev/null")
    _, redirects = run_cmd("sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null")
    kernel_ok = (syncookies.strip() == "1") and (redirects.strip() == "0")
    results.append({
        "rule_id": "FW-002",
        "status": "PASS" if kernel_ok else "FAIL",
        "evidence": f"tcp_syncookies={syncookies.strip() or 'N/A'}, accept_redirects={redirects.strip() or 'N/A'}"
    })

    # Pembacaan konfigurasi SSH
    _, sshd_cfg = run_cmd("sshd -T 2>/dev/null || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null")
    sshd_lower = sshd_cfg.lower()

    # 3. SSH-001: PermitRootLogin
    root_ok = ("permitrootlogin no" in sshd_lower) or ("permitrootlogin prohibit-password" in sshd_lower)
    results.append({
        "rule_id": "SSH-001",
        "status": "PASS" if root_ok else "FAIL",
        "evidence": "PermitRootLogin dibatasi (no/prohibit-password)." if root_ok else "PermitRootLogin masih terbuka atau belum dikonfigurasi."
    })

    # 4. SSH-002: PasswordAuthentication
    pass_ok = ("passwordauthentication no" in sshd_lower)
    results.append({
        "rule_id": "SSH-002",
        "status": "PASS" if pass_ok else "FAIL",
        "evidence": "PasswordAuthentication dinonaktifkan (SSH Key-only)." if pass_ok else "PasswordAuthentication masih aktif."
    })

    # 5. IAM-001: Sudo NOPASSWD
    _, nopass = run_cmd("grep -rnE 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v '^#'")
    sudo_ok = (len(nopass) == 0)
    results.append({
        "rule_id": "IAM-001",
        "status": "PASS" if sudo_ok else "FAIL",
        "evidence": "Tidak ditemukan aturan NOPASSWD pada sudoers." if sudo_ok else f"Ditemukan entri NOPASSWD: {nopass.splitlines()[0][:100]}"
    })

    # Pembacaan port terbuka
    _, ss_out = run_cmd("ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null")
    open_ports = set()
    for line in ss_out.splitlines():
        m = re.search(r'(0\.0\.0\.0|\*|\[::\]):(\d+)\b', line)
        if m:
            open_ports.add(int(m.group(2)))

    # 6. SVC-001: Layanan Cleartext
    cleartext_found = []
    if 23 in open_ports:
        cleartext_found.append("Telnet(23)")
    if 21 in open_ports:
        cleartext_found.append("FTP(21)")
    if (80 in open_ports or 8080 in open_ports) and (443 not in open_ports and 8443 not in open_ports):
        cleartext_found.append("HTTP-Only(80/8080)")
    svc_ok = (len(cleartext_found) == 0)
    results.append({
        "rule_id": "SVC-001",
        "status": "PASS" if svc_ok else "FAIL",
        "evidence": "Tidak ada layanan cleartext tanpa TLS." if svc_ok else f"Layanan cleartext terbuka: {', '.join(cleartext_found)}"
    })

    # 7. DB-001: Isolasi Port Database
    db_map = {3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis"}
    exposed_dbs = [f"{name}:{port}" for port, name in db_map.items() if port in open_ports]
    db_ok = (len(exposed_dbs) == 0)
    results.append({
        "rule_id": "DB-001",
        "status": "PASS" if db_ok else "FAIL",
        "evidence": "Tidak ada database yang listen di 0.0.0.0." if db_ok else f"Database terekspos ke 0.0.0.0: {', '.join(exposed_dbs)}"
    })

    # 8. DNS-001: Open DNS Resolver
    _, ip_fwd = run_cmd("sysctl -n net.ipv4.ip_forward 2>/dev/null")
    open_dns = (53 in open_ports) and (ip_fwd.strip() == "0")
    results.append({
        "rule_id": "DNS-001",
        "status": "PASS" if not open_dns else "FAIL",
        "evidence": "Port 53 tidak terbuka ke publik." if not open_dns else "Port 53 terbuka pada 0.0.0.0 di host non-router."
    })

    # 9. MON-001: Intrusion Prevention System
    _, ips_out = run_cmd("systemctl is-active fail2ban crowdsec sshguard 2>/dev/null")
    ips_ok = ("active" in ips_out.splitlines())
    results.append({
        "rule_id": "MON-001",
        "status": "PASS" if ips_ok else "FAIL",
        "evidence": "Layanan IPS (Fail2ban/CrowdSec/SSHGuard) aktif." if ips_ok else "Tidak ada daemon IPS yang aktif."
    })

    # 10. FS-001: Permission File Kritikal
    shadow_ok = True
    shadow_mode = "N/A"
    if os.path.exists("/etc/shadow"):
        mode = os.stat("/etc/shadow").st_mode & 0o777
        shadow_mode = oct(mode)
        shadow_ok = (mode <= 0o640)
    _, ww_etc = run_cmd("find /etc -xdev -type f -perm -0002 2>/dev/null | head -n 3")
    fs_ok = shadow_ok and (len(ww_etc) == 0)
    results.append({
        "rule_id": "FS-001",
        "status": "PASS" if fs_ok else "FAIL",
        "evidence": f"/etc/shadow={shadow_mode}, world_writable_etc={'none' if not ww_etc else ww_etc}"
    })

    # 11. PATCH-001: Security Patching
    _, sec_cnt = run_cmd("apt-get -s upgrade 2>/dev/null | grep -iE 'Inst .*security' | wc -l")
    auto_upd = os.path.exists("/etc/apt/apt.conf.d/20auto-upgrades") or os.path.exists("/etc/dnf/automatic.conf")
    pending = int(sec_cnt.strip()) if sec_cnt.strip().isdigit() else 0
    patch_ok = (pending == 0) or auto_upd
    results.append({
        "rule_id": "PATCH-001",
        "status": "PASS" if patch_ok else "FAIL",
        "evidence": f"Pending security updates={pending}, auto_upgrade={'enabled' if auto_upd else 'disabled'}"
    })

    return results


def classify_compliance(percentage: float) -> str:
    """
    Klasifikasi tingkat kepatuhan server:
    - >= 85.0%  : compliant
    - 50.0-84.9%: partially compliant
    - < 50.0%   : non-compliant
    """
    if percentage >= 85.0:
        return "compliant"
    elif percentage >= 50.0:
        return "partially compliant"
    return "non-compliant"


def compute_compliance_score(rule_results: list) -> dict:
    total_rules = len(rule_results)
    pass_count = sum(1 for r in rule_results if r["status"] == "PASS")
    fail_count = total_rules - pass_count
    compliance_pct = round((pass_count / total_rules) * 100.0, 2) if total_rules > 0 else 0.0
    classification = classify_compliance(compliance_pct)

    _, kernel_ver = run_cmd("uname -r")
    _, os_name = run_cmd("grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'\"' -f2")

    return {
        "server_info": {
            "hostname": socket.gethostname(),
            "os": os_name or "Linux",
            "kernel": kernel_ver,
            "scan_timestamp_utc": datetime.now(timezone.utc).isoformat()
        },
        "compliance_summary": {
            "total_rules": total_rules,
            "pass_count": pass_count,
            "fail_count": fail_count,
            "compliance_percentage": compliance_pct,
            "classification": classification
        },
        "rule_evaluations": rule_results
    }


def main():
    results = evaluate_server_rules()
    report = compute_compliance_score(results)

    output_file = "compliance_score_report.json"
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    summary = report["compliance_summary"]
    print("=" * 64)
    print(f"COMPLIANCE SCORING REPORT - {report['server_info']['hostname']}")
    print("=" * 64)
    print(f"Total Rules           : {summary['total_rules']}")
    print(f"PASS                  : {summary['pass_count']}")
    print(f"FAIL                  : {summary['fail_count']}")
    print(f"Compliance Percentage : {summary['compliance_percentage']}%")
    print(f"Classification        : {summary['classification'].upper()}")
    print(f"Output Saved          : {output_file}")
    print("=" * 64)


if __name__ == "__main__":
    main()
EOF

# ==============================================================================
# FILE 4: risk_prioritization.py (CVSS + CISA KEV + Priority Matrix)
# ==============================================================================
cat << 'EOF' > risk_prioritization.py
#!/usr/bin/env python3
"""
risk_prioritization.py
Mengidentifikasi pelanggaran (FAIL) dari compliance_score_report.json,
memetakannya ke CVSS v3.1 & CISA KEV Catalog, menghitung Priority Risk Score,
serta menghasilkan daftar prioritas perbaikan beserta rekomendasinya.
"""

import json
import os
from datetime import datetime, timezone


def load_json(path: str) -> dict:
    if not os.path.exists(path):
        raise FileNotFoundError(f"File tidak ditemukan: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def calculate_priority_score(cvss_base: float, is_kev: bool) -> tuple:
    """
    Formula Risk Prioritization Score (Skala 0.0 - 15.0):
    - Base CVSS v3.1 (0.0 - 10.0)
    - CISA KEV Multiplier/Boost: +3.5 poin jika terkait kerentanan yang dieksploitasi aktif di CISA KEV
    Tingkat Prioritas:
    - P1 (IMMEDIATE - < 24 Jam)  : KEV=True & CVSS >= 7.0, atau Priority Score >= 10.5
    - P2 (HIGH - < 72 Jam)       : Priority Score 8.0 - 10.4
    - P3 (MEDIUM - < 7 Hari)     : Priority Score 5.0 - 7.9
    - P4 (LOW - < 30 Hari)       : Priority Score < 5.0
    """
    kev_boost = 3.5 if is_kev else 0.0
    priority_score = round(min(15.0, cvss_base + kev_boost), 2)

    if (is_kev and cvss_base >= 7.0) or priority_score >= 10.5:
        tier = "P1 - CRITICAL / IMMEDIATE (SLA < 24 Jam)"
        rank = 1
    elif priority_score >= 8.0:
        tier = "P2 - HIGH (SLA < 72 Jam)"
        rank = 2
    elif priority_score >= 5.0:
        tier = "P3 - MEDIUM (SLA < 7 Hari)"
        rank = 3
    else:
        tier = "P4 - LOW (SLA < 30 Hari)"
        rank = 4

    return priority_score, tier, rank


def generate_prioritized_report(
    score_report_path: str = "compliance_score_report.json",
    risk_map_path: str = "risk_mapping.json",
    fix_rec_path: str = "fix_recommendations.json",
    output_path: str = "risk_prioritization_report.json"
):
    score_data = load_json(score_report_path)
    risk_map = load_json(risk_map_path)["rules"]
    fix_recs = load_json(fix_rec_path)

    failed_rules = [r for r in score_data["rule_evaluations"] if r["status"] == "FAIL"]
    prioritized_items = []

    for item in failed_rules:
        rule_id = item["rule_id"]
        rm = risk_map.get(rule_id, {})
        fix = fix_recs.get(rule_id, {})

        cvss_info = rm.get("cvss", {"base_score": 5.0, "severity": "MEDIUM", "vector": "N/A"})
        kev_info = rm.get("cisa_kev", {"is_kev_related": False, "cve_ids": [], "exploit_status": "N/A"})

        cvss_score = float(cvss_info["base_score"])
        is_kev = bool(kev_info["is_kev_related"])
        p_score, p_tier, p_rank = calculate_priority_score(cvss_score, is_kev)

        prioritized_items.append({
            "priority_rank_group": p_rank,
            "priority_tier": p_tier,
            "priority_risk_score": p_score,
            "rule_id": rule_id,
            "title": rm.get("title", rule_id),
            "category": rm.get("category", "General"),
            "evidence": item["evidence"],
            "risk_description": rm.get("risk_description", ""),
            "cvss": cvss_info,
            "cisa_kev": kev_info,
            "remediation": fix
        })

    # Urutkan dari prioritas tertinggi (P1 -> P4), lalu skor risiko tertinggi, lalu CVSS tertinggi
    prioritized_items.sort(
        key=lambda x: (x["priority_rank_group"], -x["priority_risk_score"], -x["cvss"]["base_score"])
    )

    for idx, entry in enumerate(prioritized_items, 1):
        entry["remediation_order"] = idx

    kev_flagged_count = sum(1 for x in prioritized_items if x["cisa_kev"]["is_kev_related"])
    p1_count = sum(1 for x in prioritized_items if x["priority_rank_group"] == 1)
    p2_count = sum(1 for x in prioritized_items if x["priority_rank_group"] == 2)

    final_output = {
        "report_metadata": {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "hostname": score_data["server_info"]["hostname"],
            "compliance_percentage": score_data["compliance_summary"]["compliance_percentage"],
            "compliance_classification": score_data["compliance_summary"]["classification"]
        },
        "risk_summary": {
            "total_violations": len(prioritized_items),
            "cisa_kev_related_violations": kev_flagged_count,
            "p1_immediate_count": p1_count,
            "p2_high_count": p2_count
        },
        "prioritized_remediation_queue": prioritized_items
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(final_output, f, indent=2)

    print("=" * 72)
    print(f"RISK PRIORITIZATION REPORT - {score_data['server_info']['hostname']}")
    print("=" * 72)
    print(f"Compliance Status : {score_data['compliance_summary']['compliance_percentage']}% ({score_data['compliance_summary']['classification'].upper()})")
    print(f"Total Violations  : {len(prioritized_items)} | CISA KEV Related: {kev_flagged_count} | P1 Immediate: {p1_count}")
    print("-" * 72)

    if not prioritized_items:
        print("Tidak ada pelanggaran ditemukan. Server memenuhi seluruh baseline keamanan.")
    else:
        for item in prioritized_items:
            kev_tag = f"YES ({', '.join(item['cisa_kev']['cve_ids'])})" if item["cisa_kev"]["is_kev_related"] else "NO"
            print(f"#{item['remediation_order']} [{item['priority_tier']}] {item['rule_id']} - {item['title']}")
            print(f"    CVSS v3.1: {item['cvss']['base_score']} ({item['cvss']['severity']}) | CISA KEV: {kev_tag} | Risk Score: {item['priority_risk_score']}")
            print(f"    Bukti    : {item['evidence']}")
            print(f"    Solusi   : {item['remediation'].get('remediation_title', 'Lihat fix_recommendations.json')}")
    print("=" * 72)
    print(f"Full JSON Report Saved: {output_path}")


if __name__ == "__main__":
    generate_prioritized_report()
EOF

# ==============================================================================
# FILE 5: scoring_documentation.md (Dokumentasi Metodologi & Arsitektur)
# ==============================================================================
cat << 'EOF' > scoring_documentation.md
# Dokumentasi Sistem Compliance Scoring & Risk Prioritization

## 1. Ringkasan Arsitektur
Sistem ini dirancang untuk mengevaluasi postur keamanan server Linux secara *non-destruktif* (*read-only*), menghitung tingkat kepatuhan berbasis kontrol konfigurasi, serta menyusun antrean prioritas remediasi berdasarkan tingkat keparahan teknis (**CVSS v3.1**) dan status eksploitasi aktif (**CISA Known Exploited Vulnerabilities / KEV Catalog**).

### Alur Data (*Pipeline*)
1. `scoring_engine.py` melakukan inspeksi sistem dan menyimpan evaluasi mentah ke `compliance_score_report.json`.
2. `risk_prioritization.py` membaca hasil evaluasi, mencocokkan aturan berstatus `FAIL` dengan `risk_mapping.json` serta `fix_recommendations.json`, lalu menghasilkan `risk_prioritization_report.json`.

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
sudo python3 scoring_engine.py

# 2. Jalankan analisis risiko & prioritas perbaikan
python3 risk_prioritization.py

EOF

---

### 2. Ringkasan Deliverables yang Dihasilkan

| File Deliverable | Fungsi Utama dalam Sistem |
| :--- | :--- |
| **`scoring_engine.py`** | Mengaudit 11 kontrol keamanan Linux secara otomatis tanpa mengubah konfigurasi server, menghitung jumlah `PASS`/`FAIL`, persentase kepatuhan, mengklasifikasikan status (`compliant` / `partially compliant` / `non-compliant`), dan menyimpan hasilnya ke `compliance_score_report.json`. |
| **`risk_prioritization.py`** | Memproses pelanggaran (`FAIL`) dari laporan kepatuhan, menghitung *Priority Risk Score* dengan menggabungkan **CVSS v3.1** dan status **CISA KEV**, mengurutkan antrean perbaikan dari `P1` hingga `P4`, dan menyimpannya ke `risk_prioritization_report.json`. |
| **`risk_mapping.json`** | Basis data pemetaan setiap `rule_id` (`FW-001` hingga `PATCH-001`) ke deskripsi risiko, vektor & skor **CVSS v3.1**, serta referensi **CVE / CISA KEV Catalog**. |
| **`fix_recommendations.json`** | Katalog langkah perbaikan teknis (*command-line remediation*), estimasi waktu pengerjaan, dan tingkat risiko *downtime* untuk setiap pelanggaran. |
| **`scoring_documentation.md`** | Dokumentasi formal mencakup formula matematis *compliance score*, logika pembobotan CISA KEV, matriks SLA prioritas perbaikan (`P1–P4`), dan panduan penggunaan. |

### 3. Catatan Integrasi ke Server Produksi / Multi-Server
* Karena `scoring_engine.py` hanya membaca status sistem (*read-only*), file ini aman dieksekusi lewat SSH/Ansible di banyak server sekaligus dengan mengubah nama file output per *hostname* (misalnya `compliance_score_report_<hostname>.json`) sebelum diagregasi oleh `risk_prioritization.py`.
* Pastikan eksekusi `scoring_engine.py` menggunakan hak akses `sudo` agar pengecekan aturan `nftables`/`iptables`, parameter aktif `sshd -T`, dan atribut `/etc/shadow` tidak terlewat karena keterbatasan izin baca pengguna biasa.