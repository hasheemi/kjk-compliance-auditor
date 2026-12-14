#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPLIANT="$BASE_DIR/compliant"
NONCOMPLIANT="$BASE_DIR/noncompliant"

usage() {
  cat <<'USAGE'
Usage:
  generate-profiles.sh            Generate semua profil compliant/non-compliant
  generate-profiles.sh --verify   Hanya verifikasi file yang sudah ada
  generate-profiles.sh --help     Tampilkan bantuan

Script ini idempoten. Jalankan ulang kapan saja untuk meregenerasi file.
USAGE
}

write_profiles() {
  mkdir -p "$COMPLIANT" "$NONCOMPLIANT"

  cat > "$COMPLIANT/00-compliance.conf" <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers admin auditor
EOF

  cat > "$COMPLIANT/sudoers.d-compliance-auditor" <<'EOF'
auditor ALL=(root) NOPASSWD: /usr/local/sbin/compliance-collect
EOF

  cat > "$NONCOMPLIANT/ssh-001.conf" <<'EOF'
PermitRootLogin yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers admin auditor
EOF

  cat > "$NONCOMPLIANT/ssh-002.conf" <<'EOF'
PermitRootLogin no
PasswordAuthentication yes
KbdInteractiveAuthentication yes
PubkeyAuthentication yes
AllowUsers admin auditor
EOF

  cat > "$NONCOMPLIANT/sudo-001.sudoers" <<'EOF'
developer ALL=(ALL:ALL) ALL
EOF

  cat > "$NONCOMPLIANT/open-8080.service" <<'EOF'
[Unit]
Description=Test listener on TCP 8080 (non-compliant profile)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 -m http.server 8080 --bind 0.0.0.0
Restart=no

[Install]
WantedBy=multi-user.target
EOF

  cat > "$BASE_DIR/README.md" <<'EOF'
# Profil Konfigurasi Uji

Folder ini berisi contoh konfigurasi untuk pengujian Compliance Auditor. Profil non-compliant hanya untuk VM uji, bukan untuk produksi.

File pada folder ini dibuat otomatis oleh `generate-profiles.sh`:

```bash
./generate-profiles.sh
./generate-profiles.sh --verify
```

## Compliant

- `compliant/00-compliance.conf` → `PermitRootLogin no`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`.
- `compliant/sudoers.d-compliance-auditor` → aturan sudo sempit untuk `auditor`.
- Pastikan grup `sudo` hanya berisi `admin`.

## Non-compliant

| File | Rule yang gagal | Cara memicu |
|---|---|---|
| `noncompliant/ssh-001.conf` | `SSH-001` | Pasang sebagai `/etc/ssh/sshd_config.d/00-compliance.conf`, lalu `sshd -t && systemctl reload ssh` |
| `noncompliant/ssh-002.conf` | `SSH-002` | Sama seperti di atas |
| `noncompliant/sudo-001.sudoers` | `SUDO-001` | Salin ke `/etc/sudoers.d/99-test-developer`, `chmod 0440`, `visudo -cf`, lalu pastikan user `developer` ada |
| `noncompliant/open-8080.service` | `PORT-001` | Salin ke `/etc/systemd/system/open-8080.service`, `systemctl daemon-reload`, `systemctl start open-8080` |

## Rollback

```bash
sudo rm -f /etc/ssh/sshd_config.d/00-compliance.conf
sudo sshd -t && sudo systemctl reload ssh
sudo rm -f /etc/sudoers.d/99-test-developer
sudo systemctl disable --now open-8080
sudo rm -f /etc/systemd/system/open-8080.service
sudo systemctl daemon-reload
```

> Setelah rollback, jalankan audit ulang untuk memastikan status kembali PASS.
EOF

  echo "Profil dibuat di: $BASE_DIR"
}

verify_profiles() {
  local failed=0

  check() {
    local description="$1"
    shift
    if "$@"; then
      echo "OK   $description"
    else
      echo "FAIL $description"
      failed=1
    fi
  }

  check "compliant/00-compliance.conf ada" test -f "$COMPLIANT/00-compliance.conf"
  check "compliant/sudoers.d-compliance-auditor ada" test -f "$COMPLIANT/sudoers.d-compliance-auditor"
  check "noncompliant/ssh-001.conf ada" test -f "$NONCOMPLIANT/ssh-001.conf"
  check "noncompliant/ssh-002.conf ada" test -f "$NONCOMPLIANT/ssh-002.conf"
  check "noncompliant/sudo-001.sudoers ada" test -f "$NONCOMPLIANT/sudo-001.sudoers"
  check "noncompliant/open-8080.service ada" test -f "$NONCOMPLIANT/open-8080.service"
  check "README.md ada" test -f "$BASE_DIR/README.md"

  check "compliant PermitRootLogin no" grep -q '^PermitRootLogin no$' "$COMPLIANT/00-compliance.conf"
  check "compliant PasswordAuthentication no" grep -q '^PasswordAuthentication no$' "$COMPLIANT/00-compliance.conf"
  check "compliant KbdInteractiveAuthentication no" grep -q '^KbdInteractiveAuthentication no$' "$COMPLIANT/00-compliance.conf"
  check "non-compliant SSH-001 PermitRootLogin yes" grep -q '^PermitRootLogin yes$' "$NONCOMPLIANT/ssh-001.conf"
  check "non-compliant SSH-002 PasswordAuthentication yes" grep -q '^PasswordAuthentication yes$' "$NONCOMPLIANT/ssh-002.conf"
  check "non-compliant SSH-002 KbdInteractiveAuthentication yes" grep -q '^KbdInteractiveAuthentication yes$' "$NONCOMPLIANT/ssh-002.conf"
  check "non-compliant SUDO-001 ALL=(ALL:ALL) ALL" grep -q 'ALL=(ALL:ALL) ALL' "$NONCOMPLIANT/sudo-001.sudoers"
  check "non-compliant PORT-001 port 8080" grep -q '8080' "$NONCOMPLIANT/open-8080.service"

  return "$failed"
}

case "${1:-}" in
  --help|-h)
    usage
    ;;
  --verify)
    verify_profiles
    ;;
  "")
    write_profiles
    verify_profiles
    ;;
  *)
    echo "Opsi tidak dikenal: $1" >&2
    usage >&2
    exit 2
    ;;
esac
