#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Error: jalankan script ini sebagai root atau menggunakan sudo." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPLIANT_DIR="${SCRIPT_DIR}/profiles/compliant"

echo "[1/5] Menerapkan konfigurasi SSH compliant..."
install -m 0644 -o root -g root \
  "${COMPLIANT_DIR}/00-compliance.conf" \
  /etc/ssh/sshd_config.d/00-compliance.conf
sshd -t
systemctl reload ssh

echo "[2/5] Memulihkan aturan sudo sempit untuk auditor..."
install -m 0440 -o root -g root \
  "${COMPLIANT_DIR}/sudoers.d-compliance-auditor" \
  /etc/sudoers.d/compliance-auditor
visudo -cf /etc/sudoers.d/compliance-auditor

echo "[3/5] Membersihkan aturan sudo uji non-compliant..."
rm -f /etc/sudoers.d/99-test-developer
if id developer >/dev/null 2>&1; then
  if id -nG developer | tr ' ' '\n' | grep -qx 'sudo'; then
    deluser developer sudo >/dev/null || gpasswd -d developer sudo >/dev/null
  fi
fi

echo "[4/5] Menghentikan dan menghapus service uji port 8080..."
if systemctl list-unit-files open-8080.service --no-legend 2>/dev/null | grep -q 'open-8080.service'; then
  systemctl disable --now open-8080.service >/dev/null 2>&1 || true
fi
rm -f /etc/systemd/system/open-8080.service
systemctl daemon-reload

echo "[5/5] Ringkasan verifikasi compliant:"
echo "--- sshd -T ---"
sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|allowusers)'
echo "--- sudo group ---"
getent group sudo
echo "--- listening TCP ---"
ss -H -ltn
echo "--- ufw status ---"
ufw status || true
echo "Rollback ke kondisi COMPLIANT selesai."
