#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Error: jalankan script ini sebagai root atau menggunakan sudo." >&2
  exit 1
fi

usage() {
  cat <<'EOF'
Pemakaian:
  sudo ./server_config/apply-noncompliant.sh --scenario <nama_skenario>

Skenario tersedia:
  ssh-001   Aktifkan PermitRootLogin yes (SSH-001 FAIL)
  ssh-002   Aktifkan PasswordAuthentication & KbdInteractiveAuthentication yes (SSH-002 FAIL)
  sudo-001  Tambahkan akses sudo penuh untuk user 'developer' (SUDO-001 FAIL)
  port-001  Jalankan HTTP test listener di 0.0.0.0:8080 (PORT-001 FAIL)
  demo      Gabungan ssh-001 + port-001 (untuk skenario demo PRD Bagian 17.5)
EOF
}

SCENARIO=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --scenario)
      if [[ $# -lt 2 ]]; then
        echo "Error: --scenario membutuhkan nilai." >&2
        usage
        exit 2
      fi
      SCENARIO="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: argumen tidak dikenal: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [[ -z "${SCENARIO}" ]]; then
  echo "Error: --scenario wajib diisi." >&2
  usage
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NONCOMPLIANT_DIR="${SCRIPT_DIR}/profiles/noncompliant"

apply_ssh_001() {
  echo "[apply] Menerapkan profil non-compliant SSH-001 (PermitRootLogin yes)..."
  install -m 0644 -o root -g root \
    "${NONCOMPLIANT_DIR}/ssh-001.conf" \
    /etc/ssh/sshd_config.d/00-compliance.conf
  sshd -t
  systemctl reload ssh
}

apply_ssh_002() {
  echo "[apply] Menerapkan profil non-compliant SSH-002 (PasswordAuthentication yes)..."
  install -m 0644 -o root -g root \
    "${NONCOMPLIANT_DIR}/ssh-002.conf" \
    /etc/ssh/sshd_config.d/00-compliance.conf
  sshd -t
  systemctl reload ssh
}

apply_sudo_001() {
  echo "[apply] Menerapkan profil non-compliant SUDO-001 (developer ALL=(ALL:ALL) ALL)..."
  if ! id developer >/dev/null 2>&1; then
    useradd -r -M -s /usr/sbin/nologin developer
    passwd -l developer >/dev/null
  fi
  install -m 0440 -o root -g root \
    "${NONCOMPLIANT_DIR}/sudo-001.sudoers" \
    /etc/sudoers.d/99-test-developer
  visudo -cf /etc/sudoers.d/99-test-developer
}

apply_port_001() {
  echo "[apply] Menerapkan profil non-compliant PORT-001 (listener TCP 0.0.0.0:8080)..."
  install -m 0644 -o root -g root \
    "${NONCOMPLIANT_DIR}/open-8080.service" \
    /etc/systemd/system/open-8080.service
  systemctl daemon-reload
  systemctl restart open-8080.service
}

case "${SCENARIO}" in
  ssh-001)
    apply_ssh_001
    ;;
  ssh-002)
    apply_ssh_002
    ;;
  sudo-001)
    apply_sudo_001
    ;;
  port-001)
    apply_port_001
    ;;
  demo)
    apply_ssh_001
    apply_port_001
    ;;
  *)
    echo "Error: skenario tidak dikenal: ${SCENARIO}" >&2
    usage
    exit 2
    ;;
esac

echo ""
echo "Skenario non-compliant '${SCENARIO}' aktif."
echo "PENTING: Setelah pengujian selesai, kembalikan ke kondisi aman dengan:"
echo "  sudo ${SCRIPT_DIR}/apply-compliant.sh"
