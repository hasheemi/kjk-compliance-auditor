#!/usr/bin/env bash
set -euo pipefail

# Deploy script Dashboard Compliance Auditor (Person F - Viko)
# Selaras dengan docs/infrastructure_setup.md (Person B - Razana):
# - Service user: compliance:compliance (read-only ke data/)
# - Bind strictly loopback: 127.0.0.1:8000 (akses via SSH tunnel, PORT-001 tetap PASS)

APP_DIR="${APP_DIR:-/opt/compliance-auditor}"

echo "[1/5] Menyiapkan direktori runtime data/ dan logs/ dengan izin auditor:compliance (2750)..."
sudo mkdir -p "${APP_DIR}/data" "${APP_DIR}/logs"
if id auditor >/dev/null 2>&1 && getent group compliance >/dev/null 2>&1; then
  sudo chown auditor:compliance "${APP_DIR}/data" "${APP_DIR}/logs"
  sudo chmod 2750 "${APP_DIR}/data" "${APP_DIR}/logs"
fi

echo "[2/5] Menyiapkan Python venv dan dependensi dashboard..."
if [ ! -d "${APP_DIR}/venv" ]; then
  python3 -m venv "${APP_DIR}/venv"
fi
"${APP_DIR}/venv/bin/pip" install --upgrade pip -q
"${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/deployment_config/requirements-dashboard.txt" -q

echo "[3/5] Menyiapkan .env jika belum ada..."
if [ ! -f "${APP_DIR}/.env" ]; then
  cp "${APP_DIR}/deployment_config/.env.example" "${APP_DIR}/.env"
  sed -i 's/^DATA_MODE=.*/DATA_MODE=live/' "${APP_DIR}/.env"
fi

echo "[4/5] Memasang systemd unit compliance-auditor-dashboard.service..."
sudo cp "${APP_DIR}/deployment_config/compliance-auditor-dashboard.service" \
  /etc/systemd/system/compliance-auditor-dashboard.service
sudo systemctl daemon-reload
sudo systemctl enable compliance-auditor-dashboard
sudo systemctl restart compliance-auditor-dashboard

echo "[5/5] Verifikasi layanan (loopback 127.0.0.1:8000)..."
sleep 2
sudo systemctl status compliance-auditor-dashboard --no-pager -l | head -n 12
echo ""
echo "Cek listener loopback (harus 127.0.0.1:8000, BUKAN 0.0.0.0):"
ss -H -ltn | grep 8000 || true
echo ""
echo "Cek API health:"
curl -s http://127.0.0.1:8000/api/health | jq '{data_mode, loaded_count, total_modules, healthy}' || true
echo ""
echo "Akses dari laptop melalui SSH tunnel:"
echo "  ssh -N -L 8000:127.0.0.1:8000 -i ~/.ssh/kjk-admin admin@199.180.128.49"
echo "Lalu buka http://127.0.0.1:8000 di browser."
