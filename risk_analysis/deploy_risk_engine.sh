#!/usr/bin/env bash
set -e

# Direktori sumber (sesuai struktur VS Code) & tujuan sistem
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DATA="$BASE_DIR/data"
SRC_CODE="$BASE_DIR/risk_analys"

TARGET_DIR="/opt/compliance-auditor"
TARGET_DATA="$TARGET_DIR/data"
BACKUP_DIR="/opt/compliance-auditor_backup_$(date +%Y%m%d_%H%M%S)"

echo "[1/4] Membuat backup konfigurasi lama ke $BACKUP_DIR ..."
if [ -d "$TARGET_DIR" ]; then
    sudo cp -r "$TARGET_DIR" "$BACKUP_DIR"
fi

sudo mkdir -p "$TARGET_DIR" "$TARGET_DATA"

echo "[2/4] Menyalin dataset (data_part_01.txt - data_part_06.txt) ..."
if [ -d "$SRC_DATA" ]; then
    sudo cp -f "$SRC_DATA"/data_part_*.txt "$TARGET_DATA/"
else
    echo "[WARNING] Folder $SRC_DATA tidak ditemukan, melewati penyalinan data_part."
fi

echo "[3/4] Mengganti modul scoring & risk prioritization ..."
if [ -d "$SRC_CODE" ]; then
    sudo cp -f "$SRC_CODE"/fix_recommendations.json "$TARGET_DIR/"
    sudo cp -f "$SRC_CODE"/risk_mapping.json "$TARGET_DIR/"
    sudo cp -f "$SRC_CODE"/risk_prioritization.py "$TARGET_DIR/"
    sudo cp -f "$SRC_CODE"/scoring_engine.py "$TARGET_DIR/"
    [ -f "$SRC_CODE/init.py" ] && sudo cp -f "$SRC_CODE/init.py" "$TARGET_DIR/__init__.py"
    sudo chmod +x "$TARGET_DIR/scoring_engine.py" "$TARGET_DIR/risk_prioritization.py"
else
    echo "[ERROR] Folder $SRC_CODE tidak ditemukan!"
    exit 1
fi

echo "[4/4] Membuat executable tunggal: ./scoring-and-risk-priority.py ..."
cat << 'EOF' | sudo tee "$BASE_DIR/scoring-and-risk-priority.py" > /dev/null
#!/usr/bin/env python3
import json
import os
import subprocess
import sys

TARGET_DIR = "/opt/compliance-auditor"
SCORING_SCRIPT = os.path.join(TARGET_DIR, "scoring_engine.py")
RISK_SCRIPT = os.path.join(TARGET_DIR, "risk_prioritization.py")
SCORING_JSON = os.path.join(TARGET_DIR, "data", "scoring_results.json")
RISK_JSON = os.path.join(TARGET_DIR, "data", "risk_prioritization.json")


def run_step(script_path, label):
    if not os.path.exists(script_path):
        print(f"[ERROR] File tidak ditemukan: {script_path}")
        sys.exit(1)
    cmd = ["sudo", sys.executable, script_path] if os.geteuid() != 0 else [sys.executable, script_path]
    res = subprocess.run(cmd, cwd=TARGET_DIR, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[ERROR] Gagal menjalankan {label}:\n{res.stderr or res.stdout}")
        sys.exit(res.returncode)
    if res.stdout.strip():
        print(res.stdout.strip())


def print_table(headers, rows):
    col_widths = [len(str(h)) for h in headers]
    for row in rows:
        for i, val in enumerate(row):
            col_widths[i] = max(col_widths[i], len(str(val)))

    sep = "+" + "+".join("-" * (w + 2) for w in col_widths) + "+"
    header_line = "|" + "|".join(f" {str(h):<{col_widths[i]}} " for i, h in enumerate(headers)) + "|"

    print(sep)
    print(header_line)
    print(sep)
    for row in rows:
        print("|" + "|".join(f" {str(val):<{col_widths[i]}} " for i, val in enumerate(row)) + "|")
    print(sep)


def main():
    print("=== MENJALANKAN SCORING & RISK PRIORITIZATION ===")
    run_step(SCORING_SCRIPT, "Scoring Engine")
    run_step(RISK_SCRIPT, "Risk Prioritization")

    # Baca hasil JSON
    with open(SCORING_JSON, "r", encoding="utf-8") as f:
        scoring_data = json.load(f)
    with open(RISK_JSON, "r", encoding="utf-8") as f:
        risk_data = json.load(f)

    # 1. Tabel Scoring Compliance
    print("\n=== HASIL SCORING COMPLIANCE ===")
    headers_score = [
        "HOSTNAME", "TOTAL", "PASSED", "FAILED", "ERROR",
        "WEIGHT", "RAW", "WEIGHTED", "COMPLIANCE", "STATUS", "TIMESTAMP"
    ]
    rows_score = []
    for s in scoring_data.get("servers", []):
        rows_score.append([
            s.get("hostname", "-"),
            s.get("total_rules", 0),
            s.get("passed_rules", 0),
            s.get("failed_rules", 0),
            s.get("error_rules", 0),
            f"{s.get('weight_earned', 0)}/{s.get('weight_total', 0)}",
            s.get("raw_score", 0),
            s.get("weighted_score", 0),
            s.get("compliance_score", 0),
            s.get("classification", "-"),
            s.get("timestamp", "-"),
        ])
    print_table(headers_score, rows_score or [["-", 0, 0, 0, 0, "0/0", 0, 0, 0, "no_data", "-"]])

    # 2. Tabel Risk Prioritization
    risks = risk_data.get("prioritized_risks", [])
    print(f"\n=== HASIL RISK PRIORITIZATION (Total Risks: {len(risks)}) ===")
    if not risks:
        print_table(["TOTAL_RISKS", "STATUS"], [[0, "AMAN (Tidak ada temuan risiko)"]])
    else:
        headers_risk = ["NO", "RULE / CVE ID", "SEVERITY", "RISK SCORE", "REKOMENDASI / DESKRIPSI"]
        rows_risk = []
        for idx, r in enumerate(risks, start=1):
            rid = r.get("rule_id") or r.get("cve_id") or r.get("id") or "-"
            sev = r.get("severity") or r.get("priority") or "-"
            score = r.get("risk_score") or r.get("score") or "-"
            desc = (r.get("recommendation") or r.get("title") or r.get("description") or "-")[:55]
            rows_risk.append([idx, rid, sev, score, desc])
        print_table(headers_risk, rows_risk)


if __name__ == "__main__":
    main()
EOF

sudo chmod +x "$BASE_DIR/scoring-and-risk-priority.py"
sudo chown "$USER:$USER" "$BASE_DIR/scoring-and-risk-priority.py"

echo ""
echo "[SELESAI] Semua file berhasil diganti!"
echo "Jalankan sekarang dengan perintah: ./scoring-and-risk-priority.py"