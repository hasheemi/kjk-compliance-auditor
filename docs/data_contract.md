# Kontrak Data Integrasi — Dashboard Compliance Auditor (`docs/data_contract.md`)

Dokumen ini melengkapi [`policy/baseline.json`](../policy/baseline.json) (`KJK-CA-POLICY-001`) dan [`server_inventory.json`](../server_inventory.json) agar output runtime dari Person C (Rafi), Person D (Izhar), dan Person E (Sultan) pada direktori `data/` (di VM: `/opt/compliance-auditor/data/`, mode `2750` `auditor:compliance`, file `0640`) langsung terbaca mulus oleh dashboard.

> **Adapter Fleksibel (`integration/loader.py`):**  
> Dashboard mendukung format top-level list `[...]` maupun dibungkus object, status `PASS`/`FAIL`/`ERROR`, `weighted_score` maupun `compliance_score`, serta `drift_regression` & `recovery`. Jika `scoring_results.json` belum ada, `integration/aggregator.py` otomatis menghitung *weighted score* berbobot sesuai `KJK-CA-POLICY-001` (`SSH-001=10`, `SSH-002=10`, `SUDO-001=7`, `PORT-001=7`, total `34`).

---

## 1. File Repo yang Sudah Terintegrasi Langsung
- `policy/baseline.json` — **Hasheemi (Person A)**
- `server_inventory.json` — **Razana (Person B)**

## 2. `data/compliance_results.json` — Rafi (Person C)
```json
{
  "schema_version": "1.0",
  "audit_id": "audit-20261215-1400",
  "generated_at": "2026-12-15T14:00:10Z",
  "results": [
    {
      "server_id": "vm-kjk-01",
      "hostname": "kelompok3-kjk-104749",
      "rule_id": "SSH-001",
      "actual_value": "yes",
      "expected_value": "no",
      "status": "FAIL",
      "timestamp": "2026-12-15T14:00:08Z"
    }
  ]
}
```
*(Status yang didukung: `PASS`, `FAIL`, `ERROR` sesuai `TC-07` di `policy/test_cases.json`.)*

## 3. `data/scoring_results.json` — Izhar (Person D)
```json
{
  "schema_version": "1.0",
  "generated_at": "2026-12-15T14:00:12Z",
  "servers": [
    {
      "server_id": "vm-kjk-01",
      "hostname": "kelompok3-kjk-104749",
      "total_rules": 4,
      "passed_rules": 2,
      "failed_rules": 2,
      "error_rules": 0,
      "weighted_score": 50.0,
      "classification": "non_compliant",
      "timestamp": "2026-12-15T14:00:12Z"
    }
  ]
}
```

## 4. `data/risk_prioritization.json` & `data/fix_recommendations.json` — Izhar (Person D)
```json
{
  "prioritized_risks": [
    {
      "priority_rank": 1,
      "rule_id": "SSH-001",
      "remediation_ref": "FIX-SSH-001",
      "title": "Root SSH login disabled",
      "severity": "CRITICAL",
      "cvss_score": 9.8,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "cisa_kev": true,
      "related_cve": "CVE-2024-6387",
      "priority_level": "P1 - Immediate",
      "affected_servers": ["kelompok3-kjk-104749"],
      "risk_description": "PermitRootLogin aktif memperbesar risiko kompromi root via SSH."
    }
  ]
}
```

```json
{
  "recommendations": [
    {
      "rule_id": "SSH-001",
      "remediation_ref": "FIX-SSH-001",
      "summary": "Pulihkan PermitRootLogin no pada /etc/ssh/sshd_config.d/00-compliance.conf",
      "estimated_effort": "2 menit",
      "steps": ["Pulihkan 00-compliance.conf", "Jalankan sudo sshd -t && sudo systemctl reload ssh"],
      "remediation_command": "sudo bash /opt/compliance-auditor/server_config/apply-compliant.sh"
    }
  ]
}
```

## 5. `data/alert_logs.json` & `data/audit_history.json` — Sultan (Person E)
```json
{
  "alerts": [
    {
      "alert_id": "ALT-20261215-003",
      "hostname": "kelompok3-kjk-104749",
      "rule_id": "SSH-001",
      "alert_type": "drift_regression",
      "severity": "CRITICAL",
      "previous_status": "PASS",
      "current_status": "FAIL",
      "previous_value": "no",
      "current_value": "yes",
      "description": "Configuration drift: PermitRootLogin berubah dari no menjadi yes.",
      "state": "open",
      "timestamp": "2026-12-15T14:00:14Z"
    }
  ]
}
```
*(Mendukung `alert_type`: `drift_regression`, `recovery`, dan `violation`.)*
