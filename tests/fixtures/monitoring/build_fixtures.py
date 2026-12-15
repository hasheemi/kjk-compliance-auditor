"""Build mock compliance_results.json files (PRD Bagian 10.6) for monitoring tests.

The monitoring module consumes Rafi's checker output. Until that exists, these
fixtures are derived from Hasheemi's policy/test_cases.json: the rule status is
taken from ``expected_status`` (not computed), and ``actual`` is read from the
case facts the same way PRD Bagian 8.3 describes. This is NOT a checker.

Usage:
    python tests/fixtures/monitoring/build_fixtures.py      # (re)write the static JSON files
"""
from __future__ import annotations

import copy
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_DIR = Path(__file__).resolve().parent
BASELINE_PATH = REPO_ROOT / "policy" / "baseline.json"
TEST_CASES_PATH = REPO_ROOT / "policy" / "test_cases.json"

SERVER_ID = "vm-kjk-01"
HOSTNAME = "compliance-auditor"
TARGET = {"ip": "199.180.128.49", "ssh_port": 22, "ssh_user": "auditor"}

# Facts collected read-only from the real VM on 2026-12-15 (kelompok3-kjk-104749),
# reduced to what the four rules need. All four rules PASS on this host.
REAL_VM_CASE = {
    "case_id": "REAL-VM",
    "name": "real VM, compliant (collected 2026-12-15)",
    "hostname": "kelompok3-kjk-104749",
    "facts": {
        "sshd": {"effective": {"permitrootlogin": "no", "passwordauthentication": "no",
                               "kbdinteractiveauthentication": "no"}},
        "sudo": {"groups": {"sudo": ["admin"], "adm": ["syslog"]}},
        "ports": {"listening_tcp": [
            {"address": "127.0.0.53", "port": 53, "process": "systemd-resolve"},
            {"address": "0.0.0.0", "port": 22, "process": "sshd"},
            {"address": "::", "port": 22, "process": "sshd"},
        ]},
        "errors": [],
    },
    "expected_status": {"SSH-001": "PASS", "SSH-002": "PASS", "SUDO-001": "PASS", "PORT-001": "PASS"},
}

DEFAULT_START = datetime(2026, 12, 15, 3, 0, 0, tzinfo=timezone.utc)


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_baseline() -> dict:
    return json.loads(BASELINE_PATH.read_text(encoding="utf-8"))


def load_cases() -> dict:
    cases = json.loads(TEST_CASES_PATH.read_text(encoding="utf-8"))["cases"]
    by_id = {c["case_id"]: c for c in cases}
    by_id[REAL_VM_CASE["case_id"]] = REAL_VM_CASE
    return by_id


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return False


def _actual_and_evidence(rule_id: str, facts: dict):
    eff = facts.get("sshd", {}).get("effective", {})
    if rule_id == "SSH-001":
        value = eff.get("permitrootlogin")
        return value, f"sshd -T: permitrootlogin {value}"
    if rule_id == "SSH-002":
        value = {k: eff.get(k) for k in ("passwordauthentication", "kbdinteractiveauthentication")}
        return value, "sshd -T: " + "; ".join(f"{k} {v}" for k, v in value.items())
    if rule_id == "SUDO-001":
        users = sorted(facts.get("sudo", {}).get("groups", {}).get("sudo", []))
        return users, f"full-access entries: %sudo ALL=(ALL:ALL) ALL -> members: {', '.join(users)}"
    if rule_id == "PORT-001":
        entries = [e for e in facts.get("ports", {}).get("listening_tcp", [])
                   if not _is_loopback(e["address"])]
        ports = sorted({e["port"] for e in entries})
        extra = [e for e in entries if e["port"] != 22]
        if extra:
            detail = ", ".join(f"{e['port']} ({e['address']}, {e['process']})" for e in extra)
            return ports, f"unexpected non-loopback listening TCP: {detail}"
        return ports, "non-loopback listening TCP: " + ", ".join(str(p) for p in ports)
    raise KeyError(rule_id)


def build_results(case_id: str, started_at: datetime | None = None, *, server_id: str = SERVER_ID,
                  hostname: str | None = None, baseline_version: str | None = None) -> dict:
    """Return a PRD 10.6 compliance_results document for one test case."""
    baseline = load_baseline()
    case = copy.deepcopy(load_cases()[case_id])
    started = started_at or DEFAULT_START
    checked = _ts(started + timedelta(seconds=2))
    errors = {e["step"]: e["message"] for e in case["facts"].get("errors", [])}
    step_for_rule = {"SSH-001": "sshd", "SSH-002": "sshd", "SUDO-001": "sudo", "PORT-001": "ports"}

    results = []
    for rule in baseline["rules"]:
        rid = rule["rule_id"]
        status = case["expected_status"][rid]
        if status == "ERROR":
            actual, evidence = None, None
            error = errors.get(step_for_rule[rid], "fact not available")
        else:
            actual, evidence = _actual_and_evidence(rid, case["facts"])
            error = None
        results.append({
            "rule_id": rid,
            "title": rule["title"],
            "severity": rule["severity"],
            "weight": rule["weight"],
            "actual": actual,
            "expected": rule["expected"],
            "status": status,
            "evidence": evidence,
            "checked_at": checked,
            "error": error,
        })

    statuses = [r["status"] for r in results]
    summary = {"pass": statuses.count("PASS"), "fail": statuses.count("FAIL"),
               "error": statuses.count("ERROR"), "total": len(statuses)}
    overall = "error" if summary["error"] else ("fail" if summary["fail"] else "pass")
    compact = started.strftime("%Y%m%dT%H%M%SZ")
    return {
        "schema_version": "1.0",
        "audit_id": f"{compact}-{server_id}",
        "server_id": server_id,
        "hostname": hostname or case.get("hostname", HOSTNAME),
        "target": dict(TARGET),
        "baseline_version": baseline_version or baseline["policy_version"],
        "policy_id": baseline["policy_id"],
        "started_at": _ts(started),
        "finished_at": _ts(started + timedelta(seconds=5)),
        "overall_status": overall,
        "summary": summary,
        "results": results,
    }


def main() -> None:
    for i, case_id in enumerate(sorted(load_cases())):
        doc = build_results(case_id, DEFAULT_START + timedelta(hours=i))
        out = FIXTURE_DIR / f"compliance_results_{case_id}.json"
        out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {out.relative_to(REPO_ROOT)}  status={[r['status'] for r in doc['results']]}")


if __name__ == "__main__":
    main()
