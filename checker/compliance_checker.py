#!/usr/bin/env python3
"""Compliance Auditor checker (PRD Section 9.3).

Reads baseline.json, gathers facts from the target via SSH or from a fixture
file, evaluates each rule, and writes compliance_results.json atomically.
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from checks import CHECKERS  # noqa: E402

SCHEMA_VERSION = "1.0"
EXIT_OK = 0
EXIT_PARTIAL = 1
EXIT_FATAL = 2


class CheckerError(Exception):
    """Fatal input/configuration error."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_json(path: Path, label: str) -> Dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError as exc:
        raise CheckerError(f"{label} not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise CheckerError(f"{label} is not valid JSON: {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CheckerError(f"{label} must be a JSON object: {path}")
    return data


def validate_baseline(baseline: Dict[str, Any]) -> List[Dict[str, Any]]:
    rules = baseline.get("rules")
    if not isinstance(rules, list) or not rules:
        raise CheckerError("baseline.json must contain a non-empty 'rules' array")
    required = {
        "rule_id", "title", "severity", "weight", "check_type",
        "expected", "remediation_ref", "enabled",
    }
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise CheckerError("every baseline rule must be an object")
        missing = required - set(rule)
        if missing:
            raise CheckerError(
                f"rule {rule.get('rule_id', '<unknown>')} missing fields: {sorted(missing)}"
            )
        rule_id = str(rule["rule_id"])
        if rule_id in seen:
            raise CheckerError(f"duplicate rule_id in baseline: {rule_id}")
        seen.add(rule_id)
        if not isinstance(rule.get("weight"), (int, float)):
            raise CheckerError(f"rule {rule_id}: weight must be a number")
        if rule_id not in CHECKERS:
            raise CheckerError(f"no checker implemented for rule: {rule_id}")
    return rules


def atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def find_server(inventory: Dict[str, Any], server_id: str) -> Dict[str, Any]:
    servers = inventory.get("servers")
    if not isinstance(servers, list):
        raise CheckerError("server_inventory.json must contain a 'servers' array")
    for server in servers:
        if str(server.get("server_id")) == server_id:
            return server
    raise CheckerError(f"server_id not found in inventory: {server_id}")


def build_ssh_command(server: Dict[str, Any], timeout: int) -> List[str]:
    ssh_host = server.get("ssh_host") or server.get("ip") or "127.0.0.1"
    ssh_port = str(server.get("ssh_port") or 22)
    ssh_user = server.get("audit_user") or "auditor"
    key_path = server.get("audit_key_path")
    known_hosts = server.get("known_hosts_path")
    collector_path = server.get("collector_path") or "/usr/local/sbin/compliance-collect"

    if not key_path:
        raise CheckerError("inventory entry has no audit_key_path")

    command = [
        "ssh",
        "-T",
        "-i", str(key_path),
        "-o", "BatchMode=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"ConnectTimeout={timeout}",
        "-p", ssh_port,
    ]
    if known_hosts:
        command.extend(["-o", f"UserKnownHostsFile={known_hosts}"])
    command.extend([
        f"{ssh_user}@{ssh_host}",
        "--",
        collector_path,
    ])
    return command


def run_ssh_collect(server: Dict[str, Any], timeout: int) -> Dict[str, Any]:
    command = build_ssh_command(server, timeout)
    last_error = ""
    for attempt in (1, 2):
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout + 5,
                check=False,
            )
        except FileNotFoundError as exc:
            raise CheckerError(f"ssh client not found: {exc}") from exc
        except subprocess.TimeoutExpired:
            last_error = f"ssh timeout after {timeout}s"
            continue

        if result.returncode != 0:
            last_error = (
                f"ssh exit {result.returncode}: "
                f"{(result.stderr or result.stdout or '').strip()[:300]}"
            )
            continue

        try:
            facts = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            last_error = f"collector output is not valid JSON: {exc}"
            continue
        if not isinstance(facts, dict):
            last_error = "collector output must be a JSON object"
            continue
        return facts

    return {
        "schema_version": SCHEMA_VERSION,
        "collected_at": utc_now(),
        "errors": [{"step": "ssh", "message": last_error or "ssh failed"}],
    }


def verify_collector_hash(facts: Dict[str, Any], hash_file: Optional[Path]) -> Optional[str]:
    if hash_file is None:
        return None
    if not hash_file.is_file():
        return f"collector hash file not found: {hash_file}"
    pinned = hash_file.read_text(encoding="utf-8").strip().split()[0].lower()
    actual = str((facts.get("collector") or {}).get("sha256", "")).lower()
    if not actual:
        return "collector sha256 missing in facts"
    if actual != pinned:
        return f"collector sha256 mismatch: actual {actual} != pinned {pinned}"
    return None


def evaluate_rule(rule: Dict[str, Any], facts: Dict[str, Any], now: str) -> Dict[str, Any]:
    rule_id = str(rule["rule_id"])
    checker = CHECKERS[rule_id]
    result = checker(facts, rule.get("expected"), now)
    return {
        "rule_id": rule_id,
        "title": rule.get("title", ""),
        "severity": rule.get("severity", "unknown"),
        "weight": rule.get("weight", 0),
        "actual": result.get("actual"),
        "expected": rule.get("expected"),
        "status": result.get("status", "ERROR"),
        "evidence": result.get("evidence", ""),
        "checked_at": result.get("checked_at", now),
        "error": result.get("error"),
    }


def error_result(rule: Dict[str, Any], now: str, message: str) -> Dict[str, Any]:
    return {
        "rule_id": str(rule["rule_id"]),
        "title": rule.get("title", ""),
        "severity": rule.get("severity", "unknown"),
        "weight": rule.get("weight", 0),
        "actual": None,
        "expected": rule.get("expected"),
        "status": "ERROR",
        "evidence": "",
        "checked_at": now,
        "error": message,
    }


def make_audit_id(started_at: str, server_id: str) -> str:
    compact = started_at.replace("-", "").replace(":", "")
    return f"{compact}-{server_id}"


def run_check(args: argparse.Namespace) -> int:
    baseline_path = Path(args.baseline)
    baseline = load_json(baseline_path, "baseline")
    rules = validate_baseline(baseline)
    enabled_rules = [rule for rule in rules if rule.get("enabled", True)]

    started_at = utc_now()
    facts: Dict[str, Any] = {}
    fatal_facts_error: Optional[str] = None
    target: Dict[str, Any] = {}

    if args.facts:
        facts = load_json(Path(args.facts), "facts")
        target = {
            "ip": None,
            "ssh_port": None,
            "ssh_user": None,
        }
        server_id = args.server or "fixture"
        hostname = str((facts.get("host") or {}).get("hostname") or server_id)
    else:
        inventory_path = Path(args.inventory)
        inventory = load_json(inventory_path, "inventory")
        if not args.server:
            raise CheckerError("--server is required when reading facts via SSH")
        server = find_server(inventory, args.server)
        server_id = str(server.get("server_id"))
        target = {
            "ip": server.get("ip"),
            "ssh_port": server.get("ssh_port"),
            "ssh_user": server.get("audit_user"),
        }
        try:
            facts = run_ssh_collect(server, args.timeout)
        except CheckerError as exc:
            fatal_facts_error = str(exc)
            facts = {"errors": [{"step": "ssh", "message": fatal_facts_error}]}
        hostname = str(server.get("hostname") or server_id)

    hash_error = None
    if not fatal_facts_error:
        errors = facts.get("errors") or []
        ssh_error = next(
            (e for e in errors if str(e.get("step", "")) == "ssh"), None
        )
        if ssh_error:
            fatal_facts_error = f"ssh collection failed: {ssh_error.get('message', 'unknown error')}"
        elif not args.facts:
            hash_file = Path(args.collector_hash) if args.collector_hash else None
            hash_error = verify_collector_hash(facts, hash_file)
            if hash_error:
                fatal_facts_error = hash_error
    elif not fatal_facts_error and args.no_ssh and not args.facts:
        hash_file = Path(args.collector_hash) if args.collector_hash else None
        hash_error = verify_collector_hash(facts, hash_file)
        if hash_error:
            fatal_facts_error = hash_error

    finished_results: List[Dict[str, Any]] = []
    now = utc_now()
    for rule in enabled_rules:
        if fatal_facts_error:
            finished_results.append(error_result(rule, now, fatal_facts_error))
        else:
            finished_results.append(evaluate_rule(rule, facts, now))

    summary = {
        "pass": sum(1 for item in finished_results if item["status"] == "PASS"),
        "fail": sum(1 for item in finished_results if item["status"] == "FAIL"),
        "error": sum(1 for item in finished_results if item["status"] == "ERROR"),
        "total": len(finished_results),
    }

    if summary["error"] > 0:
        overall_status = "error"
    elif summary["fail"] > 0:
        overall_status = "fail"
    else:
        overall_status = "pass"

    finished_at = utc_now()
    audit_id = args.audit_id or make_audit_id(started_at, server_id)

    payload = {
        "schema_version": SCHEMA_VERSION,
        "audit_id": audit_id,
        "server_id": server_id,
        "hostname": hostname,
        "target": target,
        "baseline_version": baseline.get("policy_version", ""),
        "policy_id": baseline.get("policy_id", ""),
        "started_at": started_at,
        "finished_at": finished_at,
        "overall_status": overall_status,
        "summary": summary,
        "results": finished_results,
    }

    if args.out:
        atomic_write_json(Path(args.out), payload)
    else:
        json.dump(payload, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")

    if args.out:
        print(
            f"audit_id={audit_id} status={overall_status} "
            f"pass={summary['pass']} fail={summary['fail']} error={summary['error']} "
            f"out={args.out}",
            file=sys.stderr,
        )

    if summary["error"] > 0:
        return EXIT_PARTIAL
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compliance Auditor checker — evaluate server facts against baseline.json"
    )
    parser.add_argument("--baseline", required=True, help="path to policy/baseline.json")
    parser.add_argument("--server", help="server_id from server_inventory.json")
    parser.add_argument(
        "--inventory",
        default=str(PROJECT_ROOT / "server_inventory.json"),
        help="path to server_inventory.json (default: project root)",
    )
    parser.add_argument("--out", help="output path for compliance_results.json")
    parser.add_argument("--facts", help="fixture facts JSON (implies no SSH)")
    parser.add_argument("--no-ssh", action="store_true", help="do not connect to SSH")
    parser.add_argument(
        "--collector-hash",
        default=str(PROJECT_ROOT / "deployment" / "collector.sha256"),
        help="pinned collector sha256 file (default: deployment/collector.sha256)",
    )
    parser.add_argument("--timeout", type=int, default=10, help="SSH timeout in seconds")
    parser.add_argument("--audit-id", help="override generated audit_id")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.facts:
        args.no_ssh = True
    if not args.facts and not args.server:
        parser.error("--server is required unless --facts is provided")
    try:
        return run_check(args)
    except CheckerError as exc:
        print(f"checker error: {exc}", file=sys.stderr)
        return EXIT_FATAL
    except Exception as exc:  # pragma: no cover - defensive
        print(f"checker unexpected error: {exc}", file=sys.stderr)
        return EXIT_FATAL


if __name__ == "__main__":
    raise SystemExit(main())
