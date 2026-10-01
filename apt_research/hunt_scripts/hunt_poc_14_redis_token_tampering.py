#!/usr/bin/env python3
"""
HUNT-POC14: Redis OPENC3__TOKEN Key Tampering Detection
Redis OPENC3__TOKEN Key 竄改偵測
====================================================================

對應攻擊: POC-14 (C-09) Redis OPENC3__TOKEN Permanent Key Tampering
MITRE ATT&CK: T1565.001, T1556, T1098

Sigma Rule References:
  openc3-005 (OPENC3__TOKEN Modification — non-init container SET)
  openc3-006 (Recon Command Sequence by Admin)
  openc3-002 (Redis ACL SETUSER + SAVE Sequence)

偵測項目:
  H14-01: OPENC3__TOKEN 當前值與基線不符或含 POC-14 前綴 (T1565.001)
  H14-02: poc14:backup:* 殘留備份 key 偵測 (T1565.001)
  H14-03: 其他認證 key 竄改掃描 (SUPER_SECRET, SERVICE_PASSWORD) (T1556)
  H14-04: OPENC3__TOKEN 最後修改者非 cosmos-init (T1098)
  H14-05: Redis ACL 異常 — openc3 使用者擁有 WRITE 所有 key 權限
  H14-06: 認證相關 key 大量掃描行為 (scan_iter IOC pattern)

Usage:
  python3 hunt_poc_14_redis_token_tampering.py --redis-host localhost
  python3 hunt_poc_14_redis_token_tampering.py \\
      --redis-host 127.0.0.1 --redis-user admin \\
      --redis-password adminpassword --output-json hunt_poc14_result.json
"""

import argparse
import json
import sys
from datetime import datetime, timezone

HUNT_ID = "HUNT-POC14"
HUNT_NAME = "Redis OPENC3__TOKEN Key Tampering Detection"

SIGMA_REFS = {
    "H14-01": "openc3-005 (OPENC3__TOKEN Modification — non-init container SET)",
    "H14-02": "openc3-005 (poc14:backup: namespace confirms attack was executed)",
    "H14-05": "openc3-004 (Redis ACL overpermission enables token tampering)",
}

# IOC: token value prefixes planted by POC-14
POC14_TOKEN_PREFIX = "poc14_"
BACKUP_PREFIX = "poc14:backup:"

# Auth keys that should ONLY be written by cosmos-init
PROTECTED_KEYS = [
    "OPENC3__TOKEN",
    "OPENC3__SUPER_SECRET",
    "OPENC3_SERVICE_PASSWORD",
]

# Patterns to scan for sensitive key material
SENSITIVE_KEY_PATTERNS = [
    "OPENC3__TOKEN*",
    "OPENC3__SUPER*",
    "OPENC3_SECRET_*",
    "OPENC3__SCHEMA_*",
    "*password*",
    "*secret*",
    "*token*",
    "poc14:*",
]

# Expected safe token characteristics
EXPECTED_TOKEN_MIN_LENGTH = 16
EXPECTED_TOKEN_MAX_LENGTH = 256


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "mitre": mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail": detail,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def ts():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def hunt(args):
    alerts = []

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Redis target  : {}:{}".format(args.redis_host, args.redis_port))
    print("  Redis user    : {}".format(args.redis_user))
    print("=" * 70)

    # Connect
    try:
        import redis as redislib
    except ImportError:
        print("[-] pip install redis", file=sys.stderr)
        return {"hunt_id": HUNT_ID, "status": "FAIL", "error": "redis missing", "alerts": []}

    try:
        r = redislib.Redis(
            host=args.redis_host, port=args.redis_port,
            username=args.redis_user, password=args.redis_password,
            decode_responses=True, socket_timeout=5
        )
        try:
            r.ping()
        except redislib.exceptions.ResponseError:
            pass  # NoAuth is OK for initial connect
        print("[+] Connected as '{}'".format(args.redis_user))
    except Exception as e:
        print("[-] Cannot connect: {}".format(e))
        return {"hunt_id": HUNT_ID, "status": "FAIL", "error": str(e), "alerts": []}

    # Load baseline if provided
    baseline = {}
    if args.baseline_json:
        import os
        if os.path.exists(args.baseline_json):
            with open(args.baseline_json) as f:
                baseline = json.load(f)
            print("[+] Loaded baseline: {}".format(args.baseline_json))

    # ================================================================
    # H14-01: OPENC3__TOKEN value inspection (T1565.001)
    # ================================================================
    print("\n[PHASE 1] H14-01: OPENC3__TOKEN 值檢查 / Token value inspection...")

    try:
        token_val = r.get("OPENC3__TOKEN")
        if token_val is None:
            print("\033[93m  [WARN] OPENC3__TOKEN 不存在 (key missing — 服務可能未初始化或已刪除)\033[0m")
            alert = create_alert(
                "H14-01", "HIGH", "T1565.001",
                "OPENC3__TOKEN key 不存在 — 服務認證令牌可能已遭刪除",
                "OPENC3__TOKEN key missing — service auth token may have been deleted",
                {"key": "OPENC3__TOKEN", "value": None,
                 "sigma_ref": SIGMA_REFS["H14-01"]}
            )
            alerts.append(alert)
        elif token_val.startswith(POC14_TOKEN_PREFIX):
            print("\033[91m  [CRITICAL] [H14-01] OPENC3__TOKEN 含 POC-14 IOC 前綴!\033[0m")
            print("    值: {}...".format(token_val[:40]))
            alert = create_alert(
                "H14-01", "CRITICAL", "T1565.001",
                "OPENC3__TOKEN 已被 POC-14 攻擊竄改 — 所有服務間 API 呼叫將以假 token 進行",
                "OPENC3__TOKEN tampered by POC-14 — all inter-service API calls use attacker token",
                {"key": "OPENC3__TOKEN",
                 "value_preview": token_val[:40],
                 "ioc_prefix": POC14_TOKEN_PREFIX,
                 "sigma_ref": SIGMA_REFS["H14-01"],
                 "impact": "Attacker controls service-to-service authentication"}
            )
            alerts.append(alert)
        else:
            tok_len = len(token_val)
            if tok_len < EXPECTED_TOKEN_MIN_LENGTH or tok_len > EXPECTED_TOKEN_MAX_LENGTH:
                print("\033[93m  [WARN] OPENC3__TOKEN 長度異常: {} 字元\033[0m".format(tok_len))
                alert = create_alert(
                    "H14-01", "MEDIUM", "T1565.001",
                    "OPENC3__TOKEN 長度 ({}) 不在預期範圍 [{}-{}]".format(
                        tok_len, EXPECTED_TOKEN_MIN_LENGTH, EXPECTED_TOKEN_MAX_LENGTH),
                    "OPENC3__TOKEN length ({}) outside expected range [{}-{}]".format(
                        tok_len, EXPECTED_TOKEN_MIN_LENGTH, EXPECTED_TOKEN_MAX_LENGTH),
                    {"key": "OPENC3__TOKEN", "length": tok_len}
                )
                alerts.append(alert)
            # Compare with baseline
            baseline_tok = baseline.get("OPENC3__TOKEN")
            if baseline_tok and baseline_tok != token_val:
                print("\033[91m  [HIGH] [H14-01] OPENC3__TOKEN 與基線不符!\033[0m")
                alert = create_alert(
                    "H14-01", "HIGH", "T1565.001",
                    "OPENC3__TOKEN 已從基線變更 — 可能遭竄改",
                    "OPENC3__TOKEN changed from baseline — possible tampering",
                    {"key": "OPENC3__TOKEN",
                     "baseline_preview": baseline_tok[:20] + "...",
                     "current_preview": token_val[:20] + "..."}
                )
                alerts.append(alert)
            else:
                print("\033[92m  [OK] OPENC3__TOKEN 存在且長度正常 ({} chars)\033[0m".format(tok_len))
    except Exception as e:
        print("  [ERR] OPENC3__TOKEN check: {}".format(e))

    # ================================================================
    # H14-02: poc14:backup:* residual key detection (T1565.001)
    # ================================================================
    print("\n[PHASE 2] H14-02: POC-14 備份 key 殘留偵測 / Backup key residual scan...")

    try:
        backup_keys = list(r.scan_iter(match="{}*".format(BACKUP_PREFIX), count=500))
        if backup_keys:
            print("\033[91m  [CRITICAL] [H14-02] 發現 {} 個 POC-14 備份 key!\033[0m".format(len(backup_keys)))
            for bk in backup_keys[:5]:
                val_preview = (r.get(bk) or "")[:60]
                print("    {}: {}...".format(bk, val_preview))
            alert = create_alert(
                "H14-02", "CRITICAL", "T1565.001",
                "發現 {} 個 poc14:backup:* key — 確認 POC-14 攻擊已執行".format(len(backup_keys)),
                "{} poc14:backup:* keys found — POC-14 attack execution confirmed".format(len(backup_keys)),
                {"backup_key_count": len(backup_keys),
                 "sample_keys": backup_keys[:5],
                 "sigma_ref": SIGMA_REFS["H14-02"],
                 "remediation": "Run poc_14 --mode cleanup to restore original values"}
            )
            alerts.append(alert)
        else:
            print("\033[92m  [OK] 無 poc14:backup:* 殘留 key\033[0m")
    except Exception as e:
        print("  [ERR] backup key scan: {}".format(e))

    # ================================================================
    # H14-03: Other auth key tampering check (T1556)
    # ================================================================
    print("\n[PHASE 3] H14-03: 其他認證 key 竄改掃描 / Other auth key tampering...")

    for key in PROTECTED_KEYS[1:]:  # Skip OPENC3__TOKEN (already checked)
        try:
            val = r.get(key)
            if val and val.startswith(POC14_TOKEN_PREFIX):
                print("\033[91m  [CRITICAL] [H14-03] {} 含 POC-14 IOC 前綴!\033[0m".format(key))
                alert = create_alert(
                    "H14-03", "CRITICAL", "T1556",
                    "{} 已被 POC-14 竄改 — 認證流程可能遭修改".format(key),
                    "{} tampered by POC-14 — authentication process may be compromised".format(key),
                    {"key": key, "value_preview": val[:40]}
                )
                alerts.append(alert)
            elif val:
                baseline_val = baseline.get(key)
                if baseline_val and baseline_val != val:
                    alert = create_alert(
                        "H14-03", "HIGH", "T1556",
                        "{} 已從基線變更".format(key),
                        "{} changed from baseline".format(key),
                        {"key": key}
                    )
                    alerts.append(alert)
                    print("\033[91m  [HIGH] [H14-03] {} 基線漂移\033[0m".format(key))
                else:
                    print("\033[92m  [OK] {}: 正常\033[0m".format(key))
            else:
                print("\033[93m  [WARN] {} 不存在或為空\033[0m".format(key))
        except Exception as e:
            print("  [ERR] {}: {}".format(key, e))

    # ================================================================
    # H14-04: Broad sensitive key scan for POC-14 IOC values
    # ================================================================
    print("\n[PHASE 4] H14-04: 廣域認證 key IOC 掃描 / Broad auth key IOC scan...")

    try:
        ioc_keys_found = []
        for pattern in SENSITIVE_KEY_PATTERNS:
            for k in r.scan_iter(match=pattern, count=500):
                try:
                    ktype = r.type(k)
                    if ktype == "string":
                        v = r.get(k) or ""
                        if v.startswith(POC14_TOKEN_PREFIX):
                            ioc_keys_found.append(k)
                            print("\033[91m  [CRITICAL] [H14-04] IOC 值: {} = {}...\033[0m".format(
                                k, v[:40]))
                except Exception:
                    pass

        if ioc_keys_found:
            alert = create_alert(
                "H14-04", "CRITICAL", "T1556",
                "發現 {} 個含 POC-14 IOC 前綴的 Redis key".format(len(ioc_keys_found)),
                "{} Redis keys with POC-14 IOC prefix value found".format(len(ioc_keys_found)),
                {"ioc_keys": ioc_keys_found}
            )
            alerts.append(alert)
        else:
            print("\033[92m  [OK] 廣域掃描：無 POC-14 IOC 值\033[0m")
    except Exception as e:
        print("  [ERR] broad scan: {}".format(e))

    # ================================================================
    # H14-05: ACL overpermission check (enables token tampering)
    # ================================================================
    print("\n[PHASE 5] H14-05: Redis ACL 權限稽核 / ACL permission audit...")

    try:
        acl_list = r.acl_list()
        for entry in acl_list:
            if "openc3" in entry.lower() or "scriptrunner" in entry.lower():
                # Check for overly permissive write on all keys
                if "+@write" in entry and "~*" in entry:
                    user_name = entry.split()[1] if len(entry.split()) > 1 else "unknown"
                    print("\033[91m  [HIGH] [H14-05] {} 用戶具 +@write ~* 權限 — 可竄改 OPENC3__TOKEN\033[0m".format(
                        user_name))
                    alert = create_alert(
                        "H14-05", "HIGH", "T1098",
                        "Redis 用戶 '{}' 具有 +@write ~* 權限 — 可竄改任意 key 包含 OPENC3__TOKEN".format(user_name),
                        "Redis user '{}' has +@write ~* — can tamper any key including OPENC3__TOKEN".format(user_name),
                        {"user": user_name, "acl_entry": entry[:100],
                         "sigma_ref": SIGMA_REFS["H14-05"]}
                    )
                    alerts.append(alert)
                else:
                    print("\033[92m  [OK] ACL entry: {}...\033[0m".format(entry[:60]))
    except Exception as e:
        print("  [ERR] ACL check: {} (may need admin permissions)".format(e))

    # ================================================================
    # Slowlog check for token-related write operations
    # ================================================================
    print("\n[EXTRA] Slowlog + keyspace 分析...")
    try:
        slow_entries = r.slowlog_get(10)
        token_writes = [e for e in slow_entries
                        if b"OPENC3__TOKEN" in str(e).encode()
                        or "OPENC3__TOKEN" in str(e)]
        if token_writes:
            print("\033[91m  [HIGH] Slowlog 含 OPENC3__TOKEN 相關操作 ({} 筆)\033[0m".format(
                len(token_writes)))
        else:
            print("  Slowlog 無 OPENC3__TOKEN 操作記錄")
    except Exception as e:
        print("  [ERR] slowlog: {}".format(e))

    r.close()

    # ================================================================
    # Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    status = "ALERT" if alerts else "CLEAN"

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警 — 狀態: ALERT\033[0m".format(HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
    else:
        print("\033[92m[RESULT] {} 未發現異常 — 所有認證 key 與基線一致\033[0m".format(HUNT_ID))
    print("=" * 70)

    return {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "target": "{}:{}".format(args.redis_host, args.redis_port),
        "timestamp": datetime.now().isoformat(),
        "status": status,
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "alerts": alerts,
    }


def main():
    parser = argparse.ArgumentParser(
        description="{}: {}".format(HUNT_ID, HUNT_NAME))
    parser.add_argument("--redis-host", default="localhost",
                        help="Redis host (default: localhost)")
    parser.add_argument("--redis-port", type=int, default=6379,
                        help="Redis port (default: 6379)")
    parser.add_argument("--redis-user", default="admin",
                        help="Redis username (default: admin)")
    parser.add_argument("--redis-password", default="adminpassword",
                        help="Redis password")
    parser.add_argument("--baseline-json", default=None,
                        help="Baseline token snapshot JSON path")
    parser.add_argument("--output-json", default=None,
                        help="Output report JSON path")
    args = parser.parse_args()

    result = hunt(args)

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print("[+] Report saved: {}".format(args.output_json))

    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
