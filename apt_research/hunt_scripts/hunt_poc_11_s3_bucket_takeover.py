#!/usr/bin/env python3
"""
HUNT-POC11: S3 Bucket Takeover + Log Deletion Detection
S3 Bucket 接管 + 日誌刪除偵測
====================================================================

對應攻擊: POC-11 (C-03 + C-10) Versitygw/Minio Bucket Takeover + Log Deletion
MITRE ATT&CK: T1078.001, T1530, T1485, T1565.001, T1554, T1070.002

Sigma Rule References:
  openc3-005 (OPENC3__TOKEN Modification)
  fs-001     (Suspicious Plugin .gem File)

偵測項目:
  H11-01: 預設憑證仍可存取 S3 端點 (T1078.001)
  H11-02: tools bucket 中存在惡意 HTML/JS 物件 (T1554)
  H11-03: logs bucket 無 Object Lock / 版本控管 (T1485/C-10)
  H11-04: poc11:* 殘留物件或 canary key 偵測 (T1565.001)
  H11-05: config bucket 含敏感憑證資訊 (T1530)
  H11-06: logs bucket 物件近期異常刪除/覆寫 (T1070.002)

Usage:
  python3 hunt_poc_11_s3_bucket_takeover.py --endpoint http://127.0.0.1:9000
  python3 hunt_poc_11_s3_bucket_takeover.py --endpoint http://127.0.0.1:9000 \\
      --output-json hunt_poc11_result.json
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

HUNT_ID = "HUNT-POC11"
HUNT_NAME = "S3 Bucket Takeover + Log Deletion Detection"

# IOC: known-bad object key patterns planted by POC-11
POC11_IOC_KEY_PATTERNS = [
    r"poc11/",
    r"poc11_decoy_log_",
    r"poc11_",
    r"poisoned_beacon",
    r"__poc11_",
]

# Sigma rule reference: openc3-005 / fs-001
SIGMA_REFS = {
    "H11-02": "fs-001 (Suspicious Plugin .gem in tools bucket — adapted for S3)",
    "H11-03": "openc3-005 adapted — absence of Object Lock enables log destruction (C-10)",
}

SUSPICIOUS_CONTENT_PATTERNS = [
    b"poc11",
    b"__poc11_xss__",
    b"poisoned_beacon",
    b"document.cookie",
    b"fetch('/__poc",
]

DEFAULT_CREDS = [
    ("openc3bucket", "openc3bucketpassword"),
    ("minioadmin", "minioadmin"),
    ("admin", "password"),
]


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


def _make_client(endpoint, access_key, secret_key, region="us-east-1"):
    try:
        import boto3
        from botocore.client import Config
    except ImportError:
        print("[!] pip install boto3", file=sys.stderr)
        sys.exit(1)
    import warnings
    warnings.filterwarnings("ignore")
    return boto3.client(
        "s3", endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
        config=Config(signature_version="s3v4",
                      s3={"addressing_style": "path"}),
        verify=False,
    )


def hunt(args):
    alerts = []

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Target endpoint : {}".format(args.endpoint))
    print("  Access key      : {}".format(args.access_key))
    print("=" * 70)

    try:
        from botocore.exceptions import ClientError, EndpointConnectionError
    except ImportError:
        print("[-] boto3 not available; install with: pip install boto3")
        return {"hunt_id": HUNT_ID, "status": "FAIL", "error": "boto3 missing", "alerts": []}

    # ================================================================
    # H11-01: Default credentials check (T1078.001)
    # ================================================================
    print("\n[PHASE 1] H11-01: 預設憑證測試 / Default credential probe...")

    s3 = None
    authed_cred = None

    creds_to_try = [(args.access_key, args.secret_key)] + [
        (ak, sk) for ak, sk in DEFAULT_CREDS
        if (ak, sk) != (args.access_key, args.secret_key)
    ]

    for ak, sk in creds_to_try:
        try:
            client = _make_client(args.endpoint, ak, sk)
            r = client.list_buckets()
            buckets = [b["Name"] for b in r.get("Buckets", [])]
            authed_cred = (ak, sk)
            s3 = client
            print("\033[91m  [ALERT] 憑證 '{}' 成功認證 — 發現 {} 個 bucket: {}\033[0m".format(
                ak, len(buckets), buckets))
            if (ak, sk) in DEFAULT_CREDS:
                alert = create_alert(
                    "H11-01", "CRITICAL", "T1078.001",
                    "預設 S3 憑證仍有效 — 任何容器可完整控制 bucket",
                    "Default S3 credentials still valid — any container has full bucket control",
                    {"access_key": ak, "buckets": buckets,
                     "endpoint": args.endpoint,
                     "sigma_ref": "T1078.001 Default Accounts"}
                )
                alerts.append(alert)
                print("    → C-03 確認：預設憑證未修改".format(ak))
            else:
                print("\033[93m  [WARN] 自訂憑證成功 — 請確認是否為授權存取\033[0m")
            break
        except Exception as e:
            print("  [--] {} 認證失敗: {}".format(ak, str(e)[:60]))

    if s3 is None:
        print("\033[92m  [OK] 所有測試憑證均被拒絕\033[0m")
        return _build_result(alerts, args, "CLEAN")

    # ================================================================
    # H11-02: tools bucket — malicious content check (T1554)
    # ================================================================
    print("\n[PHASE 2] H11-02: tools bucket 惡意內容掃描 / Malicious content scan...")

    if "tools" in buckets:
        try:
            paginator = s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket="tools", MaxKeys=500):
                for obj in page.get("Contents", []) or []:
                    key = obj["Key"]
                    # Check for IOC key patterns
                    for pat in POC11_IOC_KEY_PATTERNS:
                        if re.search(pat, key, re.IGNORECASE):
                            alert = create_alert(
                                "H11-02", "CRITICAL", "T1554",
                                "tools bucket 發現 POC-11 IOC 物件 — 可能植入惡意 JS",
                                "POC-11 IOC object found in tools bucket — possible JS injection",
                                {"bucket": "tools", "key": key,
                                 "size": obj.get("Size"),
                                 "last_modified": str(obj.get("LastModified")),
                                 "sigma_ref": SIGMA_REFS["H11-02"]}
                            )
                            alerts.append(alert)
                            print("\033[91m  [CRITICAL] [H11-02] IOC key in tools: {}\033[0m".format(key))
                            break
                    # Sample content of HTML/JS files for suspicious patterns
                    if key.lower().endswith((".html", ".js", ".htm")) and obj.get("Size", 0) < 50000:
                        try:
                            body = s3.get_object(Bucket="tools", Key=key)["Body"].read(4096)
                            for pat in SUSPICIOUS_CONTENT_PATTERNS:
                                if pat in body:
                                    alert = create_alert(
                                        "H11-02", "CRITICAL", "T1554",
                                        "tools bucket HTML/JS 含可疑 payload 內容",
                                        "Suspicious payload content detected in tools bucket HTML/JS",
                                        {"bucket": "tools", "key": key,
                                         "matched_pattern": pat.decode(errors="replace"),
                                         "preview": body[:200].decode(errors="replace")}
                                    )
                                    alerts.append(alert)
                                    print("\033[91m  [CRITICAL] [H11-02] Suspicious content in {}: pattern '{}'\033[0m".format(
                                        key, pat.decode(errors="replace")))
                                    break
                        except Exception:
                            pass
        except Exception as e:
            print("  [ERR] tools bucket scan: {}".format(e))
    else:
        print("  [--] tools bucket not found — skipping H11-02")

    # ================================================================
    # H11-03: Object Lock / Versioning absence (T1485 / C-10)
    # ================================================================
    print("\n[PHASE 3] H11-03: Object Lock/Versioning 狀態 / C-10 WORM check...")

    for bkt in buckets:
        try:
            v = s3.get_bucket_versioning(Bucket=bkt)
            status = v.get("Status", "Disabled")
            if status not in ("Enabled", "Suspended"):
                print("\033[93m  [HIGH] [H11-03] {} versioning: {} (非啟用狀態)\033[0m".format(bkt, status))
                if bkt == "logs":
                    alert = create_alert(
                        "H11-03", "HIGH", "T1485",
                        "logs bucket 版本控管未啟用 — 日誌可被靜默刪除/覆寫 (C-10)",
                        "logs bucket versioning disabled — logs can be silently deleted/overwritten (C-10)",
                        {"bucket": bkt, "versioning_status": status,
                         "sigma_ref": SIGMA_REFS["H11-03"],
                         "finding": "C-10 WORM absence confirmed"}
                    )
                    alerts.append(alert)
            else:
                print("\033[92m  [OK] {} versioning: {}\033[0m".format(bkt, status))
        except Exception as e:
            print("  [ERR] versioning check {}: {}".format(bkt, e))

        try:
            s3.get_object_lock_configuration(Bucket=bkt)
            print("\033[92m  [OK] {} Object Lock: ENABLED\033[0m".format(bkt))
        except Exception as e:
            code = str(e)
            if "ObjectLockConfigurationNotFoundError" in code or "NoSuchObjectLockConfiguration" in code:
                print("\033[93m  [WARN] [H11-03] {} Object Lock: DISABLED\033[0m".format(bkt))
                if bkt == "logs":
                    alert = create_alert(
                        "H11-03", "CRITICAL", "T1485",
                        "logs bucket Object Lock 完全未設定 — 日誌可被任意刪除",
                        "logs bucket Object Lock not configured — logs can be arbitrarily deleted",
                        {"bucket": bkt, "object_lock": "disabled",
                         "impact": "No compliance-mode retention enforced"}
                    )
                    alerts.append(alert)

    # ================================================================
    # H11-04: POC-11 residual IOC keys scan (T1565.001)
    # ================================================================
    print("\n[PHASE 4] H11-04: IOC 殘留物件掃描 / Residual IOC object scan...")

    for bkt in buckets:
        try:
            paginator = s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bkt, MaxKeys=1000):
                for obj in page.get("Contents", []) or []:
                    key = obj["Key"]
                    for pat in POC11_IOC_KEY_PATTERNS:
                        if re.search(pat, key, re.IGNORECASE):
                            alert = create_alert(
                                "H11-04", "HIGH", "T1565.001",
                                "發現 POC-11 IOC 殘留 key: s3://{}/{}".format(bkt, key),
                                "POC-11 IOC residual key found: s3://{}/{}".format(bkt, key),
                                {"bucket": bkt, "key": key,
                                 "size": obj.get("Size"),
                                 "last_modified": str(obj.get("LastModified"))}
                            )
                            alerts.append(alert)
                            print("\033[91m  [HIGH] [H11-04] IOC residual: s3://{}/{}\033[0m".format(bkt, key))
                            break
        except Exception as e:
            print("  [ERR] scan {}: {}".format(bkt, e))

    # ================================================================
    # H11-05: config bucket sensitive data exposure (T1530)
    # ================================================================
    print("\n[PHASE 5] H11-05: config bucket 敏感資料暴露 / Sensitive data exposure...")

    SECRET_PATTERNS = [re.compile(p, re.IGNORECASE) for p in [
        r"password", r"secret", r"token", r"access_key", r"api_key", r"private_key"
    ]]
    if "config" in buckets:
        try:
            found_count = 0
            paginator = s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket="config", MaxKeys=200):
                for obj in page.get("Contents", []) or []:
                    key = obj["Key"]
                    if obj.get("Size", 0) < 256 * 1024:
                        try:
                            body = s3.get_object(Bucket="config", Key=key)["Body"].read(512)
                            for pat in SECRET_PATTERNS:
                                if pat.search(body.decode(errors="replace")):
                                    found_count += 1
                                    print("\033[93m  [MEDIUM] [H11-05] config/{} 可能含敏感資料\033[0m".format(key))
                                    break
                        except Exception:
                            pass
            if found_count > 0:
                alert = create_alert(
                    "H11-05", "HIGH", "T1530",
                    "config bucket 含 {} 個可能敏感物件 — 已可被攻擊者存取".format(found_count),
                    "{} potentially sensitive objects in config bucket — accessible to attacker".format(found_count),
                    {"bucket": "config", "sensitive_object_count": found_count,
                     "access_key_used": authed_cred[0] if authed_cred else "N/A"}
                )
                alerts.append(alert)
            else:
                print("\033[92m  [OK] config bucket — 無明顯敏感憑證檔案\033[0m")
        except Exception as e:
            print("  [ERR] config bucket scan: {}".format(e))
    else:
        print("  [--] config bucket not found — skipping H11-05")

    # ================================================================
    # H11-06: logs bucket anomalous deletion indicators (T1070.002)
    # ================================================================
    print("\n[PHASE 6] H11-06: logs bucket 刪除痕跡偵測 / Deletion indicator check...")

    if "logs" in buckets:
        try:
            # Count objects and check for suspiciously low count
            result = s3.list_objects_v2(Bucket="logs", MaxKeys=1000)
            count = result.get("KeyCount", 0)
            print("  logs bucket 物件數: {}".format(count))
            if count == 0:
                alert = create_alert(
                    "H11-06", "CRITICAL", "T1070.002",
                    "logs bucket 完全空白 — 可能所有日誌已遭刪除",
                    "logs bucket completely empty — all logs may have been deleted",
                    {"bucket": "logs", "object_count": 0,
                     "indicator": "C-10 WORM absence enables silent wipe"}
                )
                alerts.append(alert)
                print("\033[91m  [CRITICAL] [H11-06] logs bucket is EMPTY — possible log wipe!\033[0m")
            else:
                print("\033[92m  [OK] logs bucket 有 {} 個物件\033[0m".format(count))
        except Exception as e:
            print("  [ERR] logs bucket check: {}".format(e))
    else:
        print("  [--] logs bucket not found — skipping H11-06")

    # ================================================================
    # Summary
    # ================================================================
    return _build_result(alerts, args)


def _build_result(alerts, args, force_status=None):
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    status = force_status or ("ALERT" if alerts else "CLEAN")

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警 — 狀態: ALERT\033[0m".format(HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
    else:
        print("\033[92m[RESULT] {} 未發現異常 — 狀態: CLEAN\033[0m".format(HUNT_ID))
    print("=" * 70)

    return {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "target_endpoint": getattr(args, "endpoint", "N/A"),
        "timestamp": datetime.now().isoformat(),
        "status": status,
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "alerts": alerts,
    }


def main():
    parser = argparse.ArgumentParser(
        description="{}: {}".format(HUNT_ID, HUNT_NAME))
    parser.add_argument("--endpoint", default="http://127.0.0.1:9000",
                        help="S3 endpoint URL (default: http://127.0.0.1:9000)")
    parser.add_argument("--access-key", default="openc3bucket",
                        help="S3 access key")
    parser.add_argument("--secret-key", default="openc3bucketpassword",
                        help="S3 secret key")
    parser.add_argument("--region", default="us-east-1")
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
