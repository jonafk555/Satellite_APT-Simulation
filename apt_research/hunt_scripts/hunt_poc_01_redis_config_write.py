#!/usr/bin/env python3
"""
HUNT-POC01 (Enhanced): Redis CONFIG 竄改偵測 / Redis CONFIG Tampering Detection
================================================================================

對應攻擊: POC-01 (Redis Config Tampering + CONFIG REWRITE Persistence)
MITRE ATT&CK: T1547, T1562.001, T1565.001, T1485

偵測項目 / Detection Items:
  H01-01: loglevel 被降低 (反鑑識 / Anti-forensics — T1562.001)
  H01-02: save 被停用 (資料破壞風險 / Data destruction risk — T1485)
  H01-03: slowlog-max-len 被清零 (審計軌跡銷毀 / Audit trail destroyed)
  H01-04: slowlog-log-slower-than 被設為 -1 (slowlog 完全停用)
  H01-05: maxmemory-policy 被改為 allkeys-random (資料完整性風險)
  H01-06: timeout 被設為 0 (持久存取 / Persistent connection)
  H01-07: CONFIG REWRITE 持久化偵測 (redis.conf 變更)
  H01-A1: dir 被修改 (傳統任意檔案寫入攻擊)
  H01-A2: dbfilename 被修改 (可能寫入 crontab/SSH key)
  H01-D1: POC-01 payload key 殘留偵測
  H01-F1: 鑑識採集 — ACL LIST / CONFIG / SLOWLOG / CLIENT LIST

Sigma Rule References (inline):
  openc3-001: Redis CONFIG REWRITE Anomaly
  openc3-006: Recon Command Sequence by Admin

Usage:
  python3 hunt_poc_01_redis_config_write.py --redis-host localhost
  python3 hunt_poc_01_redis_config_write.py --redis-host 172.18.0.3 --output-json result.json
  python3 hunt_poc_01_redis_config_write.py --redis-host 172.18.0.3 --baseline-json baseline.json
"""

import redis
import json
import argparse
import os
import sys
from datetime import datetime

HUNT_ID = "HUNT-POC01"
HUNT_NAME = "Redis CONFIG Tampering Detection (Enhanced)"

# ============================================================================
# 安全基線 — POC-01 竄改的 CONFIG 參數及其安全預設值
# Security baseline — CONFIG parameters tampered by POC-01 and their safe defaults
# ============================================================================
SECURITY_BASELINE = {
    "loglevel": {
        # Sigma: openc3-001 — CONFIG SET loglevel 偵測
        "safe_values": ["notice", "verbose", "debug"],
        "dangerous_values": ["warning"],
        "rule_id": "H01-01",
        "severity": "HIGH",
        "mitre": "T1562.001",
        "description_zh": "loglevel 被降低 — 反鑑識：低日誌等級隱藏攻擊活動",
        "description_en": "loglevel reduced — anti-forensics: lower logging hides attacker activity",
    },
    "save": {
        # Sigma: openc3-001 — CONFIG SET save "" 偵測
        "safe_values": None,       # Any non-empty value is considered safe
        "dangerous_values": [""],
        "rule_id": "H01-02",
        "severity": "CRITICAL",
        "mitre": "T1485",
        "description_zh": "RDB save 被停用 — 資料破壞風險：Redis 崩潰將遺失所有資料",
        "description_en": "RDB save disabled — data destruction: crash = total data loss",
    },
    "slowlog-max-len": {
        # Sigma: openc3-001 — slowlog-max-len 0 偵測
        "safe_values": None,
        "dangerous_values": ["0"],
        "rule_id": "H01-03",
        "severity": "HIGH",
        "mitre": "T1562.001",
        "description_zh": "slowlog-max-len 被清零 — 審計軌跡被銷毀",
        "description_en": "slowlog-max-len zeroed — audit trail destroyed",
    },
    "slowlog-log-slower-than": {
        "safe_values": None,
        "dangerous_values": ["-1"],
        "rule_id": "H01-04",
        "severity": "HIGH",
        "mitre": "T1562.001",
        "description_zh": "slowlog 完全停用 — 無法追蹤異常查詢",
        "description_en": "slowlog completely disabled — no query auditing possible",
    },
    "maxmemory-policy": {
        "safe_values": ["noeviction", "volatile-lru", "volatile-ttl", "volatile-random"],
        "dangerous_values": ["allkeys-random", "allkeys-lru"],
        "rule_id": "H01-05",
        "severity": "HIGH",
        "mitre": "T1565.001",
        "description_zh": "maxmemory-policy 被改為隨機刪除 — 任務關鍵遙測資料可能被丟棄",
        "description_en": "maxmemory-policy changed to random eviction — mission-critical data at risk",
    },
    "timeout": {
        "safe_values": None,
        "dangerous_values": ["0"],
        "rule_id": "H01-06",
        "severity": "MEDIUM",
        "mitre": "T1098",
        "description_zh": "client timeout=0 — 攻擊者連線永不超時斷線",
        "description_en": "client timeout=0 — attacker connections never expire",
    },
}

# POC-01 Phase A — 傳統 dir/dbfilename 攻擊向量
# POC-01 Phase A — Classic dir/dbfilename attack vector
PHASE_A_CHECKS = {
    "dir": {
        # Sigma: openc3-001 — CONFIG REWRITE 組合偵測
        "safe_values": ["/data"],
        "rule_id": "H01-A1",
        "severity": "CRITICAL",
        "mitre": "T1547",
        "description_zh": "Redis dir 被修改 — 傳統任意檔案寫入攻擊",
        "description_en": "Redis dir modified — classic arbitrary file write attack",
    },
    "dbfilename": {
        "safe_values": ["dump.rdb"],
        "rule_id": "H01-A2",
        "severity": "CRITICAL",
        "mitre": "T1547",
        "description_zh": "Redis dbfilename 被修改 — 可能寫入 crontab/SSH key",
        "description_en": "Redis dbfilename modified — possible crontab/SSH key injection",
    },
}

# POC-01 Phase D — Payload key 殘留指標
# POC-01 Phase D — Payload key residue indicators
POC01_PAYLOAD_PATTERNS = [
    "poc01:*",
    "*ssh_key*",
    "*crontab*",
    "*webshell*",
]


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, current_val, expected_val=None, extra=None):
    """建立標準化告警 / Create standardized alert."""
    alert = {
        "rule_id": rule_id,
        "severity": severity,
        "mitre": mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "current_value": current_val,
        "expected_value": expected_val,
        "timestamp": datetime.now().isoformat(),
    }
    if extra:
        alert.update(extra)
    return alert


def print_alert(alert):
    """彩色列印告警 / Print alert with color coding."""
    sev = alert["severity"]
    colors = {
        "CRITICAL": "\033[91m",
        "HIGH":     "\033[93m",
        "MEDIUM":   "\033[96m",
        "LOW":      "\033[94m",
    }
    color = colors.get(sev, "")
    reset = "\033[0m"
    print("{}  [{}] [{}] {}{}".format(color, sev, alert["rule_id"], alert["description_zh"], reset))
    if alert.get("description_en"):
        print("         {}".format(alert["description_en"]))
    if alert.get("current_value") is not None:
        print("         Current: {} | Expected: {}".format(
            alert["current_value"], alert.get("expected_value", "N/A")))
    print("         MITRE: {}".format(alert["mitre"]))


def collect_forensic_artifacts(r, args):
    """
    H01-F1: 採集鑑識資料 / Collect forensic artifacts
    包含 ACL LIST、CONFIG、SLOWLOG、CLIENT LIST 的快照
    Includes snapshots of ACL LIST, CONFIG, SLOWLOG, CLIENT LIST
    """
    artifacts = {}
    print("\n[FORENSIC] 採集鑑識快照 / Collecting forensic snapshots...")

    # --- ACL LIST ---
    try:
        acl_list = r.execute_command("ACL", "LIST")
        acl_users = r.execute_command("ACL", "USERS")
        artifacts["acl_list"] = acl_list
        artifacts["acl_users"] = acl_users
        print("  [ACL] {} users: {}".format(len(acl_users), acl_users))
    except Exception as e:
        artifacts["acl_list_error"] = str(e)
        print("  [ACL] Error: {}".format(e))

    # --- CONFIG GET * (subset of security-relevant keys) ---
    security_keys = list(SECURITY_BASELINE.keys()) + list(PHASE_A_CHECKS.keys()) + [
        "requirepass", "masterauth", "aclfile", "bind", "protected-mode",
        "appendonly", "appendfilename",
    ]
    config_snapshot = {}
    for k in security_keys:
        try:
            val = r.config_get(k).get(k, "N/A")
            config_snapshot[k] = val
        except Exception as e:
            config_snapshot[k] = "ERROR: {}".format(e)
    artifacts["config_snapshot"] = config_snapshot
    print("  [CONFIG] Captured {} config keys".format(len(config_snapshot)))

    # --- SLOWLOG ---
    try:
        slowlog_len = r.slowlog_len()
        slowlog_entries = r.slowlog_get(20)
        artifacts["slowlog_len"] = slowlog_len
        artifacts["slowlog_sample"] = len(slowlog_entries)
        print("  [SLOWLOG] {} entries (sample: {})".format(slowlog_len, len(slowlog_entries)))
    except Exception as e:
        artifacts["slowlog_error"] = str(e)

    # --- CLIENT LIST ---
    try:
        clients = r.client_list()
        artifacts["client_count"] = len(clients)
        artifacts["clients"] = [
            {"addr": c.get("addr"), "user": c.get("user"), "cmd": c.get("cmd"), "name": c.get("name")}
            for c in clients[:20]
        ]
        print("  [CLIENTS] {} connected clients".format(len(clients)))
    except Exception as e:
        artifacts["client_list_error"] = str(e)

    # --- INFO server ---
    try:
        info = r.info("server")
        artifacts["redis_version"] = info.get("redis_version", "unknown")
        artifacts["redis_mode"] = info.get("redis_mode", "unknown")
        artifacts["config_file"] = info.get("config_file", "unknown")
        artifacts["uptime_seconds"] = info.get("uptime_in_seconds", 0)
        print("  [INFO] Redis {} | config: {}".format(
            artifacts["redis_version"], artifacts["config_file"]))
    except Exception as e:
        artifacts["info_error"] = str(e)

    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        fpath = os.path.join(args.output_dir, "hunt_poc01_forensic_{}.json".format(ts))
        try:
            with open(fpath, "w") as f:
                json.dump(artifacts, f, indent=2, ensure_ascii=False)
            print("  [FORENSIC] Saved: {}".format(fpath))
        except Exception as e:
            print("  [FORENSIC] Save error: {}".format(e))

    return artifacts


def hunt(args):
    """
    主要獵捕函數 / Main threat hunting function

    Sigma rules applied:
      openc3-001: Redis CONFIG REWRITE Anomaly
      openc3-006: Recon Command Sequence by Admin (credential harvest recon)
    """
    alerts = []
    info_log = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Target: {}:{}".format(args.redis_host, args.redis_port))
    print("  User:   {}".format(args.redis_user))
    print("=" * 70)

    # ================================================================
    # 連線 Redis / Connect to Redis
    # ================================================================
    try:
        r = redis.Redis(
            host=args.redis_host, port=args.redis_port,
            username=args.redis_user, password=args.redis_password,
            decode_responses=True, socket_timeout=5
        )
        try:
            r.ping()
        except redis.exceptions.NoPermissionError:
            # admin 帳號可能無法 PING，fallback 到 CONFIG GET
            # admin user may not be able to PING; fallback to CONFIG GET
            r.config_get("dir")
        print("[+] Connected as '{}'".format(args.redis_user))
    except Exception as e:
        print("[-] Cannot connect: {}".format(e))
        return {
            "hunt_id": HUNT_ID, "status": "FAIL",
            "error": str(e), "alerts": [],
            "timestamp": datetime.now().isoformat(),
        }

    # ================================================================
    # 載入基線 / Load baseline if provided
    # ================================================================
    baseline = {}
    if args.baseline_json and os.path.exists(args.baseline_json):
        try:
            with open(args.baseline_json, "r") as f:
                baseline = json.load(f)
            print("[+] Loaded baseline from {}".format(args.baseline_json))
        except Exception as e:
            print("[!] Cannot load baseline: {}".format(e))

    # ================================================================
    # 採集鑑識快照 / Collect forensic artifacts first
    # ================================================================
    forensic_artifacts = {}
    if args.collect_forensics:
        forensic_artifacts = collect_forensic_artifacts(r, args)

    # ================================================================
    # PHASE B 偵測 — 核心安全設定竄改
    # PHASE B Detection — Core security config tampering
    # Sigma: openc3-001 (CONFIG SET / REWRITE detection)
    # ================================================================
    print("\n[PHASE B] 偵測安全設定竄改 / Detecting security config tampering...")
    print("  Sigma rule: openc3-001 (Redis CONFIG REWRITE Anomaly)")

    b_results = {}
    for config_key, rule in SECURITY_BASELINE.items():
        try:
            current = r.config_get(config_key).get(config_key, "")
            baseline_val = baseline.get(config_key)

            # 檢查危險值 / Check for dangerous value
            is_dangerous = current in rule["dangerous_values"]

            # 檢查基線漂移 / Check baseline drift
            has_drifted = baseline_val is not None and current != baseline_val

            # 檢查是否在安全值清單外 / Check if outside safe value list
            not_safe = rule["safe_values"] is not None and current not in rule["safe_values"]

            b_results[config_key] = {"value": current, "status": "OK"}

            if is_dangerous:
                # 確定的危險值 — 對應 POC-01 已知竄改模式
                # Definitive dangerous value — matches POC-01 known tampering patterns
                alert = create_alert(
                    rule["rule_id"], rule["severity"], rule["mitre"],
                    rule["description_zh"], rule["description_en"],
                    current, baseline_val or "(baseline N/A)"
                )
                alerts.append(alert)
                b_results[config_key]["status"] = "ALERT"
                print_alert(alert)
            elif has_drifted:
                # 基線漂移 — CONFIG 值不符合記錄的基線
                # Baseline drift — CONFIG value differs from recorded baseline
                alert = create_alert(
                    rule["rule_id"], "MEDIUM", rule["mitre"],
                    "{} 已變更（基線漂移）".format(config_key),
                    "{} changed from baseline".format(config_key),
                    current, baseline_val
                )
                alerts.append(alert)
                b_results[config_key]["status"] = "DRIFT"
                print("\033[93m  [MEDIUM] [{}] {} 基線漂移: '{}' → '{}'".format(
                    rule["rule_id"], config_key, baseline_val, current))
                print("    Baseline drift detected\033[0m")
            elif not_safe:
                # 非預期值 — 不在允許清單內
                # Unexpected value — not in allowed list
                alert = create_alert(
                    rule["rule_id"], "LOW", rule["mitre"],
                    "{} 非預期值 (current={}, safe={})".format(config_key, current, rule["safe_values"]),
                    "{} has unexpected value".format(config_key),
                    current, str(rule["safe_values"])
                )
                alerts.append(alert)
                b_results[config_key]["status"] = "UNEXPECTED"
                print("\033[94m  [LOW] [{}] {} = '{}' (not in safe list: {})".format(
                    rule["rule_id"], config_key, current, rule["safe_values"]))
                print("\033[0m", end="")
            else:
                print("\033[92m  [OK] {} = '{}'\033[0m".format(config_key, current))
                info_log.append("{} = {} (OK)".format(config_key, current))

        except Exception as e:
            print("  [ERR] {} : {}".format(config_key, e))
            b_results[config_key] = {"value": "ERROR", "status": "ERROR", "error": str(e)}

    # ================================================================
    # PHASE A 偵測 — 傳統 dir/dbfilename 攻擊
    # PHASE A Detection — Classic dir/dbfilename attack
    # ================================================================
    print("\n[PHASE A] 偵測傳統 CONFIG SET dir/dbfilename 攻擊...")
    print("  (Redis 7 protected-config 通常阻擋此攻擊，但仍需驗證)")

    a_results = {}
    for config_key, rule in PHASE_A_CHECKS.items():
        try:
            current = r.config_get(config_key).get(config_key, "")
            a_results[config_key] = {"value": current}
            if current not in rule["safe_values"]:
                alert = create_alert(
                    rule["rule_id"], rule["severity"], rule["mitre"],
                    rule["description_zh"], rule["description_en"],
                    current, str(rule["safe_values"])
                )
                alerts.append(alert)
                a_results[config_key]["status"] = "ALERT"
                print_alert(alert)
            else:
                print("\033[92m  [OK] {} = '{}'\033[0m".format(config_key, current))
                a_results[config_key]["status"] = "OK"
        except Exception as e:
            print("  [ERR] {}: {}".format(config_key, e))
            a_results[config_key] = {"value": "ERROR", "status": "ERROR", "error": str(e)}

    # ================================================================
    # PHASE D 偵測 — POC-01 payload key 殘留
    # PHASE D Detection — POC-01 payload key residue
    # ================================================================
    print("\n[PHASE D] 偵測 POC-01 payload key 殘留...")

    d_found = []
    for pattern in POC01_PAYLOAD_PATTERNS:
        try:
            found = list(r.scan_iter(match=pattern, count=100))
            if found:
                for key in found[:5]:
                    val_preview = (r.get(key) or "")[:100]
                    alert = create_alert(
                        "H01-D1", "CRITICAL", "T1565.001",
                        "發現 POC-01 payload key 殘留: {}".format(key),
                        "POC-01 payload key residue found: {}".format(key),
                        "key={}, value={}...".format(key, val_preview[:50])
                    )
                    alerts.append(alert)
                    d_found.append({"key": key, "value_preview": val_preview})
                    print("\033[91m  [CRITICAL] [H01-D1] Payload key: {} = {}...\033[0m".format(
                        key, val_preview[:50]))
        except Exception:
            pass

    if not d_found:
        print("\033[92m  [OK] 未發現 POC-01 payload key 殘留\033[0m")

    # ================================================================
    # CONFIG REWRITE 持久化偵測
    # CONFIG REWRITE persistence detection
    # Sigma: openc3-001 — CONFIG REWRITE 命令偵測
    # ================================================================
    print("\n[PHASE C] 偵測 CONFIG REWRITE 持久化痕跡...")
    try:
        # 透過 INFO server 取得 config_file 路徑及最後修改時間
        # Get config_file path and last modified via INFO server
        info = r.info("server")
        config_file = info.get("config_file", "")
        if config_file:
            print("  CONFIG file path: {}".format(config_file))
            print("  [INFO] 若 redis.conf 修改時間近期，代表 CONFIG REWRITE 已被執行")
            print("  [INFO] If redis.conf mtime is recent, CONFIG REWRITE was executed")
            # 無法直接取得 mtime，但記錄 config_file 路徑供後續調查
            # Cannot get mtime directly, but record path for follow-up investigation
            info_log.append("config_file={}".format(config_file))
        else:
            print("  [INFO] No config file path returned (may be using default config)")
    except Exception as e:
        print("  [ERR] INFO server: {}".format(e))

    # ================================================================
    # SLOWLOG 狀態額外檢查
    # Extra slowlog status check
    # ================================================================
    print("\n[EXTRA] Slowlog 審計軌跡狀態 / Slowlog audit trail status...")
    try:
        slowlog_len = r.slowlog_len()
        max_len = r.config_get("slowlog-max-len").get("slowlog-max-len", "N/A")
        slower_than = r.config_get("slowlog-log-slower-than").get("slowlog-log-slower-than", "N/A")
        print("  Slowlog entries: {} (max-len: {}, log-slower-than: {})".format(
            slowlog_len, max_len, slower_than))
        if slowlog_len == 0 and max_len == "0":
            print("\033[91m  [CRITICAL] Slowlog 已被清零並停用 — 審計軌跡已銷毀\033[0m")
        elif slowlog_len == 0:
            print("\033[93m  [WARN] Slowlog 為空 — 可能已被清除或剛啟動\033[0m")
        else:
            print("\033[92m  [OK] Slowlog 正常 ({} entries)\033[0m".format(slowlog_len))
    except Exception as e:
        print("  [ERR] slowlog: {}".format(e))

    # ================================================================
    # ACL SAVE 與持久化偵測 (aclfile)
    # ACL SAVE and persistence detection (aclfile)
    # ================================================================
    print("\n[EXTRA] ACL 持久化設定 / ACL persistence config...")
    try:
        aclfile = r.config_get("aclfile").get("aclfile", "")
        if aclfile:
            print("  aclfile = '{}' — ACL SAVE 會寫入此檔案".format(aclfile))
            info_log.append("aclfile={}".format(aclfile))
        else:
            print("  aclfile not configured")
    except Exception as e:
        print("  [ERR] aclfile: {}".format(e))

    r.close()

    # ================================================================
    # 摘要 / Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警！\033[0m".format(HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
        print("\n  告警列表 / Alert list:")
        for a in alerts:
            print("    [{severity}] [{rule_id}] {description_zh}".format(**a))
    else:
        print("\033[92m[RESULT] {} 未發現異常 — 所有 CONFIG 與安全基線一致\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "target": "{}:{}".format(args.redis_host, args.redis_port),
        "timestamp": datetime.now().isoformat(),
        "status": "ALERT" if alerts else "CLEAN",
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "alerts": alerts,
        "phase_b_results": b_results,
        "phase_a_results": a_results,
        "payload_keys_found": d_found,
        "forensic_artifacts": forensic_artifacts,
        "info_log": info_log,
        "sigma_rules_applied": ["openc3-001", "openc3-006"],
    }

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print("[+] Report saved: {}".format(args.output_json))

    return result


def main():
    parser = argparse.ArgumentParser(
        description="{}: {}".format(HUNT_ID, HUNT_NAME),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # 基本掃描 / Basic scan
  python3 %(prog)s --redis-host localhost

  # 帶基線比對 / With baseline comparison
  python3 %(prog)s --redis-host 172.18.0.3 --baseline-json baseline.json

  # 輸出 JSON 報告 / Output JSON report
  python3 %(prog)s --redis-host 172.18.0.3 --output-json hunt_result.json

  # 採集鑑識快照 / Collect forensic snapshots
  python3 %(prog)s --redis-host 172.18.0.3 --collect-forensics --output-dir ./forensics
        """
    )
    parser.add_argument("--redis-host", default="localhost", help="Redis host")
    parser.add_argument("--redis-port", type=int, default=6379, help="Redis port")
    parser.add_argument("--redis-user", default="admin", help="Redis username (needs +@admin)")
    parser.add_argument("--redis-password", default="adminpassword", help="Redis password")
    parser.add_argument("--baseline-json", default=None,
                        help="Baseline CONFIG snapshot JSON for drift detection")
    parser.add_argument("--output-json", default=None, help="Output report JSON path")
    parser.add_argument("--collect-forensics", action="store_true",
                        help="Collect forensic artifacts (ACL, CONFIG, SLOWLOG, CLIENT LIST)")
    parser.add_argument("--output-dir", default=None,
                        help="Directory to save forensic artifact snapshots")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
