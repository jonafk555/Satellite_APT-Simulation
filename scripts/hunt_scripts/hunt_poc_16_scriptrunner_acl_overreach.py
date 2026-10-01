#!/usr/bin/env python3
"""
HUNT-POC16: Redis scriptrunner ACL 過度權限偵測
            Redis scriptrunner ACL Over-Privilege Detection
================================================================

對應攻擊: POC-16 (C-14) — scriptrunner Redis ACL over-privilege
MITRE ATT&CK: T1078.003, T1548, T1552.001
Sigma 規則: openc3-003 (sigma_rules.yaml), openc3_redis_acl_manipulation

偵測項目:
  H16-01: scriptrunner 帳號執行禁止命令 (FLUSHDB/KEYS */CONFIG GET 等)
  H16-02: scriptrunner 對 running-script:* 執行 HSET 注入執行狀態
  H16-03: scriptrunner 對 script-api: 頻道 PUBLISH 惡意訊息
  H16-04: scriptrunner 存取 *openc3_log_messages (suffix-glob 設計缺陷)
  H16-05: scriptrunner 刪除 *script-locks (破壞分析師工作階段)
  H16-06: scriptrunner 密碼明文暴露於 .env 或環境變數
  H16-07: ACL 設計差距 — scriptrunner 可存取過多 key 數量

Usage:
  python3 hunt_poc_16_scriptrunner_acl_overreach.py --redis-host localhost
  python3 hunt_poc_16_scriptrunner_acl_overreach.py \\
      --redis-host 172.18.0.3 \\
      --admin-user admin --admin-password adminpassword \\
      --output-json /tmp/hunt_16_result.json
"""

import redis
import json
import argparse
import os
import sys
from datetime import datetime

HUNT_ID   = "HUNT-POC16"
HUNT_NAME = "Redis scriptrunner ACL Over-Privilege Detection"

# ============================================================================
# Sigma 規則摘要 (sigma_rules.yaml: openc3-003)
# title: scriptrunner Executes Privileged Redis Command
# id: openc3-003
# detection:
#   user_match: client_user = 'scriptrunner'
#   forbidden_cmds: FLUSHDB | FLUSHALL | GET OPENC3__TOKEN | KEYS * | CONFIG GET | ACL ...
#   condition: user_match and forbidden_cmds
# level: critical
# ============================================================================

# POC-16 中 scriptrunner 試圖執行的禁止命令 (Phase B)
FORBIDDEN_COMMANDS_EVIDENCE = [
    ("GET",    "OPENC3__TOKEN"),
    ("GET",    "OPENC3__SUPER_SECRET"),
    ("SET",    "OPENC3__TOKEN", "evil"),
    ("CONFIG", "GET", "maxmemory"),
    ("ACL",    "LIST"),
    ("KEYS",   "*"),
    ("FLUSHDB",),
]

# scriptrunner 在 ACL 設計意圖範圍內但仍具破壞性的操作 (Phase C)
IN_SCOPE_ABUSE_KEYS = [
    "running-script:*",
    "*script-locks",
    "*script-breakpoints",
    "*openc3_log_messages",
]

# 安全基線: scriptrunner 的預期 key 存取上限
EXPECTED_MAX_RUNNING_SCRIPTS   = 50
EXPECTED_MAX_LOG_MSG_VARIANTS  = 5  # *openc3_log_messages 合法前綴數


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    """建立標準化告警字典 / Create standardized alert dict."""
    return {
        "rule_id": rule_id,
        "severity": severity,
        "mitre": mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail": detail,
        "timestamp": datetime.now().isoformat(),
    }


def try_redis_connect(host, port, user, password, label=""):
    """連接 Redis；失敗時回傳 None / Connect to Redis; return None on failure."""
    try:
        r = redis.Redis(
            host=host, port=port,
            username=user, password=password,
            decode_responses=True, socket_timeout=5
        )
        # scriptrunner 缺少 +@admin，用 HSET 到允許的 key 來驗證連線
        try:
            r.ping()
        except redis.exceptions.NoPermissionError:
            pass  # scriptrunner 帳號不能 PING，改用別的方式
        print("[+] Connected as '{}' ({})".format(user, label))
        return r
    except Exception as e:
        print("[-] Cannot connect as '{}': {}".format(user, e))
        return None


def hunt(args):
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Redis Target: {}:{}".format(args.redis_host, args.redis_port))
    print("  Finding: C-14 | Sigma: openc3-003")
    print("=" * 70)

    # ================================================================
    # 連線 — 以 admin 帳號進行偵測 (scriptrunner 權限不足讀取 ACL)
    # Connect as admin for detection; scriptrunner lacks ACL read permissions
    # ================================================================
    r_admin = try_redis_connect(
        args.redis_host, args.redis_port,
        args.admin_user, args.admin_password, label="admin"
    )
    if r_admin is None:
        print("[-] Admin connection failed — cannot perform ACL audit")
        return {
            "hunt_id": HUNT_ID, "status": "FAIL",
            "error": "admin connection failed", "alerts": []
        }

    # ================================================================
    # H16-06: 密碼暴露偵測 — 檢查環境變數
    # H16-06: Password exposure — check environment variables
    # ================================================================
    print("\n[H16-06] 偵測 scriptrunner 密碼明文暴露 / Checking plaintext password exposure...")
    env_password = os.environ.get("OPENC3_SR_REDIS_PASSWORD", "")
    default_known_passwords = ["scriptrunnerpassword", "password", "admin", "cosmos"]
    if env_password:
        severity = "HIGH" if env_password not in default_known_passwords else "CRITICAL"
        alert = create_alert(
            "H16-06", severity, "T1552.001",
            "OPENC3_SR_REDIS_PASSWORD 環境變數已暴露 — scriptrunner 密碼可被任何讀取環境變數的程序取得",
            "OPENC3_SR_REDIS_PASSWORD environment variable exposed — password accessible to any env reader",
            {"env_var": "OPENC3_SR_REDIS_PASSWORD", "value_preview": env_password[:3] + "***"}
        )
        alerts.append(alert)
        print("\033[91m  [{}] [H16-06] OPENC3_SR_REDIS_PASSWORD 環境變數已暴露\033[0m".format(severity))
    else:
        print("\033[92m  [OK] OPENC3_SR_REDIS_PASSWORD 未設定於目前環境變數中\033[0m")

    # ================================================================
    # H16-01: 偵測 scriptrunner 嘗試執行禁止命令 (via admin 查詢 ACL LOG)
    # H16-01: Detect forbidden commands attempted by scriptrunner via ACL LOG
    # ================================================================
    print("\n[H16-01] 偵測禁止命令執行痕跡 / Checking ACL deny log for forbidden commands...")
    try:
        acl_log = r_admin.execute_command("ACL", "LOG")
        sr_denials = []
        if isinstance(acl_log, list):
            for entry in acl_log:
                if isinstance(entry, dict):
                    user = entry.get("username", "")
                    obj  = entry.get("object", "")
                    cmd  = entry.get("cmd", "")
                elif isinstance(entry, list):
                    # redis-py 有時回傳 list-of-pairs
                    entry = dict(zip(entry[::2], entry[1::2]))
                    user = entry.get("username", "")
                    obj  = entry.get("object", "")
                    cmd  = entry.get("cmd", "")
                else:
                    continue
                if user == "scriptrunner":
                    sr_denials.append({"cmd": cmd, "object": obj})
        if sr_denials:
            for denial in sr_denials[:10]:
                alert = create_alert(
                    "H16-01", "CRITICAL", "T1548",
                    "scriptrunner 執行遭 ACL 拒絕的命令 — 越權嘗試",
                    "scriptrunner executed ACL-denied command — privilege escalation attempt",
                    denial
                )
                alerts.append(alert)
            print("\033[91m  [CRITICAL] [H16-01] {} 筆 ACL 拒絕記錄屬於 scriptrunner\033[0m".format(
                len(sr_denials)))
        else:
            print("\033[92m  [OK] ACL LOG 中無 scriptrunner 越權命令記錄\033[0m")
    except Exception as e:
        print("  [ERR] ACL LOG 查詢失敗: {}".format(e))

    # ================================================================
    # H16-07: ACL 設計差距 — 枚舉 scriptrunner 可存取的 key 數量
    # H16-07: ACL design gap — enumerate key counts accessible to scriptrunner
    # ================================================================
    print("\n[H16-07] 偵測 ACL 設計差距 (key 存取範圍) / ACL design gap analysis...")
    try:
        gap_results = {}
        total_accessible = 0
        for pattern in IN_SCOPE_ABUSE_KEYS:
            keys_found = list(r_admin.scan_iter(match=pattern, count=500))
            count = len(keys_found)
            total_accessible += count
            gap_results[pattern] = {
                "count": count,
                "sample": keys_found[:5]
            }
            color = "\033[93m" if count > 0 else "\033[92m"
            print("{}  {} → {} keys\033[0m".format(color, pattern.ljust(40), count))

        # *openc3_log_messages 後綴 glob 問題 (Issue 1)
        log_msg_keys = gap_results.get("*openc3_log_messages", {})
        if log_msg_keys.get("count", 0) > EXPECTED_MAX_LOG_MSG_VARIANTS:
            alert = create_alert(
                "H16-04", "HIGH", "T1078.003",
                "*openc3_log_messages 後綴 glob 匹配到超出預期的 key 數量 — ACL 設計缺陷",
                "*openc3_log_messages suffix-glob matches more keys than intended — ACL design flaw",
                {"pattern": "*openc3_log_messages",
                 "count": log_msg_keys["count"],
                 "sample": log_msg_keys.get("sample", [])}
            )
            alerts.append(alert)
            print("\033[93m  [HIGH] [H16-04] *openc3_log_messages 後綴 glob 設計缺陷\033[0m")

        if total_accessible > EXPECTED_MAX_RUNNING_SCRIPTS + EXPECTED_MAX_LOG_MSG_VARIANTS:
            alert = create_alert(
                "H16-07", "MEDIUM", "T1078.003",
                "scriptrunner 可存取 key 總數 ({}) 超過預期設計範圍".format(total_accessible),
                "scriptrunner accessible key count ({}) exceeds intended design scope".format(total_accessible),
                {"total_accessible": total_accessible, "gap_results": gap_results}
            )
            alerts.append(alert)
            print("\033[93m  [MEDIUM] [H16-07] scriptrunner 可存取 {} keys — 超過設計預期\033[0m".format(
                total_accessible))
        else:
            print("\033[92m  [OK] scriptrunner 可存取 key 數量 ({}) 在合理範圍內\033[0m".format(
                total_accessible))
    except Exception as e:
        print("  [ERR] key gap analysis: {}".format(e))

    # ================================================================
    # H16-02: 偵測 running-script:* 執行狀態注入殘留
    # H16-02: Detect execution state injection residue in running-script:*
    # ================================================================
    print("\n[H16-02] 偵測 running-script:* 執行狀態注入 / Checking running-script injection...")
    try:
        poc16_keys = list(r_admin.scan_iter(match="running-script:*poc16*", count=100))
        poc16_keys += list(r_admin.scan_iter(match="running-script:*injected*", count=100))
        poc16_keys += list(r_admin.scan_iter(match="running-script:*evil*", count=100))
        for key in poc16_keys[:10]:
            val = r_admin.hgetall(key)
            alert = create_alert(
                "H16-02", "CRITICAL", "T1548",
                "發現 running-script:* 中含可疑欄位 — 可能遭 scriptrunner HSET 注入",
                "Suspicious field found in running-script:* — possible HSET injection by scriptrunner",
                {"key": key, "fields": val}
            )
            alerts.append(alert)
            print("\033[91m  [CRITICAL] [H16-02] 可疑 running-script key: {}\033[0m".format(key))
        if not poc16_keys:
            # 也掃描 suite 欄位異常的 running-script
            all_rs = list(r_admin.scan_iter(match="running-script:*", count=200))
            for key in all_rs[:20]:
                fields = r_admin.hgetall(key)
                suite = fields.get("suite", "")
                if suite and "poc" in suite.lower():
                    alert = create_alert(
                        "H16-02", "HIGH", "T1548",
                        "running-script key 含可疑 suite 名稱: {}".format(suite),
                        "running-script key contains suspicious suite name: {}".format(suite),
                        {"key": key, "suite": suite}
                    )
                    alerts.append(alert)
                    print("\033[93m  [HIGH] [H16-02] 可疑 suite 名稱: {} in {}\033[0m".format(suite, key))
            if not alerts:
                print("\033[92m  [OK] 未發現 running-script:* 注入殘留\033[0m")
    except Exception as e:
        print("  [ERR] running-script scan: {}".format(e))

    # ================================================================
    # H16-03: 偵測 script-api: 頻道異常 PUBLISH 活動
    # H16-03: Detect anomalous PUBLISH to script-api: channels
    # ================================================================
    print("\n[H16-03] 偵測 script-api: 頻道異常活動 / Checking script-api channel activity...")
    try:
        # 使用 PUBSUB CHANNELS 列出目前訂閱頻道
        channels = r_admin.execute_command("PUBSUB", "CHANNELS", "script-api:*")
        if isinstance(channels, list) and channels:
            print("  [*] 目前 script-api: 訂閱頻道: {}".format(channels))
            # PUBSUB NUMSUB 取得每個頻道訂閱者數
            if channels:
                numsub = r_admin.execute_command("PUBSUB", "NUMSUB", *channels)
                for i in range(0, len(numsub), 2):
                    ch = numsub[i]
                    count = numsub[i+1]
                    if count > 10:
                        alert = create_alert(
                            "H16-03", "MEDIUM", "T1078.003",
                            "script-api: 頻道 {} 訂閱者數異常 ({})".format(ch, count),
                            "script-api: channel {} has anomalous subscriber count ({})".format(ch, count),
                            {"channel": ch, "subscribers": count}
                        )
                        alerts.append(alert)
        else:
            print("\033[92m  [OK] 無異常 script-api: 訂閱頻道\033[0m")
    except Exception as e:
        print("  [INFO] PUBSUB 查詢: {}".format(e))

    # ================================================================
    # H16-05: 偵測 *script-locks 被刪除 (破壞分析師工作階段)
    # H16-05: Detect *script-locks deletion (analyst session disruption)
    # ================================================================
    print("\n[H16-05] 偵測 script-locks 破壞 / Checking script-lock integrity...")
    try:
        # 如果有 running-script 但沒有對應的 lock → 可能鎖被刪除
        running = list(r_admin.scan_iter(match="running-script:*", count=100))
        locks   = list(r_admin.scan_iter(match="*script-locks*", count=100))
        if len(running) > 0 and len(locks) == 0:
            alert = create_alert(
                "H16-05", "HIGH", "T1548",
                "存在 running-script 記錄但 *script-locks 全部缺失 — 鎖可能遭刪除以破壞分析師工作",
                "running-script records exist but *script-locks absent — locks may have been deleted to disrupt analysts",
                {"running_scripts": len(running), "locks_found": len(locks)}
            )
            alerts.append(alert)
            print("\033[93m  [HIGH] [H16-05] {} running-script，但 0 個 script-locks — 異常\033[0m".format(
                len(running)))
        else:
            print("\033[92m  [OK] script-locks 狀態正常 (running: {}, locks: {})\033[0m".format(
                len(running), len(locks)))
    except Exception as e:
        print("  [ERR] script-locks check: {}".format(e))

    # ================================================================
    # 額外: ACL 設定稽核 — 確認 scriptrunner ACL 符合最小權限原則
    # Extra: ACL configuration audit for scriptrunner least-privilege
    # ================================================================
    print("\n[ACL-AUDIT] 稽核 scriptrunner ACL 設定 / Auditing scriptrunner ACL...")
    try:
        acl_users = r_admin.execute_command("ACL", "LIST")
        sr_acl = None
        if isinstance(acl_users, list):
            for entry in acl_users:
                if isinstance(entry, str) and "scriptrunner" in entry:
                    sr_acl = entry
                    break
        if sr_acl:
            print("  scriptrunner ACL entry: {}".format(sr_acl[:200]))
            # 檢查是否含有過於寬泛的 key 權限
            if "~*" in sr_acl and "resetkeys" not in sr_acl:
                alert = create_alert(
                    "H16-07", "CRITICAL", "T1078.003",
                    "scriptrunner ACL 含 ~* (全 key 存取) 且未設 resetkeys",
                    "scriptrunner ACL contains ~* (all keys) without resetkeys restriction",
                    {"acl_entry": sr_acl[:500]}
                )
                alerts.append(alert)
                print("\033[91m  [CRITICAL] [H16-07] scriptrunner ACL 含 ~* — 全 key 存取！\033[0m")
            # 檢查 +@all 越權
            if "+@all" in sr_acl:
                alert = create_alert(
                    "H16-07", "CRITICAL", "T1548",
                    "scriptrunner ACL 含 +@all — 具備完整管理員命令權限",
                    "scriptrunner ACL contains +@all — has full admin command access",
                    {"acl_entry": sr_acl[:500]}
                )
                alerts.append(alert)
                print("\033[91m  [CRITICAL] scriptrunner 具備 +@all 權限！\033[0m")
        else:
            print("  [INFO] 未找到 scriptrunner ACL 條目")
    except Exception as e:
        print("  [ERR] ACL LIST: {}".format(e))

    r_admin.close()

    # ================================================================
    # 彙總 / Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警 — scriptrunner ACL 過度權限確認\033[0m".format(
            HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
    else:
        print("\033[92m[RESULT] {} 未發現 scriptrunner ACL 過度權限跡象\033[0m".format(HUNT_ID))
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
    }

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print("[+] Report saved: {}".format(args.output_json))

    return result


def main():
    parser = argparse.ArgumentParser(
        description="{}: {}".format(HUNT_ID, HUNT_NAME))
    parser.add_argument("--redis-host", default="localhost",
                        help="Redis 主機位址 / Redis host")
    parser.add_argument("--redis-port", type=int, default=6379,
                        help="Redis 埠號 / Redis port")
    parser.add_argument("--admin-user", default="admin",
                        help="Redis 管理員帳號 / Redis admin username")
    parser.add_argument("--admin-password", default="adminpassword",
                        help="Redis 管理員密碼 / Redis admin password")
    parser.add_argument("--output-json", default=None,
                        help="輸出 JSON 報告路徑 / Output JSON report path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
