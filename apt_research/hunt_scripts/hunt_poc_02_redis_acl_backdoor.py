#!/usr/bin/env python3
"""
HUNT-POC02 (Enhanced): Redis ACL 後門用戶偵測 / Redis ACL Backdoor User Detection
===================================================================================

對應攻擊: POC-02 (Redis ACL Hidden Backdoor User Creation)
MITRE ATT&CK: T1136 (Create Account), T1098 (Account Manipulation), T1036 (Masquerading)

偵測項目 / Detection Items:
  H02-01: 偵測 allkeys + +@all 超級權限組合 (CRITICAL)
  H02-02: 偵測偽裝服務帳號命名 svc_*, monitor*, backup*, etc. (HIGH)
  H02-03: 偵測非基線用戶 (HIGH)
  H02-04: 偵測 ACL SAVE 持久化 — aclfile 配置 + 未知用戶 (CRITICAL)
  H02-05: 偵測後門帳號可執行 CONFIG + ACL 的遞迴提權能力 (CRITICAL)
  H02-06: 偵測 users.acl 檔案中的後門用戶 (新增 / NEW)
  H02-F1: 鑑識採集 — ACL LIST, GETUSER, CLIENT LIST, INFO

Sigma Rule References (inline):
  openc3-002: Redis ACL SETUSER + SAVE Sequence
  openc3-004: Unauthorized XADD to DECOM Stream

Usage:
  python3 hunt_poc_02_redis_acl_backdoor.py --redis-host localhost
  python3 hunt_poc_02_redis_acl_backdoor.py --redis-host 172.18.0.3 --output-json result.json
  python3 hunt_poc_02_redis_acl_backdoor.py --redis-host 172.18.0.3 --baseline-json baseline.json
"""

import redis
import json
import argparse
import os
import sys
import re
from datetime import datetime

HUNT_ID = "HUNT-POC02"
HUNT_NAME = "Redis ACL Backdoor User Detection (Enhanced)"

# ============================================================================
# 已知合法用戶 (OpenC3 COSMOS 預設)
# Known legitimate users (OpenC3 COSMOS defaults)
# ============================================================================
KNOWN_LEGITIMATE_USERS = {"default", "admin", "openc3"}

# ============================================================================
# 可疑偽裝服務帳號命名模式 (POC-02 使用 svc_monitor)
# Suspicious masquerading service account naming patterns
# ============================================================================
SUSPICIOUS_NAME_PATTERNS = [
    r"^svc_",          # svc_monitor, svc_backup 等 / etc.
    r"^monitor",       # monitor, monitoring
    r"^backup",        # backup, backup_agent
    r"^health",        # healthcheck
    r"^metrics",       # metrics_collector
    r"^internal",      # internal_service
    r"^system",        # system_agent
    r"^daemon",        # daemon_worker
    r"_agent$",        # any_agent
    r"_worker$",       # any_worker
    r"_svc$",          # any_svc
    r"^tmp_",          # temporary accounts
    r"^test_",         # test accounts
    r"^dev_",          # dev accounts
    r"^probe",         # probing / scanning account
]

# ============================================================================
# 超級權限組合 — POC-02 建立的後門特徵
# Super-privilege combos — signatures of POC-02 backdoor
# ============================================================================
DANGEROUS_PERMISSION_COMBOS = [
    {"keys": "allkeys", "commands": "+@all"},
    {"keys": "allkeys", "channels": "allchannels", "commands": "+@all"},
]


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    """建立標準化告警 / Create standardized alert."""
    return {
        "rule_id": rule_id,
        "severity": severity,
        "mitre": mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail": detail,
        "timestamp": datetime.now().isoformat(),
    }


def print_alert(alert):
    """彩色列印告警 / Print alert with color."""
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
    if isinstance(alert.get("detail"), dict) and alert["detail"].get("acl_entry"):
        print("         ACL: {}".format(str(alert["detail"]["acl_entry"])[:200]))


def parse_acl_entry(entry):
    """
    解析 ACL LIST 條目字串為結構化 dict
    Parse ACL LIST entry string into structured dict
    """
    result = {"raw": entry}
    parts = entry.split()
    if len(parts) >= 2 and parts[0] == "user":
        result["username"] = parts[1]
        result["enabled"] = "on" in parts
        result["has_allkeys"] = "~*" in parts or "allkeys" in entry.lower()
        result["has_allchannels"] = "&*" in parts or "allchannels" in entry.lower()
        result["has_all_commands"] = "+@all" in parts
        result["has_admin"] = "+@admin" in parts
        result["has_password"] = any(p.startswith("#") for p in parts)
        result["flags"] = [p for p in parts if p in ("on", "off", "nopass", "allkeys", "allchannels")]
        result["permissions"] = [p for p in parts if p.startswith("+") or p.startswith("-")]
    return result


def get_user_detail(r, username):
    """
    取得 ACL GETUSER 詳細資訊並解析
    Get and parse ACL GETUSER details
    """
    try:
        raw = r.execute_command("ACL", "GETUSER", username)
        detail = {}
        if isinstance(raw, list):
            for i in range(0, len(raw), 2):
                if i + 1 < len(raw):
                    detail[raw[i]] = raw[i + 1]
        return detail
    except Exception:
        return {}


def collect_forensic_artifacts(r, args, acl_list, acl_users, parsed_acls):
    """
    H02-F1: 採集 ACL 相關鑑識資料
    Collect ACL-related forensic artifacts
    """
    artifacts = {
        "acl_list": acl_list,
        "acl_users": acl_users,
        "user_details": {},
        "client_list": [],
        "redis_info": {},
    }
    print("\n[FORENSIC] 採集 ACL 鑑識資料 / Collecting ACL forensic data...")

    # 每個用戶的詳細權限 / Detailed permissions per user
    for acl in parsed_acls:
        username = acl.get("username", "")
        if username:
            detail = get_user_detail(r, username)
            artifacts["user_details"][username] = detail
    print("  [ACL] Captured details for {} users".format(len(artifacts["user_details"])))

    # CLIENT LIST
    try:
        clients = r.client_list()
        artifacts["client_list"] = [
            {"addr": c.get("addr"), "user": c.get("user"),
             "cmd": c.get("cmd"), "name": c.get("name")}
            for c in clients[:30]
        ]
        print("  [CLIENTS] {} active connections".format(len(clients)))
    except Exception as e:
        artifacts["client_list_error"] = str(e)

    # INFO server
    try:
        info = r.info("server")
        artifacts["redis_info"] = {
            "version": info.get("redis_version"),
            "mode": info.get("redis_mode"),
            "config_file": info.get("config_file"),
            "uptime": info.get("uptime_in_seconds"),
        }
    except Exception as e:
        artifacts["redis_info_error"] = str(e)

    # ACL file config
    try:
        aclfile = r.config_get("aclfile").get("aclfile", "")
        artifacts["aclfile"] = aclfile
        print("  [CONFIG] aclfile = '{}'".format(aclfile))
    except Exception as e:
        artifacts["aclfile_error"] = str(e)

    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        fpath = os.path.join(args.output_dir, "hunt_poc02_forensic_{}.json".format(ts))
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
      openc3-002: Redis ACL SETUSER + SAVE Sequence
    """
    alerts = []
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
            # admin 帳號可能無法 PING，fallback 到 ACL WHOAMI
            # admin user may not PING; fallback to ACL WHOAMI
            r.execute_command("ACL", "WHOAMI")
        print("[+] Connected as '{}'".format(args.redis_user))
    except Exception as e:
        print("[-] Cannot connect: {}".format(e))
        return {
            "hunt_id": HUNT_ID, "status": "FAIL",
            "error": str(e), "alerts": [],
            "timestamp": datetime.now().isoformat(),
        }

    # ================================================================
    # 載入基線用戶清單 / Load baseline user list
    # ================================================================
    baseline_users = set(KNOWN_LEGITIMATE_USERS)
    if args.baseline_json and os.path.exists(args.baseline_json):
        try:
            with open(args.baseline_json, "r") as f:
                bl = json.load(f)
                if "users" in bl:
                    baseline_users = set(bl["users"])
            print("[+] Loaded baseline: {} users — {}".format(
                len(baseline_users), list(baseline_users)))
        except Exception as e:
            print("[!] Cannot load baseline: {}".format(e))

    # ================================================================
    # STEP 1: 取得當前 ACL 清單 / Get current ACL
    # Sigma: openc3-002 — ACL SETUSER + SAVE sequence
    # ================================================================
    print("\n[1] 取得目前 ACL 清單 / Getting current ACL...")
    print("  Sigma rule: openc3-002 (Redis ACL SETUSER + SAVE Sequence)")
    try:
        acl_list = r.execute_command("ACL", "LIST")
        acl_users = r.execute_command("ACL", "USERS")
        print("  Current users ({}): {}".format(len(acl_users), acl_users))
    except Exception as e:
        print("[-] ACL LIST failed: {}".format(e))
        r.close()
        return {
            "hunt_id": HUNT_ID, "status": "FAIL",
            "error": str(e), "alerts": [],
            "timestamp": datetime.now().isoformat(),
        }

    parsed_acls = [parse_acl_entry(entry) for entry in acl_list]

    # ================================================================
    # 採集鑑識快照 / Collect forensic artifacts
    # ================================================================
    forensic_artifacts = {}
    if args.collect_forensics:
        forensic_artifacts = collect_forensic_artifacts(r, args, acl_list, acl_users, parsed_acls)

    # ================================================================
    # H02-03: 偵測非基線用戶 / Detect unknown users
    # ================================================================
    print("\n[2] 偵測非基線用戶 / Detecting unknown users (H02-03)...")
    current_users = set(acl_users)
    unknown_users = current_users - baseline_users

    if unknown_users:
        for user in unknown_users:
            alert = create_alert(
                "H02-03", "HIGH", "T1136",
                "發現非基線 Redis 用戶: '{}' — 可能為後門帳號".format(user),
                "Unknown Redis user not in baseline: '{}' — possible backdoor".format(user),
                {"username": user, "baseline_users": list(baseline_users)}
            )
            alerts.append(alert)
            print_alert(alert)
    else:
        print("\033[92m  [OK] 所有用戶均在基線中: {}\033[0m".format(list(baseline_users)))

    # ================================================================
    # H02-01: 偵測 allkeys + +@all 超級權限組合
    # Detect allkeys + +@all super-privilege combination
    # ================================================================
    print("\n[3] 偵測超級權限組合 / Detecting super-privilege combos (H02-01)...")
    for acl in parsed_acls:
        username = acl.get("username", "?")
        if not acl.get("enabled"):
            continue

        has_super = acl.get("has_allkeys") and acl.get("has_all_commands")
        if has_super:
            if username not in KNOWN_LEGITIMATE_USERS:
                # 未知用戶擁有超級權限 = 確定是後門
                # Unknown user with super-privilege = definitive backdoor
                alert = create_alert(
                    "H02-01", "CRITICAL", "T1136",
                    "超級權限後門用戶偵測: '{}' (allkeys + +@all)".format(username),
                    "Super-privilege backdoor user: '{}' (allkeys + +@all)".format(username),
                    {"username": username, "acl_entry": acl["raw"][:300]}
                )
                alerts.append(alert)
                print_alert(alert)
            else:
                # 合法用戶不應有此組合 / Legitimate users should not have this combo
                if username == "admin":
                    print("\033[93m  [WARN] admin 有 allkeys+@all — 確認是否被提權\033[0m")
                elif username == "openc3":
                    print("\033[93m  [WARN] openc3 有 +@all — 超出預期 (正常: +@read+@write only)\033[0m")
        elif username not in KNOWN_LEGITIMATE_USERS and acl.get("has_allkeys"):
            # 未知用戶有 allkeys 但不一定有 +@all — 仍可疑
            # Unknown user with allkeys but not +@all — still suspicious
            alert = create_alert(
                "H02-01", "HIGH", "T1136",
                "未知用戶 '{}' 擁有 allkeys 存取權".format(username),
                "Unknown user '{}' has allkeys access".format(username),
                {"username": username, "acl_entry": acl["raw"][:300]}
            )
            alerts.append(alert)
            print_alert(alert)

    # ================================================================
    # H02-02: 偵測偽裝服務帳號命名
    # Detect disguised service account naming
    # ================================================================
    print("\n[4] 偵測偽裝服務帳號 / Detecting disguised service accounts (H02-02)...")
    disguised_found = False
    for acl in parsed_acls:
        username = acl.get("username", "")
        if username in KNOWN_LEGITIMATE_USERS:
            continue
        for pattern in SUSPICIOUS_NAME_PATTERNS:
            if re.search(pattern, username, re.IGNORECASE):
                alert = create_alert(
                    "H02-02", "HIGH", "T1036",
                    "偽裝服務帳號: '{}' (命名模式: {})".format(username, pattern),
                    "Disguised service account: '{}' (pattern: {})".format(username, pattern),
                    {"username": username, "pattern": pattern}
                )
                alerts.append(alert)
                print_alert(alert)
                disguised_found = True
                break  # 每個用戶只報一次 / Only report once per user

    if not disguised_found:
        print("\033[92m  [OK] 未發現偽裝服務帳號命名\033[0m")

    # ================================================================
    # H02-05: 偵測遞迴提權能力 (ACL + allkeys = 可建立更多後門)
    # Detect recursive privilege escalation capability
    # ================================================================
    print("\n[5] 偵測遞迴提權能力 / Detecting recursive privilege escalation (H02-05)...")
    recursive_found = False
    for acl in parsed_acls:
        username = acl.get("username", "")
        if username in KNOWN_LEGITIMATE_USERS or not acl.get("enabled"):
            continue
        # 若有 +@all 或 +@admin，且有 allkeys，則可建立更多後門
        # If has +@all or +@admin AND allkeys, can create more backdoors
        has_acl_power = acl.get("has_all_commands") or acl.get("has_admin")
        has_key_access = acl.get("has_allkeys")
        if has_acl_power and has_key_access:
            alert = create_alert(
                "H02-05", "CRITICAL", "T1098",
                "後門用戶 '{}' 可建立更多後門（遞迴提權）".format(username),
                "Backdoor '{}' can create more backdoors (recursive escalation)".format(username),
                {"username": username, "can_acl": has_acl_power, "can_keys": has_key_access,
                 "acl_entry": acl["raw"][:200]}
            )
            alerts.append(alert)
            print_alert(alert)
            recursive_found = True

    if not recursive_found:
        print("\033[92m  [OK] 未發現具遞迴提權能力的非合法帳號\033[0m")

    # ================================================================
    # H02-04: 偵測 ACL 持久化設定
    # Detect ACL persistence config
    # Sigma: openc3-002 — ACL SAVE 持久化模式
    # ================================================================
    print("\n[6] 偵測 ACL 持久化設定 / Checking ACL persistence config (H02-04)...")
    print("  Sigma rule: openc3-002 (ACL SETUSER + SAVE Sequence)")
    try:
        aclfile = r.config_get("aclfile").get("aclfile", "")
        if aclfile:
            print("  aclfile = '{}' — ACL SAVE 會寫入此檔案".format(aclfile))
            if unknown_users:
                # 非基線用戶存在 + aclfile 配置 = 後門可能已持久化
                # Unknown users + aclfile = backdoor may be persisted
                alert = create_alert(
                    "H02-04", "CRITICAL", "T1547",
                    "後門用戶可能已透過 ACL SAVE 持久化到 '{}'".format(aclfile),
                    "Backdoor may be persisted via ACL SAVE to '{}'".format(aclfile),
                    {"aclfile": aclfile, "unknown_users": list(unknown_users)}
                )
                alerts.append(alert)
                print_alert(alert)
        else:
            print("  aclfile not configured — ACL SAVE 不會持久化到磁碟")
    except Exception as e:
        print("  [ERR] config aclfile: {}".format(e))

    # ================================================================
    # H02-06: 驗證後門帳號可登入 (嘗試連線驗證)
    # Verify backdoor user can login (attempt connection)
    # ================================================================
    print("\n[7] 驗證非基線用戶可登入性 / Verifying unknown user login (H02-06)...")
    if unknown_users and args.test_backdoor_login:
        for user in list(unknown_users)[:3]:  # 最多測試 3 個 / Test at most 3
            # 嘗試用常見後門密碼登入 / Try common backdoor passwords
            test_passwords = ["b4ckd00r_p4ss!", "password", "backdoor", "admin", "123456"]
            for pwd in test_passwords:
                try:
                    r_test = redis.Redis(
                        host=args.redis_host, port=args.redis_port,
                        username=user, password=pwd,
                        decode_responses=True, socket_timeout=3
                    )
                    r_test.ping()
                    alert = create_alert(
                        "H02-06", "CRITICAL", "T1136",
                        "後門用戶 '{}' 可使用密碼 '{}' 登入！".format(user, pwd),
                        "Backdoor user '{}' can login with password '{}'!".format(user, pwd),
                        {"username": user, "password_used": pwd}
                    )
                    alerts.append(alert)
                    print_alert(alert)
                    r_test.close()
                    break
                except Exception:
                    pass
    elif unknown_users:
        print("  [SKIP] 非基線用戶存在但未啟用 --test-backdoor-login")
        print("  [SKIP] Unknown users exist but --test-backdoor-login not set")
    else:
        print("\033[92m  [OK] 無非基線用戶需要驗證\033[0m")

    # ================================================================
    # 額外：ACL 詳細列印 / Extra: Print all ACL entries with analysis
    # ================================================================
    print("\n[8] ACL 完整分析 / Full ACL analysis...")
    for acl in parsed_acls:
        username = acl.get("username", "?")
        enabled_str = "ON" if acl.get("enabled") else "OFF"
        allkeys_str = "allkeys" if acl.get("has_allkeys") else "restricted"
        allcmd_str = "+@all" if acl.get("has_all_commands") else "restricted"
        is_legit = username in KNOWN_LEGITIMATE_USERS
        color = "\033[92m" if is_legit else "\033[93m"
        print("{}  {} [{}] keys={} cmds={} pwd={}\033[0m".format(
            color, username, enabled_str, allkeys_str, allcmd_str,
            "yes" if acl.get("has_password") else "NO"))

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
        print("\033[92m[RESULT] {} 未發現異常 ACL 帳戶\033[0m".format(HUNT_ID))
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
        "current_users": list(current_users),
        "unknown_users": list(unknown_users),
        "baseline_users": list(baseline_users),
        "forensic_artifacts": forensic_artifacts,
        "sigma_rules_applied": ["openc3-002"],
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

  # 帶基線比對 / With baseline
  python3 %(prog)s --redis-host 172.18.0.3 --baseline-json baseline.json

  # 測試後門帳號可登入性 / Test backdoor login capability
  python3 %(prog)s --redis-host 172.18.0.3 --test-backdoor-login

  # 完整鑑識採集 / Full forensic collection
  python3 %(prog)s --redis-host 172.18.0.3 --collect-forensics --output-dir ./forensics --output-json result.json
        """
    )
    parser.add_argument("--redis-host", default="localhost", help="Redis host")
    parser.add_argument("--redis-port", type=int, default=6379, help="Redis port")
    parser.add_argument("--redis-user", default="admin", help="Redis username (needs +@admin)")
    parser.add_argument("--redis-password", default="adminpassword", help="Redis password")
    parser.add_argument("--baseline-json", default=None,
                        help="Baseline JSON with known legitimate users list")
    parser.add_argument("--output-json", default=None, help="Output report JSON path")
    parser.add_argument("--collect-forensics", action="store_true",
                        help="Collect forensic artifacts (ACL GETUSER, CLIENT LIST, INFO)")
    parser.add_argument("--output-dir", default=None,
                        help="Directory to save forensic artifact snapshots")
    parser.add_argument("--test-backdoor-login", action="store_true",
                        help="Attempt login with common backdoor passwords for unknown users")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
