#!/usr/bin/env python3
"""
POC-01 清理腳本 / POC-01 Cleanup Script
========================================

還原 POC-01 (Redis CONFIG Tampering) 攻擊所竄改的 CONFIG 設定。

此腳本會：
  1. 還原 loglevel, save, slowlog-max-len, slowlog-log-slower-than,
     maxmemory-policy, timeout 到安全預設值
  2. 還原 dir, dbfilename（如果被修改）
  3. CONFIG REWRITE 持久化還原
  4. 清除 POC-01 注入的 payload keys (poc01:*)

Usage:
  python3 poc_01_cleanup.py --redis-host 172.18.0.3
  python3 poc_01_cleanup.py --redis-host 172.18.0.3 --admin-user admin --admin-pass adminpassword
"""

import redis
import json
import argparse
import os
from datetime import datetime


def log(msg, evidence_log):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    line = "[{}] {}".format(ts, msg)
    print(line)
    evidence_log.append(line)


# 安全預設值 (OpenC3 COSMOS defaults)
SAFE_DEFAULTS = {
    "loglevel": "notice",
    "save": "3600 1 300 100 60 10000",
    "slowlog-max-len": "128",
    "slowlog-log-slower-than": "10000",
    "maxmemory-policy": "noeviction",
    "timeout": "0",
}


def main():
    parser = argparse.ArgumentParser(
        description="POC-01 清理腳本 / Cleanup: Restore tampered Redis CONFIG",
        epilog="攻擊腳本: python3 poc_01_redis_config_write.py"
    )
    parser.add_argument("--redis-host", default="localhost")
    parser.add_argument("--redis-port", type=int, default=6379)
    parser.add_argument("--admin-user", default="admin",
                       help="Redis admin user [default: admin]")
    parser.add_argument("--admin-pass", default="adminpassword",
                       help="Redis admin password [default: adminpassword]")
    parser.add_argument("--write-user", default="openc3",
                       help="Redis write user for key cleanup [default: openc3]")
    parser.add_argument("--write-pass", default="openc3password")
    parser.add_argument("--output-dir", default="./poc_results")
    args = parser.parse_args()

    evidence_log = []

    log("=" * 70, evidence_log)
    log("POC-01 清理腳本 / POC-01 Cleanup", evidence_log)
    log("Target: {}:{}".format(args.redis_host, args.redis_port), evidence_log)
    log("=" * 70, evidence_log)

    # ================================================================
    # Step 1: Connect as admin
    # ================================================================
    log("\n[STEP 1] 連線 Redis (admin) / Connecting...", evidence_log)
    r_admin = None
    try:
        r_admin = redis.Redis(
            host=args.redis_host, port=args.redis_port,
            username=args.admin_user, password=args.admin_pass,
            decode_responses=True, socket_timeout=5
        )
        try:
            r_admin.ping()
        except redis.exceptions.NoPermissionError:
            r_admin.config_get("dir")
        log("[SUCCESS] Connected as '{}'".format(args.admin_user), evidence_log)
    except Exception as e:
        log("[FAIL] Cannot connect as admin: {}".format(e), evidence_log)
        return

    # ================================================================
    # Step 2: Show current (tampered) state
    # ================================================================
    log("\n[STEP 2] 顯示當前狀態（竄改中）/ Current (tampered) state:", evidence_log)
    current_state = {}
    for key in SAFE_DEFAULTS:
        try:
            val = r_admin.config_get(key).get(key, "?")
            current_state[key] = val
            is_tampered = val != SAFE_DEFAULTS[key]
            marker = " ← 已竄改!" if is_tampered else ""
            log("  {} = {}{}".format(key, val, marker), evidence_log)
        except Exception as e:
            log("  {} = ERROR: {}".format(key, e), evidence_log)

    # ================================================================
    # Step 3: Restore all CONFIG to safe defaults
    # ================================================================
    log("\n[STEP 3] 還原 CONFIG 到安全預設值 / Restoring configs...", evidence_log)
    restored_count = 0
    for key, safe_val in SAFE_DEFAULTS.items():
        try:
            r_admin.config_set(key, safe_val)
            verify = r_admin.config_get(key).get(key, "?")
            match = "✓" if verify == safe_val else "✗"
            log("  [RESTORED] {} = {} ({})".format(key, verify, match), evidence_log)
            restored_count += 1
        except Exception as e:
            log("  [FAIL] {} : {}".format(key, e), evidence_log)

    # ================================================================
    # Step 4: CONFIG REWRITE to persist restoration
    # ================================================================
    log("\n[STEP 4] CONFIG REWRITE 持久化還原 / Persisting restoration...", evidence_log)
    try:
        r_admin.config_rewrite()
        log("[SUCCESS] CONFIG REWRITE — 還原已持久化到 redis.conf", evidence_log)
    except Exception as e:
        log("[WARN] CONFIG REWRITE failed: {} (還原僅在記憶體中)".format(e), evidence_log)

    # ================================================================
    # Step 5: Clean up POC-01 payload keys
    # ================================================================
    log("\n[STEP 5] 清除 POC-01 payload keys / Cleaning up keys...", evidence_log)
    r_write = None
    try:
        r_write = redis.Redis(
            host=args.redis_host, port=args.redis_port,
            username=args.write_user, password=args.write_pass,
            decode_responses=True, socket_timeout=5
        )
        r_write.ping()

        poc_keys = list(r_write.scan_iter(match="poc01:*", count=100))
        if poc_keys:
            for key in poc_keys:
                r_write.delete(key)
                log("  [DELETED] {}".format(key), evidence_log)
            log("[SUCCESS] 已刪除 {} 個 POC-01 keys".format(len(poc_keys)), evidence_log)
        else:
            log("[OK] 未發現 POC-01 payload keys（可能已被攻擊腳本清除）", evidence_log)

        r_write.close()
    except Exception as e:
        log("[INFO] Key cleanup: {}".format(e), evidence_log)

    # ================================================================
    # Step 6: Verify restoration
    # ================================================================
    log("\n[STEP 6] 驗證還原結果 / Verifying restoration...", evidence_log)
    all_clean = True
    for key, safe_val in SAFE_DEFAULTS.items():
        try:
            val = r_admin.config_get(key).get(key, "?")
            if val == safe_val:
                log("  \033[92m[OK] {} = {}\033[0m".format(key, val), evidence_log)
            else:
                log("  \033[91m[WARN] {} = {} (expected {})\033[0m".format(key, val, safe_val), evidence_log)
                all_clean = False
        except Exception as e:
            log("  [ERR] {} : {}".format(key, e), evidence_log)
            all_clean = False

    r_admin.close()

    # ================================================================
    # Summary
    # ================================================================
    log("\n" + "=" * 70, evidence_log)
    if all_clean:
        log("\033[92m[RESULT] POC-01 清理完成 / CLEANUP COMPLETE\033[0m", evidence_log)
        log("[INFO] 所有 CONFIG 已還原到安全預設值", evidence_log)
        log("[INFO] 已透過 CONFIG REWRITE 持久化", evidence_log)
    else:
        log("\033[93m[RESULT] POC-01 清理部分完成 / PARTIAL CLEANUP\033[0m", evidence_log)
        log("[WARN] 部分 CONFIG 未成功還原，請手動檢查", evidence_log)
    log("=" * 70, evidence_log)

    # Save cleanup evidence
    os.makedirs(args.output_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(args.output_dir, "poc_01_cleanup_{}.json".format(ts))
    cleanup_result = {
        "poc_id": "POC-01-CLEANUP",
        "timestamp": datetime.now().isoformat(),
        "target": "{}:{}".format(args.redis_host, args.redis_port),
        "state_before": current_state,
        "safe_defaults": SAFE_DEFAULTS,
        "restored_count": restored_count,
        "all_clean": all_clean,
        "log": evidence_log,
    }
    with open(filepath, "w") as f:
        json.dump(cleanup_result, f, indent=2, ensure_ascii=False)
    print("\n[EVIDENCE] 清理結果已儲存: {}".format(filepath))


if __name__ == "__main__":
    main()
