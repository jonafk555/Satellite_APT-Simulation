#!/usr/bin/env python3
"""
POC-02 Cleanup: 清除 Redis ACL 後門使用者
POC-02 Cleanup: Remove Redis ACL Backdoor User

配合 poc_02_redis_acl_backdoor.py 使用。
攻擊腳本建立後門後不會自動清理，讓你有時間手動驗證。
驗證完畢後，執行此腳本清除後門並還原 users.acl。

Usage:
  python3 poc_02_cleanup.py --redis-host 172.18.0.3
  python3 poc_02_cleanup.py --redis-host 172.18.0.3 --backdoor-user svc_monitor
"""

import redis
import argparse
import sys
from datetime import datetime


def log(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    print("[{}] {}".format(ts, msg))


def try_connect(host, port, username, password):
    """連線 Redis，admin 無法 PING 時 fallback"""
    try:
        r = redis.Redis(
            host=host, port=port,
            username=username, password=password,
            decode_responses=True, socket_timeout=5
        )
        try:
            r.ping()
            return r
        except redis.exceptions.NoPermissionError:
            try:
                r.acl_whoami()
                return r
            except Exception:
                pass
            try:
                r.config_get("dir")
                return r
            except Exception:
                return None
    except Exception:
        return None


def main():
    parser = argparse.ArgumentParser(
        description="POC-02 Cleanup: 清除 Redis ACL 後門使用者",
        epilog="此腳本會刪除後門使用者並執行 ACL SAVE 還原 users.acl"
    )
    parser.add_argument("--redis-host", default="localhost")
    parser.add_argument("--redis-port", type=int, default=6379)
    parser.add_argument("--redis-user", default="admin",
                       help="Redis admin user [default: admin]")
    parser.add_argument("--redis-password", default="adminpassword")
    parser.add_argument("--backdoor-user", default="svc_monitor",
                       help="Backdoor username to remove [default: svc_monitor]")
    args = parser.parse_args()

    log("=" * 60)
    log("POC-02 Cleanup: 清除後門使用者 '{}'".format(args.backdoor_user))
    log("Target: {}:{}".format(args.redis_host, args.redis_port))
    log("=" * 60)

    # 連線
    log("\n[1] 連線 Redis...")
    r = try_connect(args.redis_host, args.redis_port,
                    args.redis_user, args.redis_password)
    if not r:
        log("[FAIL] 無法連線到 Redis")
        sys.exit(1)
    log("[OK] Connected as '{}'".format(args.redis_user))

    # 確認後門使用者是否存在
    log("\n[2] 確認後門使用者是否存在...")
    try:
        users = r.execute_command("ACL", "USERS")
        log("[INFO] 當前使用者 ({} 個): {}".format(len(users), users))

        if args.backdoor_user not in users:
            log("[INFO] 後門使用者 '{}' 不存在，無需清理".format(args.backdoor_user))
            log("[OK] 系統狀態正常")
            r.close()
            return

        # 顯示後門詳細資訊
        detail = r.execute_command("ACL", "GETUSER", args.backdoor_user)
        log("[FOUND] 後門使用者 '{}' 存在！詳細:".format(args.backdoor_user))
        if isinstance(detail, list):
            for i in range(0, len(detail), 2):
                if i + 1 < len(detail):
                    log("  {} = {}".format(detail[i], detail[i+1]))
    except Exception as e:
        log("[FAIL] ACL USERS: {}".format(e))
        sys.exit(1)

    # 刪除後門使用者
    log("\n[3] 刪除後門使用者 '{}'...".format(args.backdoor_user))
    try:
        result = r.execute_command("ACL", "DELUSER", args.backdoor_user)
        log("[SUCCESS] ACL DELUSER result: {}".format(result))
    except Exception as e:
        log("[FAIL] ACL DELUSER: {}".format(e))
        sys.exit(1)

    # 驗證已刪除
    log("\n[4] 驗證後門已移除...")
    try:
        users_after = r.execute_command("ACL", "USERS")
        if args.backdoor_user in users_after:
            log("[FAIL] 後門使用者仍然存在！: {}".format(users_after))
            sys.exit(1)
        else:
            log("[SUCCESS] 使用者清單 ({} 個): {}".format(len(users_after), users_after))
            log("[SUCCESS] 後門使用者 '{}' 已成功移除".format(args.backdoor_user))
    except Exception as e:
        log("[WARN] 驗證失敗: {}".format(e))

    # ACL SAVE 持久化清理結果
    log("\n[5] ACL SAVE 持久化清理結果...")
    try:
        save_result = r.execute_command("ACL", "SAVE")
        log("[SUCCESS] ACL SAVE result: {}".format(save_result))
        log("[SUCCESS] users.acl 已還原（後門帳號已從檔案中移除）")
    except Exception as e:
        log("[WARN] ACL SAVE failed: {} (後門僅從記憶體移除，重啟後從 users.acl 重載時可能復活)".format(e))
        log("[WARN] 建議手動編輯 users.acl 移除後門帳號行")

    # 最終確認
    log("\n[6] 最終確認...")
    try:
        final_acl = r.execute_command("ACL", "LIST")
        log("[INFO] 當前完整 ACL:")
        for entry in final_acl:
            log("  {}".format(entry))

        # 確認沒有可疑帳號
        known_users = {"healthcheck", "openc3", "scriptrunner", "admin", "default"}
        final_users = set(r.execute_command("ACL", "USERS"))
        unknown = final_users - known_users
        if unknown:
            log("[WARN] 發現未知使用者: {} (可能需要進一步調查)".format(unknown))
        else:
            log("[SUCCESS] 所有使用者均為已知合法帳號")
    except Exception as e:
        log("[INFO] Final check: {}".format(e))

    log("\n" + "=" * 60)
    log("[DONE] POC-02 清理完成 / Cleanup complete")
    log("=" * 60)

    # 提供驗證指令
    log("\n手動驗證指令 / Manual verification commands:")
    log("  docker exec openc3-redis redis-cli --user admin --pass adminpassword ACL USERS")
    log("  docker exec openc3-redis cat /config/users.acl")
    log("  docker exec openc3-redis sha256sum /config/users.acl")

    r.close()


if __name__ == "__main__":
    main()
