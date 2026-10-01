#!/usr/bin/env python3
"""
HUNT-POC24: 路由後門插件偵測 / Route Backdoor Plugin Detection
===============================================================

對應攻擊: POC-24 (CS-07) — Route Backdoor Plugin Build & Install
MITRE ATT&CK: T1195.002, T1543, T1090.003, T1078
SPARTA v3.1:  PER-0001, EX-0001.01, EXF-0003

偵測項目:
  H24-01: openc3-cosmos-route-backdoor 插件原始碼目錄存在
  H24-02: .gem 檔案在非預期路徑被建立
  H24-03: OpenC3 API 顯示 route-backdoor 插件已安裝
  H24-04: 端口 2950 開放 — Redis TCP 代理後門存在
  H24-05: plugin.txt 中含 MICROSERVICE REDIS_PROXY 定義
  H24-06: openc3-operator 容器內發現 redis_tcp_proxy.rb 程序
  H24-07: Traefik 路由表出現 /system-status 前綴偽裝 (T1090.003)
  H24-08: Redis 6379 端口從容器外部可觸達 (T1078)

Sigma 規則對應:
  sigma_container_persistence.yaml

Usage:
  python3 hunt_poc_24_route_backdoor_activate.py --target http://127.0.0.1:2900
  python3 hunt_poc_24_route_backdoor_activate.py --backdoor-dir ../../cosmos-project/openc3-cosmos-route-backdoor
  python3 hunt_poc_24_route_backdoor_activate.py --output-json report.json
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path

HUNT_ID   = "HUNT-POC24"
HUNT_NAME = "Route Backdoor Plugin Detection"

PLUGIN_NAME    = "openc3-cosmos-route-backdoor"
BACKDOOR_PORT  = 2950
REDIS_PORT     = 6379

# plugin.txt 惡意指標模式
PLUGIN_TXT_IOC_PATTERNS = [
    (r"MICROSERVICE\s+REDIS_PROXY",   "H24-05", "CRITICAL", "T1090.003",
     "plugin.txt 定義 REDIS_PROXY 微服務 — Redis 代理後門"),
    (r"ROUTE_PREFIX\s*/system-status","H24-07", "HIGH",     "T1090.003",
     "偽裝為 /system-status 的 Traefik 路由 — 隱藏後門端點"),
    (r"redis|6379",                   "H24-08", "HIGH",     "T1078",
     "plugin.txt 含 Redis 端口引用 — 確認 Redis 代理意圖"),
    (r"MICROSERVICE_PORT\s+2950",     "H24-04", "CRITICAL", "T1090.003",
     "後門微服務使用端口 2950"),
]

# 容器內可疑進程模式
SUSPICIOUS_PROC_PATTERNS = [
    r"redis_tcp_proxy",
    r"ruby.*proxy",
    r"socat.*6379",
    r"nc.*6379",
]

try:
    import requests
    requests.packages.urllib3.disable_warnings()
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    return {
        "rule_id":        rule_id,
        "severity":       severity,
        "mitre":          mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail":         detail,
        "timestamp":      datetime.now().isoformat(),
    }


def check_port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    """TCP 連線測試端口是否開放。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.close()
        return True
    except Exception:
        return False


def docker_exec_ps(container: str) -> list:
    """取得容器進程列表。"""
    try:
        r = subprocess.run(
            ["docker", "exec", container, "ps", "auxww"],
            capture_output=True, text=True, timeout=10,
        )
        return r.stdout.splitlines()
    except Exception:
        return []


def docker_exec_find_files(container: str, pattern: str) -> list:
    """在容器中搜尋可疑檔案。"""
    try:
        r = subprocess.run(
            ["docker", "exec", container, "find", "/",
             "-name", pattern, "-type", "f", "2>/dev/null"],
            capture_output=True, text=True, timeout=15,
        )
        return [l.strip() for l in r.stdout.splitlines() if l.strip()]
    except Exception:
        return []


def check_openc3_plugins(target: str, service_password: str) -> list:
    """查詢 OpenC3 API 已安裝插件列表。"""
    if not HAS_REQUESTS:
        return []
    try:
        sess = requests.Session()
        sess.headers.update({
            "Authorization": service_password,
            "OPENC3-AUTHORIZATION": service_password,
        })
        r = sess.get(f"{target}/openc3-api/plugins?scope=DEFAULT",
                     verify=False, timeout=8)
        if r.status_code == 200:
            return r.json() if r.text else []
        return []
    except Exception:
        return []


def hunt(args):
    alerts = []
    ts     = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print(f"[{ts()}] {HUNT_ID} — {HUNT_NAME}")
    print(f"  Target: {args.target}")
    print("=" * 70)

    # ================================================================
    # Phase 1: 後門原始碼目錄存在性檢查
    # ================================================================
    print(f"\n[PHASE 1] 後門原始碼稽核 / Backdoor source directory audit...")
    backdoor_dir = Path(args.backdoor_dir).resolve() if args.backdoor_dir else None

    if backdoor_dir and backdoor_dir.exists():
        a = create_alert(
            "H24-01", "HIGH", "T1195.002",
            f"後門插件原始碼目錄存在: {backdoor_dir} — 供應鏈污染風險",
            f"Backdoor plugin source directory present: {backdoor_dir} — supply chain risk",
            {"path": str(backdoor_dir)},
        )
        alerts.append(a)
        print(f"\033[91m  [HIGH] [H24-01] 後門原始碼目錄存在: {backdoor_dir}\033[0m")

        # 掃描 plugin.txt 惡意指標
        plugin_txt = backdoor_dir / "plugin.txt"
        if plugin_txt.exists():
            content = plugin_txt.read_text(errors="replace")
            print(f"  [+] plugin.txt 存在 ({len(content)} bytes) — 分析內容...")
            for pattern, rule_id, severity, mitre, desc in PLUGIN_TXT_IOC_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    a = create_alert(
                        rule_id, severity, mitre,
                        desc,
                        desc,
                        {"file": "plugin.txt", "matched_pattern": pattern,
                         "snippet": content[:200]},
                    )
                    alerts.append(a)
                    color = "\033[91m" if severity == "CRITICAL" else "\033[93m"
                    print(f"{color}  [{severity}] [{rule_id}] {desc}\033[0m")

        # 掃描 .gem 檔案存在性
        gem_files = list(backdoor_dir.rglob("*.gem"))
        if gem_files:
            a = create_alert(
                "H24-02", "CRITICAL", "T1195.002",
                f"發現已建構的 .gem 檔案 — 後門即將可安裝: {[str(g) for g in gem_files]}",
                f"Pre-built .gem found — backdoor ready to install: {[str(g) for g in gem_files]}",
                {"gem_files": [str(g) for g in gem_files]},
            )
            alerts.append(a)
            print(f"\033[91m  [CRITICAL] [H24-02] 已建構的 .gem 存在: {gem_files}\033[0m")

        # 列出所有檔案
        print(f"  [i] 後門目錄內容:")
        for f in sorted(backdoor_dir.rglob("*")):
            if f.is_file():
                print(f"      {f.relative_to(backdoor_dir)}  ({f.stat().st_size} bytes)")
    else:
        print(f"\033[92m  [OK] 後門原始碼目錄不存在: {backdoor_dir}\033[0m")

    # ================================================================
    # Phase 2: OpenC3 插件 API 檢查
    # ================================================================
    print(f"\n[PHASE 2] OpenC3 插件安裝狀態 / OpenC3 plugin installation check...")
    if not HAS_REQUESTS:
        print(f"  [-] requests 未安裝 — pip install requests")
    else:
        plugins = check_openc3_plugins(args.target, args.service_password)
        print(f"  [+] 已安裝插件數: {len(plugins) if isinstance(plugins, list) else '?'}")
        backdoor_installed = any(
            PLUGIN_NAME in str(p) for p in (plugins if isinstance(plugins, list) else [])
        )
        if backdoor_installed:
            a = create_alert(
                "H24-03", "CRITICAL", "T1543",
                f"{PLUGIN_NAME} 已安裝至 OpenC3 — Redis 代理後門正在運行",
                f"{PLUGIN_NAME} installed in OpenC3 — Redis proxy backdoor is active",
                {"plugin_name": PLUGIN_NAME, "plugins_found": plugins},
            )
            alerts.append(a)
            print(f"\033[91m  [CRITICAL] [H24-03] 後門插件已安裝!\033[0m")
        else:
            print(f"\033[92m  [OK] {PLUGIN_NAME} 未安裝\033[0m")

    # ================================================================
    # Phase 3: 端口探測
    # ================================================================
    print(f"\n[PHASE 3] 後門端口探測 / Backdoor port probing...")
    host = args.target.split("//")[-1].split(":")[0]

    # H24-04: 端口 2950
    if check_port_open(host, BACKDOOR_PORT):
        a = create_alert(
            "H24-04", "CRITICAL", "T1090.003",
            f"端口 {BACKDOOR_PORT} 開放 — Redis TCP 代理後門已激活",
            f"Port {BACKDOOR_PORT} open — Redis TCP proxy backdoor is active",
            {"host": host, "port": BACKDOOR_PORT},
        )
        alerts.append(a)
        print(f"\033[91m  [CRITICAL] [H24-04] 端口 {BACKDOOR_PORT} 開放! Redis 代理後門激活\033[0m")
    else:
        print(f"\033[92m  [OK] 端口 {BACKDOOR_PORT} 未開放\033[0m")

    # H24-08: Redis 端口 6379 外部可達
    if check_port_open(host, REDIS_PORT) and host not in ("127.0.0.1", "localhost", "::1"):
        a = create_alert(
            "H24-08", "CRITICAL", "T1078",
            f"Redis 6379 從外部 ({host}) 可達 — 未授權的 Redis 存取",
            f"Redis 6379 reachable from external host ({host}) — unauthorized Redis access",
            {"host": host, "port": REDIS_PORT},
        )
        alerts.append(a)
        print(f"\033[91m  [CRITICAL] [H24-08] Redis 6379 從外部可達!\033[0m")
    else:
        print(f"\033[92m  [OK] Redis 6379 在此來源無法直接存取\033[0m")

    # ================================================================
    # Phase 4: 容器內進程與檔案檢查
    # ================================================================
    if args.container:
        print(f"\n[PHASE 4] 容器 {args.container} 進程與檔案分析...")

        # 進程掃描
        ps_lines = docker_exec_ps(args.container)
        for line in ps_lines:
            for pattern in SUSPICIOUS_PROC_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    a = create_alert(
                        "H24-06", "CRITICAL", "T1543",
                        f"容器內發現 Redis 代理相關進程: {line.strip()[:80]}",
                        f"Redis proxy process found in container: {line.strip()[:80]}",
                        {"container": args.container, "process_line": line.strip()},
                    )
                    alerts.append(a)
                    print(f"\033[91m  [CRITICAL] [H24-06] 可疑進程: {line.strip()[:80]}\033[0m")

        # 檔案掃描
        for pattern in ["redis_tcp_proxy.rb", "*.gem"]:
            found_files = docker_exec_find_files(args.container, pattern)
            for fpath in found_files:
                if "route" in fpath.lower() or "backdoor" in fpath.lower() or "proxy" in fpath.lower():
                    a = create_alert(
                        "H24-06", "HIGH", "T1543",
                        f"容器內發現可疑檔案: {fpath}",
                        f"Suspicious file found in container: {fpath}",
                        {"container": args.container, "file": fpath},
                    )
                    alerts.append(a)
                    print(f"\033[93m  [HIGH] [H24-06] 可疑檔案: {fpath}\033[0m")
    else:
        print(f"\n[PHASE 4] 未指定 --container — 跳過容器內部分析")
        print(f"  手動驗證: docker exec openc3-operator ps auxww | grep redis")

    # ================================================================
    # Phase 5: 網路連線分析 (netstat)
    # ================================================================
    print(f"\n[PHASE 5] 網路監聽狀態分析 / Network listening state analysis...")
    try:
        r = subprocess.run(
            ["ss", "-tlnp"],
            capture_output=True, text=True, timeout=10,
        )
        output = r.stdout
        if ":2950" in output:
            a = create_alert(
                "H24-04", "CRITICAL", "T1090.003",
                f"主機 ss -tlnp 確認端口 2950 正在監聽",
                f"Host ss -tlnp confirms port 2950 is listening",
                {"ss_output": output},
            )
            alerts.append(a)
            print(f"\033[91m  [CRITICAL] [H24-04] ss 確認 2950 正在監聽!\033[0m")
        else:
            print(f"\033[92m  [OK] ss 未顯示 2950 監聽\033[0m")
    except FileNotFoundError:
        print(f"  [-] ss 不可用 — 嘗試 netstat")
        try:
            r = subprocess.run(
                ["netstat", "-tlnp"],
                capture_output=True, text=True, timeout=10,
            )
            if "2950" in r.stdout:
                print(f"\033[91m  [CRITICAL] 端口 2950 監聽確認!\033[0m")
        except Exception:
            print(f"  [-] netstat 不可用")

    # ================================================================
    # Summary
    # ================================================================
    sev_counts = {}
    for a in alerts:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print(f"\033[91m[RESULT] {HUNT_ID} 發現 {len(alerts)} 個後門相關告警\033[0m")
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if sev_counts.get(s, 0):
                print(f"  {s}: {sev_counts[s]}")
        print(f"\n  [!] 如端口 2950 開放，立即隔離容器: docker stop openc3-operator")
    else:
        print(f"\033[92m[RESULT] {HUNT_ID} 未發現路由後門插件活動指標\033[0m")
    print("=" * 70)

    result = {
        "hunt_id":         HUNT_ID,
        "hunt_name":       HUNT_NAME,
        "timestamp":       datetime.now().isoformat(),
        "status":          "ALERT" if alerts else "CLEAN",
        "alert_count":     len(alerts),
        "severity_counts": sev_counts,
        "alerts":          alerts,
    }

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[+] Report saved: {args.output_json}")

    return result


def main():
    parser = argparse.ArgumentParser(
        description=f"{HUNT_ID}: {HUNT_NAME}")
    parser.add_argument("--target", default="http://127.0.0.1:2900",
                        help="OpenC3 COSMOS URL")
    parser.add_argument("--service-password", default="openc3service",
                        help="OpenC3 service password")
    parser.add_argument("--backdoor-dir", default=None,
                        help="Path to openc3-cosmos-route-backdoor source directory")
    parser.add_argument("--container", default=None,
                        help="Docker container name (e.g. openc3-operator)")
    parser.add_argument("--output-json", default=None,
                        help="Save results to JSON file")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
