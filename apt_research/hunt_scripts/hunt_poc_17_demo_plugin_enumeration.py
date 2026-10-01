#!/usr/bin/env python3
"""
HUNT-POC17: COSMOS Demo Plugin 安裝偵測與攻擊面稽核
            COSMOS Demo Plugin Detection & Attack Surface Audit
================================================================

對應攻擊: POC-17 (C-18) — COSMOS demo plugin 未移除 → 攻擊面枚舉
MITRE ATT&CK: T1592.002, T1583, T1210, T1190
Sigma 規則: fs-001 (新增 .gem 檔偵測), web-002 (ScriptRunner 異常腳本)

偵測項目:
  H17-01: 檔案系統中存在 demo plugin 目錄
  H17-02: .env 中 OPENC3_DEMO=1 未被移除
  H17-03: HTTP API 確認 demo target (INST/INST2/EXAMPLE) 仍為 active
  H17-04: Demo 介面 UDP port (7779/7780/7781) 仍可連線
  H17-05: ScriptRunner 中存在 demo 腳本 (INST/EXAMPLE procedures)
  H17-06: Redis 中存在 demo 命名空間 key
  H17-07: Demo plugin 微服務仍在運行

Usage:
  python3 hunt_poc_17_demo_plugin_enumeration.py \\
      --target http://127.0.0.1:2900 \\
      --service-password openc3service \\
      --plugins-dir /path/to/plugins/DEFAULT \\
      --output-json /tmp/hunt_17_result.json
"""

import json
import argparse
import os
import socket
import sys
from datetime import datetime
from pathlib import Path

HUNT_ID   = "HUNT-POC17"
HUNT_NAME = "COSMOS Demo Plugin Detection & Attack Surface Audit"

# ============================================================================
# Sigma 規則摘要 (sigma_rules.yaml: fs-001)
# title: Suspicious Plugin .gem File
# id: fs-001
# detection:
#   new_gem: file_path contains 'plugins/DEFAULT/' AND file_name endswith '.gem'
#   known_prefixes: openc3-cosmos-cfs | openc3-cosmos-demo | ...
#   condition: new_gem and not known_prefixes
# level: high
# ============================================================================

DEMO_PLUGIN_NAMES   = ["openc3-cosmos-demo", "cosmos-demo", "openc3-demo"]
DEMO_TARGETS        = ["INST", "INST2", "EXAMPLE", "SYSTEM", "TEMPLATE"]
DEMO_INTERFACES     = ["INST_INT", "EXAMPLE_INT", "INST2_INT"]
DEMO_UDP_PORTS      = [7779, 7780, 7781, 7782]

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    import redis as redislib
    HAS_REDIS = True
except ImportError:
    HAS_REDIS = False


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


def api_get(sess, base, path):
    """HTTP GET 並回傳 JSON 或 None / HTTP GET and return JSON or None."""
    try:
        r = sess.get(base.rstrip("/") + path, timeout=8, verify=False)
        if r.status_code == 200:
            try:
                return r.json()
            except Exception:
                return r.text
        return None
    except Exception:
        return None


def hunt(args):
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Target: {}".format(args.target))
    print("  Finding: C-18 | Sigma: fs-001, web-002")
    print("=" * 70)

    # ================================================================
    # H17-01 & H17-02: 檔案系統 + .env 偵測
    # H17-01 & H17-02: Filesystem and .env detection
    # ================================================================
    print("\n[H17-01/02] 偵測 demo plugin 檔案系統殘留 / Filesystem detection...")
    plugins_dir = Path(args.plugins_dir)
    env_file    = Path(args.env_file) if args.env_file else None

    # 檔案系統掃描
    found_plugin_dirs = []
    if plugins_dir.exists():
        for p in plugins_dir.iterdir():
            if p.is_dir() and any(d in p.name.lower() for d in DEMO_PLUGIN_NAMES):
                found_plugin_dirs.append(str(p))
                alert = create_alert(
                    "H17-01", "HIGH", "T1592.002",
                    "發現 demo plugin 目錄: {} — 生產環境不應安裝 demo plugin".format(p.name),
                    "Demo plugin directory found: {} — should not be in production".format(p.name),
                    {"path": str(p), "contents": [f.name for f in p.iterdir()][:20]}
                )
                alerts.append(alert)
                print("\033[91m  [HIGH] [H17-01] Demo plugin 目錄: {}\033[0m".format(p))
        # 也掃描 .gem 檔案
        for gem in plugins_dir.rglob("*.gem"):
            if any(d in gem.name.lower() for d in DEMO_PLUGIN_NAMES):
                print("\033[93m  [WARN] Demo plugin gem 檔案: {}\033[0m".format(gem))
        if not found_plugin_dirs:
            print("\033[92m  [OK] 未發現 demo plugin 目錄\033[0m")
    else:
        print("  [INFO] plugins 目錄不存在: {}".format(plugins_dir))

    # .env 掃描
    if env_file and env_file.exists():
        for line in env_file.read_text().splitlines():
            stripped = line.strip()
            if stripped.startswith("OPENC3_DEMO") and not stripped.startswith("#"):
                if "=1" in stripped or "=true" in stripped.lower():
                    alert = create_alert(
                        "H17-02", "HIGH", "T1592.002",
                        ".env 中 OPENC3_DEMO=1 仍啟用 — demo plugin 將在啟動時自動安裝",
                        ".env OPENC3_DEMO=1 still enabled — demo plugin auto-installs on startup",
                        {"env_file": str(env_file), "line": stripped}
                    )
                    alerts.append(alert)
                    print("\033[91m  [HIGH] [H17-02] .env: {}\033[0m".format(stripped))

    # ================================================================
    # H17-03: HTTP API 確認 demo target 是否 active
    # H17-03: HTTP API check for active demo targets
    # ================================================================
    print("\n[H17-03] 偵測 demo target 是否 active / Checking active demo targets via API...")
    if not HAS_REQUESTS:
        print("  [SKIP] requests 未安裝 — pip install requests")
    else:
        host = args.target.split("//")[-1].split(":")[0]
        sess = requests.Session()
        sess.headers.update({
            "Authorization": args.service_password,
            "OPENC3-AUTHORIZATION": args.service_password,
        })

        targets = api_get(sess, args.target, "/openc3-api/targets?scope=DEFAULT")
        if targets and isinstance(targets, list):
            demo_active = [t for t in targets if t in DEMO_TARGETS]
            if demo_active:
                alert = create_alert(
                    "H17-03", "HIGH", "T1210",
                    "Demo target 仍為 active: {} — 攻擊者可利用已知 MID/APID 格式發送命令".format(demo_active),
                    "Demo targets still active: {} — attacker can exploit known MID/APID formats".format(demo_active),
                    {"demo_targets": demo_active, "all_targets": targets[:30]}
                )
                alerts.append(alert)
                print("\033[91m  [HIGH] [H17-03] Demo targets active: {}\033[0m".format(demo_active))
            else:
                print("\033[92m  [OK] API 未回傳 demo target\033[0m")

        # 確認 demo 介面
        interfaces = api_get(sess, args.target, "/openc3-api/interfaces?scope=DEFAULT")
        if isinstance(interfaces, list):
            demo_intfs = [i for i in interfaces if any(d in str(i) for d in DEMO_INTERFACES)]
            if demo_intfs:
                alert = create_alert(
                    "H17-03", "MEDIUM", "T1210",
                    "Demo 介面仍存在: {} — UDP 監聽埠已開啟".format(demo_intfs),
                    "Demo interfaces still exist: {} — UDP listener ports are open".format(demo_intfs),
                    {"demo_interfaces": demo_intfs}
                )
                alerts.append(alert)
                print("\033[93m  [MEDIUM] [H17-03] Demo interfaces: {}\033[0m".format(demo_intfs))

        # 確認已安裝 plugin 列表
        plugins = api_get(sess, args.target, "/openc3-api/plugins?scope=DEFAULT")
        if plugins and isinstance(plugins, list):
            demo_plugins = [p for p in plugins if any(d in str(p).lower() for d in DEMO_PLUGIN_NAMES)]
            if demo_plugins:
                alert = create_alert(
                    "H17-07", "HIGH", "T1190",
                    "Demo plugin 已安裝: {} — 完整攻擊介面已暴露".format(demo_plugins),
                    "Demo plugin installed: {} — full attack interface exposed".format(demo_plugins),
                    {"demo_plugins": demo_plugins}
                )
                alerts.append(alert)
                print("\033[91m  [HIGH] [H17-07] Installed demo plugins: {}\033[0m".format(demo_plugins))

        # ScriptRunner demo 腳本
        scripts = api_get(sess, args.target, "/script-api/scripts?scope=DEFAULT")
        if scripts and isinstance(scripts, list):
            demo_scripts = [s for s in scripts
                            if any(d.lower() in str(s).lower()
                                   for d in ["demo", "inst", "example"])]
            if demo_scripts:
                alert = create_alert(
                    "H17-05", "MEDIUM", "T1059",
                    "ScriptRunner 中存在 {} 個 demo 腳本 — 任何已認證使用者均可執行".format(len(demo_scripts)),
                    "ScriptRunner contains {} demo scripts — any authenticated user can run them".format(len(demo_scripts)),
                    {"demo_scripts": demo_scripts[:20]}
                )
                alerts.append(alert)
                print("\033[93m  [MEDIUM] [H17-05] Demo scripts in ScriptRunner: {}\033[0m".format(
                    len(demo_scripts)))
            else:
                print("\033[92m  [OK] 未發現 ScriptRunner demo 腳本\033[0m")

    # ================================================================
    # H17-04: UDP port 探測 (demo 介面 7779/7780/7781)
    # H17-04: UDP port probe for demo interfaces
    # ================================================================
    print("\n[H17-04] 探測 demo 介面 UDP port / Probing demo interface UDP ports...")
    open_demo_ports = []
    for port in DEMO_UDP_PORTS:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.5)
            target_host = args.target.split("//")[-1].split(":")[0]
            # 最小 CCSDS NOOP-style 探測封包
            probe = b"\x18\x00\xC0\x00\x00\x01\x00"
            s.sendto(probe, (target_host, port))
            try:
                data, _ = s.recvfrom(1024)
                open_demo_ports.append(port)
                print("\033[91m  [HIGH] [H17-04] UDP port {} 有回應 — demo 介面 active!\033[0m".format(port))
            except socket.timeout:
                # 無回應但可能有監聽
                open_demo_ports.append(port)
                print("\033[93m  [WARN] UDP port {} 可發送封包 (可能有監聽)\033[0m".format(port))
            s.close()
        except OSError:
            print("  [-] UDP port {} 不可達".format(port))

    if open_demo_ports:
        alert = create_alert(
            "H17-04", "HIGH", "T1583",
            "Demo 介面 UDP port 仍開放: {} — 無認證 CCSDS 命令可發送".format(open_demo_ports),
            "Demo interface UDP ports still open: {} — unauthenticated CCSDS commands accepted".format(open_demo_ports),
            {"open_ports": open_demo_ports}
        )
        alerts.append(alert)
    else:
        print("\033[92m  [OK] Demo UDP port 均不可達\033[0m")

    # ================================================================
    # H17-06: Redis demo namespace key 掃描
    # H17-06: Redis demo namespace key scan
    # ================================================================
    print("\n[H17-06] 掃描 Redis demo namespace key / Scanning Redis demo keys...")
    if not HAS_REDIS:
        print("  [SKIP] redis-py 未安裝 — pip install redis")
    elif args.redis_password:
        try:
            r = redislib.Redis(
                host=args.redis_host, port=args.redis_port,
                username=args.redis_user, password=args.redis_password,
                decode_responses=True, socket_timeout=5
            )
            demo_keys = []
            for pat in ["*demo*", "*INST*", "*EXAMPLE*", "*cosmos-demo*"]:
                for k in r.scan_iter(match=pat, count=500):
                    if k not in demo_keys:
                        demo_keys.append(k)
            if demo_keys:
                alert = create_alert(
                    "H17-06", "MEDIUM", "T1592.002",
                    "Redis 中發現 {} 個 demo 相關 key — demo plugin 狀態殘留".format(len(demo_keys)),
                    "Redis contains {} demo-related keys — demo plugin state residue".format(len(demo_keys)),
                    {"demo_keys": demo_keys[:30]}
                )
                alerts.append(alert)
                print("\033[93m  [MEDIUM] [H17-06] {} Redis demo keys found\033[0m".format(len(demo_keys)))
            else:
                print("\033[92m  [OK] Redis 中無 demo namespace key\033[0m")
            r.close()
        except Exception as e:
            print("  [ERR] Redis: {}".format(e))
    else:
        print("  [SKIP] --redis-password 未指定")

    # ================================================================
    # 彙總 / Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警 — Demo plugin 攻擊面已確認\033[0m".format(
            HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
        print("\n  [建議] 移除 demo plugin:")
        print("    1. 在 .env 中將 OPENC3_DEMO=1 移除或改為 OPENC3_DEMO=0")
        print("    2. docker exec openc3-cosmos-cmd-tlm-api /openc3/bin/openc3cli uninstall openc3-cosmos-demo")
    else:
        print("\033[92m[RESULT] {} 未發現 demo plugin 攻擊面\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "target": args.target,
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
    parser.add_argument("--target", default="http://127.0.0.1:2900",
                        help="OpenC3 COSMOS URL")
    parser.add_argument("--service-password", default="openc3service",
                        help="OpenC3 service API password")
    parser.add_argument("--plugins-dir", default="./plugins/DEFAULT",
                        help="plugins/DEFAULT 目錄路徑")
    parser.add_argument("--env-file", default="./.env",
                        help=".env 檔案路徑")
    parser.add_argument("--redis-host", default="localhost")
    parser.add_argument("--redis-port", type=int, default=6379)
    parser.add_argument("--redis-user", default="openc3")
    parser.add_argument("--redis-password", default=None,
                        help="Redis 密碼 (選填，不填則略過 Redis 掃描)")
    parser.add_argument("--output-json", default=None,
                        help="輸出 JSON 報告路徑 / Output JSON report path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
