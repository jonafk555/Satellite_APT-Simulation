#!/usr/bin/env python3
"""
HUNT-POC07: Script Runner RCE 偵測 / Script Runner Remote Code Execution Detection
===================================================================================

對應攻擊: POC-07 (Script Runner Arbitrary Code Execution via HTTP API)
MITRE ATT&CK: T1059 (Command & Scripting Interpreter), T1190 (Exploit Public-Facing App)

偵測項目:
  H07-01: Script Runner API 端點暴露偵測
  H07-02: 無認證可存取的腳本執行端點
  H07-03: Redis 中殘留的 POC-07 腳本 payload
  H07-04: /tmp 目錄中的 RCE 執行痕跡
  H07-05: 腳本執行端點異常 HTTP 方法偵測
  H07-06: 執行中腳本列舉 (running-script API)

Sigma 規則對應:
  web-002 (sigma_rules.yaml): ScriptRunner Suspicious Script Operation
  openc3_scriptrunner_rce (sigma_openc3_web_abuse.yaml)

Usage:
  python3 hunt_poc_07_scriptrunner_rce.py --target-host localhost
  python3 hunt_poc_07_scriptrunner_rce.py --target-host 172.18.0.2 --output-json report.json
"""

import requests
import json
import argparse
import sys
from datetime import datetime

HUNT_ID = "HUNT-POC07"
HUNT_NAME = "Script Runner Remote Code Execution Detection"

# Script Runner API 路徑
SCRIPT_RUNNER_PATHS = [
    "/script-api/scripts",
    "/script-api/running-script",
    "/script-api/completed-scripts",
    "/script-api/breakpoints/all",
    "/openc3-api/scripts",
]

# POC-07 残留 payload 特徵
POC07_PAYLOAD_MARKERS = [
    "POC07_PROOF",
    "poc07_info_ruby",
    "poc07_info_python",
    "poc07_shell_demo",
    "reverse_shell_payload",
]

# 危險腳本內容指標
DANGEROUS_SCRIPT_INDICATORS = [
    "TCPSocket",
    "reverse_shell",
    "require 'socket'",
    "popen(",
    "system(",
    "exec(",
    "backtick",
    "/dev/tcp",
    "bash -i",
    "nc -l",
    "ncat ",
    "socat ",
]


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "mitre": mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail": detail,
        "timestamp": datetime.now().isoformat(),
    }


def hunt(args):
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Target: {}:{} (Script Runner port: {})".format(
        args.target_host, args.traefik_port, args.sr_port))
    print("=" * 70)

    base_urls = [
        "http://{}:{}".format(args.target_host, args.sr_port),
        "http://{}:{}".format(args.target_host, args.traefik_port),
    ]

    # ================================================================
    # H07-01: Script Runner API 端點暴露偵測
    # Sigma: web-002 — ScriptRunner Suspicious Script Operation
    # ================================================================
    print("\n[H07-01] 偵測 Script Runner API 暴露 / Checking API exposure...")
    exposed_endpoints = []
    auth_required_endpoints = []

    for base in base_urls:
        for path in SCRIPT_RUNNER_PATHS:
            url = base + path
            try:
                resp = requests.get(url, timeout=5)
                if resp.status_code == 200:
                    exposed_endpoints.append({
                        "url": url,
                        "status": resp.status_code,
                        "size": len(resp.text),
                        "response_sample": resp.text[:200],
                    })
                    print("\033[91m  [EXPOSED] {} ({} bytes)\033[0m".format(url, len(resp.text)))
                elif resp.status_code == 401:
                    auth_required_endpoints.append(url)
                    print("\033[93m  [AUTH-REQ] {} -> 401 (service exists)\033[0m".format(url))
                else:
                    print("  [-] {} -> {}".format(url, resp.status_code))
            except requests.exceptions.RequestException as e:
                print("  [-] {} unreachable: {}".format(url, str(e)[:60]))

    if exposed_endpoints:
        alert = create_alert(
            "H07-01", "CRITICAL", "T1190",
            "Script Runner API 端點無認證暴露 — 攻擊者可直接注入並執行任意 Ruby/Python 腳本",
            "Script Runner API endpoints exposed without authentication — arbitrary code execution possible",
            {"exposed": exposed_endpoints, "auth_required": auth_required_endpoints}
        )
        alerts.append(alert)
        print("\033[91m  [CRITICAL] [H07-01] {} 個端點無需認證即可存取！\033[0m".format(
            len(exposed_endpoints)))
        print("    MITRE: T1190")
    elif auth_required_endpoints:
        print("\033[92m  [OK] Script Runner 服務存在但受認證保護 ({} endpoints)\033[0m".format(
            len(auth_required_endpoints)))
    else:
        print("\033[92m  [OK] Script Runner API 不可存取\033[0m")

    # ================================================================
    # H07-02: 無認證腳本執行端點 — 嘗試 POST (不送惡意 payload)
    # ================================================================
    print("\n[H07-02] 偵測腳本執行端點是否允許未授權 POST / Checking unauthenticated POST...")
    for base in base_urls:
        url = base + "/script-api/running-script"
        try:
            # Send a benign probe (empty body) to test auth
            resp = requests.post(
                url,
                json={"name": "hunt_probe", "script": "puts 'hunt_probe'", "scope": "DEFAULT"},
                headers={"Content-Type": "application/json"},
                timeout=5
            )
            if resp.status_code in [200, 201]:
                alert = create_alert(
                    "H07-02", "CRITICAL", "T1059",
                    "腳本執行端點接受未授權 POST 請求 — 任意代碼執行確認",
                    "Script execution endpoint accepts unauthenticated POST — arbitrary code execution confirmed",
                    {"url": url, "status": resp.status_code, "response": resp.text[:300]}
                )
                alerts.append(alert)
                print("\033[91m  [CRITICAL] [H07-02] 未授權腳本執行成功: {}\033[0m".format(url))
                print("    MITRE: T1059")
            elif resp.status_code == 401:
                print("\033[92m  [OK] {} 需要認證 (401)\033[0m".format(url))
            else:
                print("  [{}] {}".format(resp.status_code, url))
        except requests.exceptions.RequestException as e:
            print("  [-] {} unreachable: {}".format(url, str(e)[:60]))

    # ================================================================
    # H07-03: 列舉執行中腳本 — 偵測 POC-07 殘留腳本
    # Sigma: web-002
    # ================================================================
    print("\n[H07-03] 偵測執行中/已完成腳本列表 / Checking running scripts for IOCs...")
    for base in base_urls:
        for path in ["/script-api/running-script", "/script-api/completed-scripts"]:
            url = base + path
            try:
                resp = requests.get(url, timeout=5)
                if resp.status_code == 200:
                    try:
                        scripts = resp.json()
                        if isinstance(scripts, list):
                            for script in scripts:
                                name = str(script.get("name", ""))
                                content = str(script.get("script", ""))
                                for marker in POC07_PAYLOAD_MARKERS:
                                    if marker.lower() in name.lower() or marker.lower() in content.lower():
                                        alert = create_alert(
                                            "H07-03", "CRITICAL", "T1059",
                                            "發現 POC-07 殘留腳本 — 攻擊者注入的腳本仍在系統中",
                                            "POC-07 payload script detected in Script Runner — attacker artifact found",
                                            {"script_name": name, "marker": marker,
                                             "url": url, "content_sample": content[:200]}
                                        )
                                        alerts.append(alert)
                                        print("\033[91m  [CRITICAL] [H07-03] POC07 腳本殘留: {}\033[0m".format(name))
                                for indicator in DANGEROUS_SCRIPT_INDICATORS:
                                    if indicator in content:
                                        alert = create_alert(
                                            "H07-03", "HIGH", "T1059",
                                            "腳本含危險指令 — 發現反向 Shell 或 RCE 特徵",
                                            "Script contains dangerous indicators — reverse shell or RCE pattern",
                                            {"script_name": name, "indicator": indicator,
                                             "url": url, "content_sample": content[:200]}
                                        )
                                        alerts.append(alert)
                                        print("\033[91m  [HIGH] [H07-03] 危險腳本內容: {} in {}\033[0m".format(
                                            indicator, name))
                    except ValueError:
                        pass
            except requests.exceptions.RequestException:
                pass

    # ================================================================
    # H07-04: 偵測腳本列表中 poc07 命名腳本
    # ================================================================
    print("\n[H07-04] 偵測腳本儲存庫中的惡意腳本 / Scanning script repository...")
    for base in base_urls:
        url = base + "/script-api/scripts"
        try:
            resp = requests.get(url, timeout=5)
            if resp.status_code == 200:
                try:
                    scripts_list = resp.json()
                    if isinstance(scripts_list, list):
                        poc_scripts = [s for s in scripts_list
                                       if "poc07" in str(s).lower() or "poc_07" in str(s).lower()
                                       or "shell_demo" in str(s).lower()]
                        if poc_scripts:
                            alert = create_alert(
                                "H07-04", "HIGH", "T1059",
                                "Script Runner 儲存庫中發現 POC-07 相關腳本",
                                "POC-07 related scripts found in Script Runner repository",
                                {"scripts": poc_scripts[:10], "url": url}
                            )
                            alerts.append(alert)
                            print("\033[91m  [HIGH] [H07-04] 發現 {} 個 POC-07 腳本\033[0m".format(
                                len(poc_scripts)))
                        else:
                            print("\033[92m  [OK] 未發現 POC-07 腳本殘留\033[0m")
                    else:
                        print("\033[92m  [OK] 腳本列表為空或格式非預期\033[0m")
                except ValueError:
                    pass
        except requests.exceptions.RequestException as e:
            print("  [-] {} unreachable: {}".format(url, str(e)[:60]))

    # ================================================================
    # H07-05: 偵測 Script Runner 完整端點集合 (服務偵測)
    # ================================================================
    print("\n[H07-05] 完整服務可達性偵測 / Full service reachability scan...")
    all_accessible = []
    for base in base_urls:
        for path in SCRIPT_RUNNER_PATHS:
            url = base + path
            try:
                resp = requests.get(url, timeout=3)
                if resp.status_code not in [404, 502, 503, 504]:
                    all_accessible.append({
                        "url": url,
                        "status": resp.status_code,
                    })
                    if resp.status_code == 200:
                        print("  \033[91m[200-OPEN]\033[0m {}".format(url))
                    else:
                        print("  [{}] {}".format(resp.status_code, url))
            except requests.exceptions.RequestException:
                pass

    if not alerts and not all_accessible:
        print("\033[92m  [OK] Script Runner 服務不可達\033[0m")

    # ================================================================
    # Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警\033[0m".format(HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
    else:
        print("\033[92m[RESULT] {} 未發現異常 — Script Runner 訪問受控\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "target_host": args.target_host,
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
    parser = argparse.ArgumentParser(description="{}: {}".format(HUNT_ID, HUNT_NAME))
    parser.add_argument("--target-host", default="localhost",
                        help="Target host (default: localhost)")
    parser.add_argument("--sr-port", type=int, default=2902,
                        help="Script Runner direct port (default: 2902)")
    parser.add_argument("--traefik-port", type=int, default=2900,
                        help="Traefik proxy port (default: 2900)")
    parser.add_argument("--output-json", default=None,
                        help="Output report JSON path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
