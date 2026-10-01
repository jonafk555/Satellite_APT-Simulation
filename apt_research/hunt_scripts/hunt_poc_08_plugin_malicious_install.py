#!/usr/bin/env python3
"""
HUNT-POC08: 惡意插件安裝偵測 / Malicious Plugin Installation Detection
========================================================================

對應攻擊: POC-08 (Malicious Plugin Install — No Signature Verification)
MITRE ATT&CK: T1195.002 (Supply Chain), T1505 (Server Software Component),
              T1543 (Create or Modify System Process)
SPARTA: PER-0002.01, EX-0012.01

偵測項目:
  H08-01: plugins/DEFAULT/ 目錄中未知 .gem 檔案偵測
  H08-02: 惡意插件 beacon 檔案存在偵測 (/tmp/poc08_evil_beacon.json)
  H08-03: plugin_instance.json 含惡意 microservice 定義
  H08-04: 已安裝插件列表審計 (API 方式)
  H08-05: microservices 目錄中異常 .rb 腳本偵測
  H08-06: plugin gem SHA256 完整性驗證

Sigma 規則對應:
  fs-001 (sigma_rules.yaml): Suspicious Plugin .gem File
  fs-002 (sigma_rules.yaml): plugin.txt Contains Dangerous Command
  openc3_plugin_upload_malicious (sigma_openc3_web_abuse.yaml)

Usage:
  python3 hunt_poc_08_plugin_malicious_install.py --plugins-dir /path/to/plugins/DEFAULT
  python3 hunt_poc_08_plugin_malicious_install.py --target http://localhost:2900 --output-json report.json
"""

import os
import json
import argparse
import sys
import hashlib
import re
from pathlib import Path
from datetime import datetime

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

HUNT_ID = "HUNT-POC08"
HUNT_NAME = "Malicious Plugin Installation Detection"

# Known-legitimate plugin prefixes (add your custom plugins here)
KNOWN_PLUGIN_PREFIXES = [
    "openc3-cosmos-cfs",
    "openc3-cosmos-demo",
    "openc3-cosmos-tool-",
    "openc3-cosmos-base",
    "openc3-cosmos-init",
    "openc3-cosmos-system",
    "openc3-cosmos-scriptrunner",
    "openc3-cosmos-web",
]

# POC-08 specific indicators
POC08_INDICATORS = {
    "beacon_file": "/tmp/poc08_evil_beacon.json",
    "beacon_err": "/tmp/poc08_evil_beacon.json.err",
    "plugin_name": "openc3-cosmos-evilplugin",
    "gem_version": "6.6.6",
    "xss_payload": "poc08_xss.js",
    "microservice_class": "EvilMicroservice",
    "microservice_name": "EVILMSVC",
}

# Dangerous content patterns in plugin files
DANGEROUS_PLUGIN_CONTENT = [
    "/dev/tcp/",
    "bash -i",
    "nc -el",
    "nc -l",
    "ncat ",
    "socat ",
    "eval(",
    "reverse_shell",
    "TCPSocket.new",
    "TCPSocket.open",
    "require 'socket'",
    "POC-08",
    "EVILMSVC",
    "poc08_xss",
    "__poc08_xss_beacon__",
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


def sha256_file(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except Exception:
        return None


def hunt(args):
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Plugins dir: {}".format(args.plugins_dir))
    print("  API target: {}".format(args.target))
    print("=" * 70)

    plugins_path = Path(args.plugins_dir)

    # ================================================================
    # H08-01: plugins/DEFAULT/ 目錄中未知 .gem 檔案偵測
    # Sigma: fs-001 — Suspicious Plugin .gem File
    # ================================================================
    print("\n[H08-01] 偵測未知 .gem 插件 / Scanning for unknown .gem files...")
    if plugins_path.exists():
        gem_files = list(plugins_path.rglob("*.gem"))
        unknown_gems = []
        for gem in gem_files:
            gem_name = gem.name
            is_known = any(gem_name.startswith(p) for p in KNOWN_PLUGIN_PREFIXES)
            sha = sha256_file(gem)
            print("  gem: {} sha256={}".format(gem_name, sha[:16] + "..." if sha else "N/A"))
            if not is_known:
                unknown_gems.append({
                    "path": str(gem),
                    "name": gem_name,
                    "sha256": sha,
                    "size": gem.stat().st_size if gem.exists() else 0,
                })
                print("\033[91m  [UNKNOWN GEM] {}\033[0m".format(gem))
            # Check for POC-08 specific gem
            if POC08_INDICATORS["plugin_name"] in gem_name or POC08_INDICATORS["gem_version"] in gem_name:
                alert = create_alert(
                    "H08-01", "CRITICAL", "T1195.002",
                    "發現 POC-08 惡意插件 gem — openc3-cosmos-evilplugin-6.6.6.gem",
                    "POC-08 malicious plugin gem detected — openc3-cosmos-evilplugin-6.6.6.gem",
                    {"gem_path": str(gem), "sha256": sha}
                )
                alerts.append(alert)
                print("\033[91m  [CRITICAL] [H08-01] POC-08 gem 確認: {}\033[0m".format(gem))
                print("    MITRE: T1195.002")

        if unknown_gems and not any(a["rule_id"] == "H08-01" for a in alerts):
            alert = create_alert(
                "H08-01", "HIGH", "T1195.002",
                "plugins/DEFAULT/ 發現未知 .gem 檔案 — 可能為惡意插件安裝",
                "Unknown .gem files detected in plugins/DEFAULT/ — possible malicious plugin installation",
                {"unknown_gems": unknown_gems}
            )
            alerts.append(alert)
            print("\033[91m  [HIGH] [H08-01] {} 個未知 gem 檔案\033[0m".format(len(unknown_gems)))
            print("    MITRE: T1195.002")
        elif not unknown_gems:
            print("\033[92m  [OK] 所有 .gem 檔案均為已知插件\033[0m")
    else:
        print("  [-] plugins 目錄不存在: {}".format(plugins_path))

    # ================================================================
    # H08-02: beacon 檔案存在偵測
    # ================================================================
    print("\n[H08-02] 偵測 POC-08 beacon 執行痕跡 / Checking for execution artifacts...")
    for beacon_path in [POC08_INDICATORS["beacon_file"], POC08_INDICATORS["beacon_err"]]:
        if os.path.exists(beacon_path):
            try:
                with open(beacon_path, "r") as f:
                    content = f.read()
            except Exception:
                content = "(unreadable)"
            alert = create_alert(
                "H08-02", "CRITICAL", "T1505",
                "發現 POC-08 惡意 microservice 執行 beacon — 惡意插件已被成功載入並執行",
                "POC-08 evil microservice execution beacon found — malicious plugin was loaded and executed",
                {"beacon_path": beacon_path, "content": content[:500]}
            )
            alerts.append(alert)
            print("\033[91m  [CRITICAL] [H08-02] Beacon 檔案存在: {}\033[0m".format(beacon_path))
            print("    MITRE: T1505")
            print("    Content preview: {}".format(content[:200]))
        else:
            print("\033[92m  [OK] {} 不存在\033[0m".format(beacon_path))

    # ================================================================
    # H08-03: plugin_instance.json 惡意 microservice 偵測
    # Sigma: fs-002 — plugin.txt Contains Dangerous Command
    # ================================================================
    print("\n[H08-03] 偵測 plugin_instance.json 惡意定義 / Checking plugin_instance.json...")
    if plugins_path.exists():
        instance_files = list(plugins_path.rglob("plugin_instance.json"))
        for inst_file in instance_files:
            try:
                content = inst_file.read_text()
                data = json.loads(content)
                # Check for dangerous microservice definitions
                plugin_lines = data.get("plugin_txt_lines", [])
                for line in plugin_lines:
                    for indicator in DANGEROUS_PLUGIN_CONTENT:
                        if indicator in line:
                            alert = create_alert(
                                "H08-03", "CRITICAL", "T1543",
                                "plugin_instance.json 含惡意 microservice 定義 — 將在下次重啟時執行",
                                "plugin_instance.json contains malicious microservice definition — executes on next restart",
                                {"file": str(inst_file), "line": line[:300], "indicator": indicator}
                            )
                            alerts.append(alert)
                            print("\033[91m  [CRITICAL] [H08-03] 惡意定義: {}\033[0m".format(
                                str(inst_file)))
                            print("    Line: {}".format(line[:100]))
                            print("    MITRE: T1543")
                            break
                # Check for EVILMSVC signature
                if "EVILMSVC" in content or "EvilMicroservice" in content or "poc08" in content.lower():
                    alert = create_alert(
                        "H08-03", "CRITICAL", "T1543",
                        "plugin_instance.json 含 POC-08 EVILMSVC 簽名",
                        "plugin_instance.json contains POC-08 EVILMSVC signature",
                        {"file": str(inst_file), "content_sample": content[:300]}
                    )
                    alerts.append(alert)
                    print("\033[91m  [CRITICAL] [H08-03] EVILMSVC 簽名: {}\033[0m".format(
                        str(inst_file)))
            except Exception as e:
                print("  [-] Cannot parse {}: {}".format(inst_file, e))

    if not any(a["rule_id"] == "H08-03" for a in alerts):
        print("\033[92m  [OK] plugin_instance.json 未發現惡意定義\033[0m")

    # ================================================================
    # H08-04: microservices 目錄惡意 Ruby 腳本偵測
    # ================================================================
    print("\n[H08-04] 偵測惡意 microservice Ruby 腳本 / Scanning microservice scripts...")
    if plugins_path.exists():
        rb_files = list(plugins_path.rglob("*.rb"))
        for rb_file in rb_files:
            try:
                content = rb_file.read_text(errors="ignore")
                for indicator in DANGEROUS_PLUGIN_CONTENT:
                    if indicator in content:
                        alert = create_alert(
                            "H08-04", "HIGH", "T1059",
                            "microservice Ruby 腳本含危險指令 — 可能為後門 microservice",
                            "Microservice Ruby script contains dangerous indicators — possible backdoor microservice",
                            {"file": str(rb_file), "indicator": indicator,
                             "content_sample": content[:300]}
                        )
                        alerts.append(alert)
                        print("\033[91m  [HIGH] [H08-04] 危險腳本: {} (indicator: {})\033[0m".format(
                            str(rb_file)[-60:], indicator))
                        print("    MITRE: T1059")
                        break
            except Exception:
                pass

    if not any(a["rule_id"] == "H08-04" for a in alerts):
        print("\033[92m  [OK] 未發現惡意 microservice 腳本\033[0m")

    # ================================================================
    # H08-05: API 方式查詢已安裝插件列表
    # ================================================================
    print("\n[H08-05] 查詢 API 已安裝插件列表 / Querying installed plugins via API...")
    if HAS_REQUESTS and args.target:
        try:
            resp = requests.get(
                "{}/openc3-api/plugins?scope=DEFAULT".format(args.target),
                headers={"Authorization": args.service_password,
                         "OPENC3-AUTHORIZATION": args.service_password},
                timeout=10, verify=False
            )
            if resp.status_code == 200:
                try:
                    plugins = resp.json()
                    print("  Installed plugins: {}".format(
                        [p.get("name", p) if isinstance(p, dict) else p
                         for p in plugins[:10]]))
                    for plugin in plugins:
                        plugin_str = json.dumps(plugin) if isinstance(plugin, dict) else str(plugin)
                        if POC08_INDICATORS["plugin_name"] in plugin_str:
                            alert = create_alert(
                                "H08-05", "CRITICAL", "T1195.002",
                                "API 確認 POC-08 惡意插件已安裝",
                                "API confirms POC-08 malicious plugin is installed",
                                {"plugin_data": plugin_str[:500]}
                            )
                            alerts.append(alert)
                            print("\033[91m  [CRITICAL] [H08-05] 惡意插件已安裝!\033[0m")
                            print("    MITRE: T1195.002")
                except ValueError:
                    pass
            else:
                print("  [{}] Plugin API -> {}".format(resp.status_code, args.target))
        except Exception as e:
            print("  [-] API query failed: {}".format(str(e)[:80]))
    else:
        print("  [SKIP] --target not set or requests not available")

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
        print("\033[92m[RESULT] {} 未發現惡意插件 — 插件目錄狀態正常\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "plugins_dir": str(args.plugins_dir),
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
    parser.add_argument("--plugins-dir",
                        default="../../cosmos-project/plugins/DEFAULT",
                        help="Path to OpenC3 plugins/DEFAULT directory")
    parser.add_argument("--target", default="http://127.0.0.1:2900",
                        help="OpenC3 API target URL (for API-based checks)")
    parser.add_argument("--service-password", default="openc3service",
                        help="OPENC3_SERVICE_PASSWORD for API auth")
    parser.add_argument("--output-json", default=None,
                        help="Output report JSON path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
