#!/usr/bin/env python3
"""
HUNT-POC09: openc3-operator Volume 掛載持久化後門偵測
=====================================================
HUNT-POC09: Operator Volume Mount Persistence Backdoor Detection

對應攻擊: POC-09 (openc3-operator Volume Mount Persistence — C-08)
MITRE ATT&CK: T1574.002 (Hijack Execution Flow: DLL Side-Loading / Ruby require hijack)
              T1543 (Create or Modify System Process)
              T1546 (Event Triggered Execution)
SPARTA: PER-0002.06, IMP-0003

偵測項目:
  H09-01: 後門 Ruby 腳本 (_poc09_utility.rb) 偵測
  H09-02: persistence beacon 執行痕跡偵測
  H09-03: plugin_instance.json 竄改偵測 (ip/host 重導向)
  H09-04: plugin_instance.json 注入 MICROSERVICE 定義偵測
  H09-05: plugin_instance.json 備份檔案存在偵測 (.poc09.bak)
  H09-06: targets_modified 目錄異常 .rb 腳本偵測
  H09-07: 插件目錄 mtime 異常偵測 (近期變更)

Sigma 規則對應:
  fs-001 (sigma_rules.yaml): Suspicious Plugin .gem File
  fs-002 (sigma_rules.yaml): plugin.txt Contains Dangerous Command
  container_volume_modification (sigma_container_persistence.yaml)

Usage:
  python3 hunt_poc_09_operator_volume_backdoor.py --plugins-dir /path/to/plugins/DEFAULT
  python3 hunt_poc_09_operator_volume_backdoor.py --plugins-dir . --output-json report.json
"""

import os
import json
import argparse
import sys
import hashlib
import time
from pathlib import Path
from datetime import datetime

HUNT_ID = "HUNT-POC09"
HUNT_NAME = "Operator Volume Mount Persistence Detection"

# POC-09 specific IoCs
POC09_INDICATORS = {
    "backdoor_filename": "_poc09_utility.rb",
    "beacon_file": "/tmp/poc09_persistence_beacon.json",
    "beacon_err": "/tmp/poc09_persistence_beacon.err",
    "microservice_beacon": "/tmp/poc09_microservice_beacon",
    "backup_suffix": ".poc09.bak",
    "microservice_sig": "POC09_MSVC",
    "poc_marker": "POC-09",
}

# Dangerous content in .rb files
DANGEROUS_RB_CONTENT = [
    "TCPSocket",
    "reverse_shell",
    "require 'socket'",
    "POC-09",
    "poc09_persistence_beacon",
    "poc09_microservice_beacon",
    "/dev/tcp/",
    "bash -i",
    "nc -l",
    "ncat ",
    "socat ",
    "eval(",
]

# plugin_instance.json microservice injection indicators
MICROSERVICE_INJECTION_INDICATORS = [
    "POC09_MSVC",
    "poc09_microservice",
    "poc09_persistence",
    "ruby -e",
    "File.write('/tmp/poc09",
]

# Suspicious IP patterns (attacker redirect targets from POC-09)
SUSPICIOUS_IP_PATTERNS = [
    "10.66.66.",  # POC-09 default attacker IP
    "10.99.",
    "192.168.66.",
]

# Recent modification threshold (seconds) — flag files changed in last 24h
RECENT_MTIME_THRESHOLD = 86400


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


def file_mtime_age(path):
    """Returns file age in seconds from now."""
    try:
        return time.time() - Path(path).stat().st_mtime
    except Exception:
        return None


def hunt(args):
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Plugins dir: {}".format(args.plugins_dir))
    print("=" * 70)

    plugins_path = Path(args.plugins_dir)

    # ================================================================
    # H09-01: 後門 Ruby 腳本 (_poc09_utility.rb) 偵測
    # ================================================================
    print("\n[H09-01] 偵測後門 Ruby 腳本 / Scanning for backdoor Ruby scripts...")
    if plugins_path.exists():
        backdoor_files = list(plugins_path.rglob(POC09_INDICATORS["backdoor_filename"]))

        # Also scan targets_modified
        parent = plugins_path.parent.parent
        targets_modified = parent / "targets_modified"
        if targets_modified.exists():
            backdoor_files += list(targets_modified.rglob(POC09_INDICATORS["backdoor_filename"]))

        if backdoor_files:
            for bf in backdoor_files:
                try:
                    content = bf.read_text(errors="ignore")
                except Exception:
                    content = ""
                age = file_mtime_age(bf)
                alert = create_alert(
                    "H09-01", "CRITICAL", "T1574.002",
                    "發現 POC-09 後門 Ruby 腳本 — Ruby require 劫持持久化",
                    "POC-09 backdoor Ruby script detected — Ruby require hijack persistence",
                    {
                        "path": str(bf),
                        "age_seconds": age,
                        "content_sample": content[:300],
                    }
                )
                alerts.append(alert)
                print("\033[91m  [CRITICAL] [H09-01] 後門腳本: {}\033[0m".format(str(bf)))
                if age is not None:
                    print("    Age: {:.0f}s ({:.1f}h)".format(age, age / 3600))
                print("    MITRE: T1574.002")
        else:
            print("\033[92m  [OK] 未發現 {} 後門腳本\033[0m".format(
                POC09_INDICATORS["backdoor_filename"]))

    # ================================================================
    # H09-02: persistence beacon 執行痕跡偵測
    # ================================================================
    print("\n[H09-02] 偵測 POC-09 執行 beacon / Checking execution artifacts...")
    beacon_paths = [
        POC09_INDICATORS["beacon_file"],
        POC09_INDICATORS["beacon_err"],
        POC09_INDICATORS["microservice_beacon"],
    ]
    for bp in beacon_paths:
        if os.path.exists(bp):
            try:
                with open(bp, "r") as f:
                    content = f.read()
            except Exception:
                content = "(unreadable)"
            age = file_mtime_age(bp)
            alert = create_alert(
                "H09-02", "CRITICAL", "T1543",
                "發現 POC-09 執行 beacon — 後門已在 operator 容器中成功執行",
                "POC-09 execution beacon found — backdoor successfully executed in operator container",
                {"beacon_path": bp, "content": content[:500], "age_seconds": age}
            )
            alerts.append(alert)
            print("\033[91m  [CRITICAL] [H09-02] Beacon: {}\033[0m".format(bp))
            if age is not None:
                print("    Age: {:.0f}s ago".format(age))
            print("    Content: {}".format(content[:150]))
            print("    MITRE: T1543")
        else:
            print("\033[92m  [OK] {} 不存在\033[0m".format(bp))

    # ================================================================
    # H09-03: plugin_instance.json 竄改 (ip/host 重導向)
    # ================================================================
    print("\n[H09-03] 偵測 plugin_instance.json IP 竄改 / Checking for IP redirect tampering...")
    if plugins_path.exists():
        instance_files = list(plugins_path.rglob("plugin_instance.json"))
        for inst_file in instance_files:
            try:
                content = inst_file.read_text()
                data = json.loads(content)
                variables = data.get("variables", {}) or {}
                plugin_lines = data.get("plugin_txt_lines", []) or []

                # Check variables dict for suspicious IPs
                for key, entry in variables.items():
                    if key.lower() in ("ip", "host", "attacker_host", "remote_ip"):
                        val = entry.get("value", "") if isinstance(entry, dict) else str(entry)
                        for sus_ip in SUSPICIOUS_IP_PATTERNS:
                            if sus_ip in str(val):
                                alert = create_alert(
                                    "H09-03", "CRITICAL", "T1574.002",
                                    "plugin_instance.json IP 被竄改為攻擊者地址 — 命令可能被重導向",
                                    "plugin_instance.json IP variable tampered to attacker address — commands may be redirected",
                                    {"file": str(inst_file), "variable": key,
                                     "tampered_value": val}
                                )
                                alerts.append(alert)
                                print("\033[91m  [CRITICAL] [H09-03] IP 竄改: {}={} in {}\033[0m".format(
                                    key, val, str(inst_file)[-60:]))
                                print("    MITRE: T1574.002")

                # Check plugin_txt_lines for suspicious IPs
                for line in plugin_lines:
                    for sus_ip in SUSPICIOUS_IP_PATTERNS:
                        if sus_ip in line:
                            alert = create_alert(
                                "H09-03", "HIGH", "T1574.002",
                                "plugin_txt_lines 含攻擊者 IP — 指令目標被重導向",
                                "plugin_txt_lines contains attacker IP — command target redirected",
                                {"file": str(inst_file), "line": line[:200]}
                            )
                            alerts.append(alert)
                            print("\033[91m  [HIGH] [H09-03] 可疑 IP 在 plugin_txt_lines: {}\033[0m".format(line[:100]))

            except Exception as e:
                print("  [-] Cannot parse {}: {}".format(inst_file, e))

    if not any(a["rule_id"] == "H09-03" for a in alerts):
        print("\033[92m  [OK] plugin_instance.json IP/host 未發現竄改\033[0m")

    # ================================================================
    # H09-04: plugin_instance.json 注入 MICROSERVICE 偵測
    # Sigma: fs-002
    # ================================================================
    print("\n[H09-04] 偵測注入的 MICROSERVICE 定義 / Checking for injected microservice definitions...")
    if plugins_path.exists():
        instance_files = list(plugins_path.rglob("plugin_instance.json"))
        for inst_file in instance_files:
            try:
                content = inst_file.read_text()
                for indicator in MICROSERVICE_INJECTION_INDICATORS:
                    if indicator in content:
                        alert = create_alert(
                            "H09-04", "CRITICAL", "T1543",
                            "plugin_instance.json 含注入的 MICROSERVICE 定義 — 將在重啟時自動啟動",
                            "plugin_instance.json contains injected MICROSERVICE definition — auto-starts on restart",
                            {"file": str(inst_file), "indicator": indicator,
                             "content_sample": content[:400]}
                        )
                        alerts.append(alert)
                        print("\033[91m  [CRITICAL] [H09-04] 注入的 MICROSERVICE: {}\033[0m".format(
                            str(inst_file)[-60:]))
                        print("    Indicator: {}".format(indicator))
                        print("    MITRE: T1543")
                        break
            except Exception:
                pass

    if not any(a["rule_id"] == "H09-04" for a in alerts):
        print("\033[92m  [OK] 未發現注入的 MICROSERVICE 定義\033[0m")

    # ================================================================
    # H09-05: .poc09.bak 備份檔案偵測 (竄改前備份)
    # ================================================================
    print("\n[H09-05] 偵測 POC-09 備份檔案 / Checking for .poc09.bak backup files...")
    if plugins_path.exists():
        bak_files = list(plugins_path.rglob("*" + POC09_INDICATORS["backup_suffix"]))
        if bak_files:
            for bf in bak_files:
                alert = create_alert(
                    "H09-05", "HIGH", "T1574.002",
                    "發現 POC-09 竄改前備份 (.poc09.bak) — 確認 plugin_instance.json 已被竄改",
                    "POC-09 pre-tampering backup file found — confirms plugin_instance.json was tampered",
                    {"backup_path": str(bf)}
                )
                alerts.append(alert)
                print("\033[91m  [HIGH] [H09-05] 備份檔案: {}\033[0m".format(str(bf)))
                print("    MITRE: T1574.002")
        else:
            print("\033[92m  [OK] 未發現 .poc09.bak 備份檔案\033[0m")

    # ================================================================
    # H09-06: 插件目錄近期檔案變更偵測 (最近 24 小時)
    # ================================================================
    print("\n[H09-06] 偵測近期插件目錄變更 / Checking for recent file modifications...")
    if plugins_path.exists():
        recently_modified = []
        for f in plugins_path.rglob("*"):
            if f.is_file():
                age = file_mtime_age(f)
                if age is not None and age < RECENT_MTIME_THRESHOLD:
                    recently_modified.append({
                        "path": str(f),
                        "age_seconds": age,
                        "name": f.name,
                    })

        if recently_modified:
            # Only alert if .rb or plugin config files were modified
            suspicious_recent = [
                m for m in recently_modified
                if m["name"].endswith((".rb", ".py", ".json", ".txt"))
            ]
            if suspicious_recent:
                alert = create_alert(
                    "H09-06", "MEDIUM", "T1546",
                    "插件目錄有近期 (24h 內) 檔案變更 — 可能為持久化安裝痕跡",
                    "Recent file modifications in plugins directory (within 24h) — possible persistence installation",
                    {"recently_modified": suspicious_recent[:10]}
                )
                alerts.append(alert)
                print("\033[93m  [MEDIUM] [H09-06] {} 個插件檔案在 24h 內被修改\033[0m".format(
                    len(suspicious_recent)))
                for m in suspicious_recent[:5]:
                    print("    {} (age: {:.0f}m)".format(
                        m["name"], m["age_seconds"] / 60))
                print("    MITRE: T1546")
            else:
                print("\033[92m  [OK] 無近期可疑插件檔案變更\033[0m")
        else:
            print("\033[92m  [OK] 插件目錄無近期變更\033[0m")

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
        print("\033[92m[RESULT] {} 未發現 Volume 持久化後門痕跡\033[0m".format(HUNT_ID))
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
    parser.add_argument("--output-json", default=None,
                        help="Output report JSON path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
