#!/usr/bin/env python3
"""
HUNT-POC15: Container restart:unless-stopped Persistence Detection
容器 restart:unless-stopped 持久化機制偵測
====================================================================

對應攻擊: POC-15 (C-11) restart:unless-stopped → Malicious Container Auto-Revival
MITRE ATT&CK: T1543.003, T1547.001, T1505.003

Sigma Rule References:
  container_docker_exec (Unauthorized Docker Exec into Running Container)
  container_volume_modification (Unauthorized Volume Mount Changes)
  fs-001 (Suspicious Plugin .gem File — survives restart:unless-stopped)

偵測項目:
  H15-01: compose.yaml 中具 restart:unless-stopped 的服務盤點 (T1543.003)
  H15-02: 惡意 plugin 卷的存在性確認 — 跨 compose down 持久化 (T1547.001)
  H15-03: 近期異常容器重啟事件偵測 (T1505.003)
  H15-04: openc3-operator 卷中非白名單 .gem 檔案 (T1505.003)
  H15-05: 容器重啟政策設定一致性檢查
  H15-06: Docker 事件日誌中的自動復活模式偵測

Usage:
  python3 hunt_poc_15_container_restart_revival.py \\
      --compose-file ../../cosmos-project/compose.yaml
  python3 hunt_poc_15_container_restart_revival.py \\
      --compose-file ../../cosmos-project/compose.yaml \\
      --output-json hunt_poc15_result.json
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HUNT_ID = "HUNT-POC15"
HUNT_NAME = "Container restart:unless-stopped Persistence Detection"

SIGMA_REFS = {
    "H15-02": "container_volume_modification (plugin volume persists across compose down)",
    "H15-04": "fs-001 (Suspicious Plugin .gem File in plugins volume)",
    "H15-03": "container_docker_exec (abnormal container restart frequency)",
}

# Services where restart:unless-stopped is expected (whitelist)
EXPECTED_RESTART_SERVICES = {
    "openc3-operator", "openc3-redis", "openc3-redis-ephemeral",
    "openc3-cosmos-init", "openc3-traefik", "openc3-minio",
    "openc3-buckets", "openc3-tsdb",
}

# Services where restart:unless-stopped is HIGH RISK (combined with POC-08/09)
HIGH_RISK_SERVICES = [
    "openc3-operator",   # loads plugins
    "openc3-cosmos-init", # re-installs plugins from volume
]

# Known legitimate .gem file name prefixes
LEGITIMATE_GEM_PREFIXES = [
    "openc3-cosmos-cfs",
    "openc3-cosmos-demo",
    "openc3-cosmos-tool-",
    "openc3-cosmos-base",
    "openc3-cosmos-init",
    "openc3-cosmos-system",
    "openc3-cosmos-scriptrunner",
]

# Docker volume names that carry plugin persistence
PLUGIN_VOLUME_PATTERNS = [
    r"plugin", r"gems", r"DEFAULT",
]


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "mitre": mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail": detail,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def ts():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _docker(*args_list, timeout=15):
    try:
        r = subprocess.run(["docker"] + list(args_list), capture_output=True,
                           text=True, timeout=timeout)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except FileNotFoundError:
        return 127, "", "docker not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def hunt(args):
    alerts = []

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Compose file  : {}".format(args.compose_file))
    print("=" * 70)

    compose_path = Path(args.compose_file).resolve() if args.compose_file else None

    # ================================================================
    # H15-01: compose.yaml restart policy audit (T1543.003)
    # ================================================================
    print("\n[PHASE 1] H15-01: Compose 重啟政策稽核 / Restart policy audit...")

    policies = {}
    at_risk = []

    if compose_path and compose_path.exists():
        try:
            import yaml
        except ImportError:
            print("[!] pip install pyyaml")
            yaml = None

        if yaml:
            try:
                with open(compose_path) as f:
                    compose = yaml.safe_load(f)

                services = compose.get("services", {})
                for name, svc in services.items():
                    policy = svc.get("restart", "<not set>")
                    policies[name] = policy

                    if policy == "unless-stopped":
                        at_risk.append(name)
                        risk = "HIGH" if name in HIGH_RISK_SERVICES else "INFO"
                        color = "\033[91m" if name in HIGH_RISK_SERVICES else "\033[93m"
                        print("{}  [{}] {:<40} restart={}\033[0m".format(
                            color, risk, name, policy))
                    else:
                        print("       {:<40} restart={}".format(name, policy))

                print("\n  [*] {} / {} 個服務具 restart:unless-stopped".format(
                    len(at_risk), len(services)))

                # Alert on high-risk services
                high_risk_found = [s for s in at_risk if s in HIGH_RISK_SERVICES]
                if high_risk_found:
                    alert = create_alert(
                        "H15-01", "HIGH", "T1543.003",
                        "{} 個高風險服務具 restart:unless-stopped — 惡意 plugin 將在重啟後自動重新載入".format(
                            len(high_risk_found)),
                        "{} high-risk services with restart:unless-stopped — malicious plugins auto-reload on restart".format(
                            len(high_risk_found)),
                        {"high_risk_services": high_risk_found,
                         "all_at_risk": at_risk,
                         "compose_file": str(compose_path),
                         "sigma_ref": "container_docker_exec (auto-restart enables persistent access)"}
                    )
                    alerts.append(alert)

                # Named volumes (persist across compose down)
                volumes = compose.get("volumes", {})
                print("\n  [*] {} 個命名卷 (跨 compose down 持久化):".format(len(volumes)))
                for v in volumes:
                    print("    {}".format(v))

            except Exception as e:
                print("  [ERR] compose.yaml 解析失敗: {}".format(e))
    else:
        if compose_path:
            print("\033[93m  [WARN] compose.yaml 不存在: {}\033[0m".format(compose_path))
        print("  [--] 嘗試透過 Docker CLI 直接稽核...")

    # ================================================================
    # H15-02: Plugin volume persistence check (T1547.001)
    # ================================================================
    print("\n[PHASE 2] H15-02: Plugin 卷持久化確認 / Plugin volume persistence check...")

    rc, out, err = _docker("volume", "ls", "--format={{.Name}}")
    if rc == 0:
        all_vols = out.splitlines() if out else []
        openc3_vols = [v for v in all_vols if "openc3" in v.lower()]
        plugin_vols = [v for v in openc3_vols
                       if any(re.search(p, v, re.IGNORECASE)
                              for p in PLUGIN_VOLUME_PATTERNS)]

        print("  [*] OpenC3 卷: {}".format(openc3_vols))
        if plugin_vols:
            print("\033[91m  [HIGH] [H15-02] 發現 plugin 持久化卷: {}\033[0m".format(plugin_vols))
            alert = create_alert(
                "H15-02", "HIGH", "T1547.001",
                "發現 {} 個 plugin 相關 Docker 卷 — POC-08/09 惡意 plugin 可跨 compose down 存活".format(
                    len(plugin_vols)),
                "{} plugin-related Docker volumes found — POC-08/09 malicious plugins survive compose down".format(
                    len(plugin_vols)),
                {"plugin_volumes": plugin_vols,
                 "all_openc3_volumes": openc3_vols,
                 "sigma_ref": SIGMA_REFS["H15-02"],
                 "note": "docker compose down (without --volumes) does NOT remove these"}
            )
            alerts.append(alert)
        else:
            print("\033[92m  [OK] 無 plugin 相關持久化卷\033[0m")
    else:
        print("  [--] docker volume ls 失敗 (rc={}, err={})".format(rc, err[:60]))

    # ================================================================
    # H15-03: Recent abnormal restart events (T1505.003)
    # ================================================================
    print("\n[PHASE 3] H15-03: 異常重啟事件偵測 / Abnormal restart event detection...")

    # Use docker events --since to look for recent start events following stop
    rc, out, err = _docker("events", "--since=1h", "--until=now",
                           "--filter", "event=start",
                           "--format", "{{.Time}} {{.Actor.Attributes.name}} {{.Action}}",
                           timeout=10)
    if rc == 0 and out:
        recent_starts = out.splitlines()
        print("  [*] 過去 1 小時容器啟動事件: {} 次".format(len(recent_starts)))
        operator_restarts = [e for e in recent_starts if "openc3-operator" in e]
        if len(operator_restarts) > 3:
            print("\033[91m  [HIGH] [H15-03] openc3-operator 在 1 小時內重啟 {} 次\033[0m".format(
                len(operator_restarts)))
            alert = create_alert(
                "H15-03", "HIGH", "T1505.003",
                "openc3-operator 在 1 小時內重啟 {} 次 — 可能為 restart:unless-stopped 惡意利用".format(
                    len(operator_restarts)),
                "openc3-operator restarted {} times in 1h — possible restart:unless-stopped abuse".format(
                    len(operator_restarts)),
                {"restart_count": len(operator_restarts),
                 "events": operator_restarts[:10],
                 "sigma_ref": SIGMA_REFS["H15-03"]}
            )
            alerts.append(alert)
        else:
            print("\033[92m  [OK] 重啟頻率正常\033[0m")
    else:
        print("  [--] 無法取得 Docker 事件 (rc={})".format(rc))

    # ================================================================
    # H15-04: Non-whitelist .gem files in plugin volume (T1505.003)
    # ================================================================
    print("\n[PHASE 4] H15-04: 非白名單 .gem 檔案偵測 / Non-whitelist .gem file scan...")

    # Try to inspect plugin volume content via openc3-operator container
    rc, out, err = _docker("exec", "openc3-operator",
                           "find", "/plugins/DEFAULT", "-name", "*.gem",
                           "-type", "f", timeout=20)
    if rc == 0 and out:
        gem_files = out.splitlines()
        print("  [*] 發現 {} 個 .gem 檔案".format(len(gem_files)))
        for gf in gem_files:
            fname = os.path.basename(gf)
            is_known = any(fname.startswith(p) for p in LEGITIMATE_GEM_PREFIXES)
            if not is_known:
                print("\033[91m  [CRITICAL] [H15-04] 未知 .gem: {}\033[0m".format(gf))
                alert = create_alert(
                    "H15-04", "CRITICAL", "T1505.003",
                    "Plugin 卷發現非白名單 .gem: {} — 可能為惡意 plugin (POC-08/09 + C-11 持久化)".format(fname),
                    "Non-whitelist .gem in plugin volume: {} — possible malicious plugin (POC-08/09 + C-11 persistence)".format(fname),
                    {"gem_file": gf, "filename": fname,
                     "whitelist_prefixes": LEGITIMATE_GEM_PREFIXES,
                     "sigma_ref": SIGMA_REFS["H15-04"]}
                )
                alerts.append(alert)
            else:
                print("\033[92m  [OK] {}\033[0m".format(fname))
    elif rc == 127:
        print("  [--] Docker 不可用 — 跳過 H15-04")
    else:
        # Try alternative path
        rc2, out2, _ = _docker("exec", "openc3-cosmos-init",
                               "find", "/plugins", "-name", "*.gem", timeout=15)
        if rc2 == 0 and out2:
            gem_files = out2.splitlines()
            for gf in gem_files:
                fname = os.path.basename(gf)
                if not any(fname.startswith(p) for p in LEGITIMATE_GEM_PREFIXES):
                    alert = create_alert(
                        "H15-04", "CRITICAL", "T1505.003",
                        "init 容器發現非白名單 .gem: {}".format(fname),
                        "Non-whitelist .gem found in init container: {}".format(fname),
                        {"gem_file": gf}
                    )
                    alerts.append(alert)
                    print("\033[91m  [CRITICAL] [H15-04] 未知 .gem: {}\033[0m".format(gf))
        else:
            print("  [--] 無法存取 plugin 卷 — 跳過 H15-04 (需要 Docker 存取權)")

    # ================================================================
    # H15-05: Restart policy consistency check
    # ================================================================
    print("\n[PHASE 5] H15-05: 容器重啟政策一致性 / Restart policy consistency check...")

    # Check running containers' restart policies via docker inspect
    rc, out, err = _docker("ps", "--format={{.Names}}", timeout=10)
    if rc == 0 and out:
        container_names = out.splitlines()
        anomalous = []
        for cname in container_names:
            if "openc3" not in cname.lower():
                continue
            rc2, policy_out, _ = _docker(
                "inspect", "--format={{.HostConfig.RestartPolicy.Name}}", cname)
            if rc2 == 0:
                policy = policy_out.strip()
                if policy not in ("unless-stopped", "always", "on-failure", "no", ""):
                    anomalous.append((cname, policy))
                    print("\033[93m  [WARN] {} 重啟政策異常: {}\033[0m".format(cname, policy))
                elif policy == "always":
                    # 'always' is stricter than unless-stopped (also restarts on docker daemon restart)
                    print("\033[93m  [WARN] {} restart=always (比 unless-stopped 更激進)\033[0m".format(cname))
                else:
                    print("  [OK] {} restart={}".format(cname, policy))

        if anomalous:
            alert = create_alert(
                "H15-05", "MEDIUM", "T1543.003",
                "{} 個容器具非預期重啟政策".format(len(anomalous)),
                "{} containers with unexpected restart policies".format(len(anomalous)),
                {"anomalous_containers": [{"name": n, "policy": p} for n, p in anomalous]}
            )
            alerts.append(alert)
    else:
        print("  [--] docker ps 失敗 — 跳過 H15-05")

    # ================================================================
    # H15-06: Docker events log auto-revival pattern (T1543.003)
    # ================================================================
    print("\n[PHASE 6] H15-06: Docker 自動復活事件模式 / Auto-revival event pattern...")

    rc, out, err = _docker("events", "--since=24h", "--until=now",
                           "--filter", "event=die",
                           "--filter", "event=start",
                           "--format", "{{.Time}} {{.Actor.Attributes.name}} {{.Action}}",
                           timeout=10)
    if rc == 0 and out:
        events = out.splitlines()
        # Look for die → start pairs within short window for same container
        die_events = {}
        revival_count = 0
        for ev in events:
            parts = ev.split()
            if len(parts) >= 3:
                t_str, name, action = parts[0], parts[1], parts[2]
                if action == "die":
                    die_events[name] = t_str
                elif action == "start" and name in die_events:
                    revival_count += 1
                    print("\033[93m  [WARN] 偵測到自動復活: {} (die→start)\033[0m".format(name))

        if revival_count > 0:
            alert = create_alert(
                "H15-06", "HIGH", "T1547.001",
                "過去 24 小時偵測到 {} 次容器自動復活 (die→start) — restart:unless-stopped 正在運作".format(
                    revival_count),
                "{} container auto-revival events (die→start) in 24h — restart:unless-stopped active".format(
                    revival_count),
                {"revival_count": revival_count,
                 "note": "If malicious plugin loaded, it re-executes on each revival"}
            )
            alerts.append(alert)
        else:
            print("\033[92m  [OK] 無異常容器復活事件\033[0m")
    else:
        print("  [--] 無法取得 Docker 事件記錄 (rc={})".format(rc))

    # ================================================================
    # Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    status = "ALERT" if alerts else "CLEAN"

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警 — 狀態: ALERT\033[0m".format(HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
    else:
        print("\033[92m[RESULT] {} 未發現異常 — 狀態: CLEAN\033[0m".format(HUNT_ID))
    print("=" * 70)

    return {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "compose_file": str(compose_path) if compose_path else None,
        "timestamp": datetime.now().isoformat(),
        "status": status,
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "alerts": alerts,
        "at_risk_services": at_risk,
        "restart_policies": policies,
    }


def main():
    parser = argparse.ArgumentParser(
        description="{}: {}".format(HUNT_ID, HUNT_NAME))
    parser.add_argument("--compose-file",
                        default="../../cosmos-project/compose.yaml",
                        help="Path to docker-compose YAML file")
    parser.add_argument("--output-json", default=None,
                        help="Output report JSON path")
    args = parser.parse_args()

    result = hunt(args)

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print("[+] Report saved: {}".format(args.output_json))

    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
