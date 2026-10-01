#!/usr/bin/env python3
"""
HUNT-POC06: Traefik 動態路由劫持偵測 / Traefik Dynamic Route Hijacking Detection
=================================================================================

對應攻擊: POC-06 (Traefik Route Hijacking via Dynamic Provider + API Enumeration)
MITRE ATT&CK: T1574 (Hijack Execution Flow), T1046 (Network Service Discovery)

偵測項目:
  H06-01: Traefik API 端點暴露偵測 (discovery)
  H06-02: 非預期後門路由偵測 (route injection)
  H06-03: 高優先權路由偵測 (priority > 9000)
  H06-04: 路由指向非信任 upstream 偵測
  H06-05: OpenC3 Traefik provider 端點暴露
  H06-06: 短時間大量 API 探測行為 (enumeration burst)

Sigma 規則對應:
  web-001 (sigma_rules.yaml): Traefik Internal API Enumeration
  openc3_traefik_route_injection (sigma_openc3_web_abuse.yaml)

Usage:
  python3 hunt_poc_06_traefik_route_hijack.py --traefik-host localhost
  python3 hunt_poc_06_traefik_route_hijack.py --traefik-host 172.18.0.2 --output-json report.json
"""

import requests
import json
import argparse
import sys
from datetime import datetime

HUNT_ID = "HUNT-POC06"
HUNT_NAME = "Traefik Dynamic Route Hijacking Detection"

# ============================================================================
# 信任內網範圍 — 正常 upstream 目標應在此範圍內
# ============================================================================
TRUSTED_UPSTREAM_PREFIXES = [
    "http://openc3",
    "http://172.",
    "http://10.",
    "http://127.",
    "http://localhost",
]

# Traefik API 路徑清單 — 任何 200 回應即代表 API 暴露
TRAEFIK_API_PATHS = [
    "/api/http/routers",
    "/api/http/services",
    "/api/http/middlewares",
    "/api/overview",
    "/api/rawdata",
    "/dashboard/",
]

# 後門路由識別特徵
BACKDOOR_ROUTE_INDICATORS = [
    "poc-backdoor",
    "poc_backdoor",
    "system-status",
    "_internal",
    "admin-panel",
    ".hidden",
    "backdoor",
    "shell",
    "proxy-all",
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
    print("  Target Traefik: {}:{}".format(args.traefik_host, args.traefik_port))
    print("=" * 70)

    base_url = "http://{}:{}".format(args.traefik_host, args.traefik_port)

    # ================================================================
    # H06-01: Traefik API 端點暴露偵測
    # Sigma: web-001 — Traefik Internal API Enumeration
    # ================================================================
    print("\n[H06-01] 偵測 Traefik API 端點暴露 / Checking API exposure...")
    api_exposed = []
    for path in TRAEFIK_API_PATHS:
        url = base_url + path
        try:
            resp = requests.get(url, timeout=5)
            if resp.status_code == 200 and len(resp.text) > 10:
                api_exposed.append({"path": path, "status": resp.status_code,
                                    "size": len(resp.text)})
                print("\033[91m  [EXPOSED] {} ({} bytes)\033[0m".format(url, len(resp.text)))
            else:
                print("\033[92m  [OK] {} -> {}\033[0m".format(path, resp.status_code))
        except requests.exceptions.RequestException as e:
            print("  [-] {} unreachable: {}".format(path, str(e)[:80]))

    if api_exposed:
        alert = create_alert(
            "H06-01", "HIGH", "T1046",
            "Traefik 內部 API 端點對外暴露 — 攻擊者可列舉所有路由與服務",
            "Traefik internal API endpoints are publicly exposed — attacker can enumerate all routes",
            {"exposed_endpoints": api_exposed}
        )
        alerts.append(alert)
        print("\033[91m  [HIGH] [H06-01] {} 個 Traefik API 端點暴露！\033[0m".format(len(api_exposed)))
        print("    MITRE: T1046")
    else:
        print("\033[92m  [OK] Traefik API 端點未對外暴露\033[0m")

    # ================================================================
    # H06-02: 非預期後門路由偵測
    # Sigma: web-003 — Suspicious Traefik Route Naming
    # ================================================================
    print("\n[H06-02] 偵測後門路由 / Checking for backdoor routes...")
    try:
        resp = requests.get(base_url + "/api/http/routers", timeout=5)
        if resp.status_code == 200:
            routers = resp.json() if isinstance(resp.json(), list) else []
            backdoor_routes = []
            for router in routers:
                name = router.get("name", "")
                rule = router.get("rule", "")
                # Check for backdoor indicators in name or rule
                for indicator in BACKDOOR_ROUTE_INDICATORS:
                    if indicator.lower() in name.lower() or indicator.lower() in rule.lower():
                        backdoor_routes.append({
                            "name": name, "rule": rule,
                            "priority": router.get("priority", 0),
                            "service": router.get("service", ""),
                            "indicator": indicator
                        })
                        break

            if backdoor_routes:
                alert = create_alert(
                    "H06-02", "CRITICAL", "T1574",
                    "發現疑似後門路由 — 路由名稱或規則包含惡意特徵",
                    "Suspicious backdoor route detected — route name or rule contains malicious indicator",
                    {"backdoor_routes": backdoor_routes}
                )
                alerts.append(alert)
                for r in backdoor_routes:
                    print("\033[91m  [CRITICAL] [H06-02] 後門路由: name={} rule={}\033[0m".format(
                        r["name"], r["rule"][:80]))
                print("    MITRE: T1574")
            else:
                print("\033[92m  [OK] 未發現後門路由特徵\033[0m")
        else:
            print("  [-] /api/http/routers -> {} (not accessible)".format(resp.status_code))
    except Exception as e:
        print("  [-] routers check error: {}".format(str(e)[:80]))

    # ================================================================
    # H06-03: 高優先權路由偵測 (priority > 9000)
    # ================================================================
    print("\n[H06-03] 偵測異常高優先權路由 / Checking for high-priority routes...")
    try:
        resp = requests.get(base_url + "/api/http/routers", timeout=5)
        if resp.status_code == 200:
            routers = resp.json() if isinstance(resp.json(), list) else []
            high_prio = []
            for router in routers:
                prio = router.get("priority", 0)
                if isinstance(prio, int) and prio > 9000:
                    high_prio.append({
                        "name": router.get("name", ""),
                        "priority": prio,
                        "rule": router.get("rule", ""),
                    })

            if high_prio:
                alert = create_alert(
                    "H06-03", "HIGH", "T1574",
                    "發現異常高優先權路由 (priority > 9000) — POC-06 注入的後門路由特徵",
                    "Abnormally high-priority route detected (priority > 9000) — POC-06 injection signature",
                    {"high_priority_routes": high_prio}
                )
                alerts.append(alert)
                for r in high_prio:
                    print("\033[91m  [HIGH] [H06-03] priority={} name={}\033[0m".format(
                        r["priority"], r["name"]))
                print("    MITRE: T1574")
            else:
                print("\033[92m  [OK] 無異常高優先權路由\033[0m")
    except Exception as e:
        print("  [-] priority check error: {}".format(str(e)[:80]))

    # ================================================================
    # H06-04: 路由指向非信任 upstream 偵測
    # Sigma: openc3_traefik_route_injection
    # ================================================================
    print("\n[H06-04] 偵測路由指向非信任 upstream / Checking for untrusted upstreams...")
    try:
        resp = requests.get(base_url + "/api/http/services", timeout=5)
        if resp.status_code == 200:
            services = resp.json() if isinstance(resp.json(), list) else []
            suspicious_upstreams = []
            for svc in services:
                lb = svc.get("loadBalancer", {}) or {}
                servers = lb.get("servers", []) or []
                for srv in servers:
                    url_val = srv.get("url", "")
                    is_trusted = any(url_val.startswith(p) for p in TRUSTED_UPSTREAM_PREFIXES)
                    if url_val and not is_trusted:
                        suspicious_upstreams.append({
                            "service": svc.get("name", ""),
                            "upstream_url": url_val,
                        })

            if suspicious_upstreams:
                alert = create_alert(
                    "H06-04", "CRITICAL", "T1574",
                    "發現路由指向非信任 upstream — 可能為流量劫持攻擊",
                    "Route pointing to untrusted upstream detected — possible traffic hijacking",
                    {"suspicious_upstreams": suspicious_upstreams}
                )
                alerts.append(alert)
                for u in suspicious_upstreams:
                    print("\033[91m  [CRITICAL] [H06-04] service={} upstream={}\033[0m".format(
                        u["service"], u["upstream_url"]))
                print("    MITRE: T1574")
            else:
                print("\033[92m  [OK] 所有 upstream 均在信任範圍內\033[0m")
    except Exception as e:
        print("  [-] upstream check error: {}".format(str(e)[:80]))

    # ================================================================
    # H06-05: OpenC3 Traefik provider 端點暴露
    # ================================================================
    print("\n[H06-05] 偵測 OpenC3 Traefik provider 暴露 / Checking provider exposure...")
    provider_urls = [
        "http://{}:2901/openc3-api/traefik".format(args.traefik_host),
        base_url + "/openc3-api/traefik",
    ]
    for url in provider_urls:
        try:
            resp = requests.get(url, timeout=5)
            if resp.status_code == 200 and len(resp.text) > 10:
                alert = create_alert(
                    "H06-05", "MEDIUM", "T1574",
                    "OpenC3 Traefik provider config 端點可存取 — 暴露路由組態",
                    "OpenC3 Traefik provider config endpoint is accessible — exposes routing config",
                    {"url": url, "response_sample": resp.text[:300]}
                )
                alerts.append(alert)
                print("\033[93m  [MEDIUM] [H06-05] Provider endpoint accessible: {}\033[0m".format(url))
                print("    MITRE: T1574")
            else:
                print("\033[92m  [OK] {} -> {}\033[0m".format(url, resp.status_code))
        except requests.exceptions.RequestException as e:
            print("  [-] {} unreachable: {}".format(url, str(e)[:60]))

    # ================================================================
    # H06-06: OpenC3 API 端點非授權存取
    # ================================================================
    print("\n[H06-06] 偵測 OpenC3 API 非授權存取 / Checking unauthorized API access...")
    api_paths_check = [
        "/openc3-api/info",
        "/openc3-api/plugins",
        "/openc3-api/targets",
        "/openc3-api/scopes",
    ]
    unauth_accessible = []
    for path in api_paths_check:
        url = base_url + path
        try:
            resp = requests.get(url, timeout=5)
            if resp.status_code == 200:
                unauth_accessible.append({"path": path, "size": len(resp.text)})
                print("\033[93m  [WARN] {} accessible without auth ({} bytes)\033[0m".format(
                    path, len(resp.text)))
            else:
                print("\033[92m  [OK] {} -> {}\033[0m".format(path, resp.status_code))
        except requests.exceptions.RequestException:
            pass

    if unauth_accessible:
        alert = create_alert(
            "H06-06", "MEDIUM", "T1046",
            "OpenC3 API 端點可在無認證下存取 — 攻擊者可列舉插件、目標等資訊",
            "OpenC3 API endpoints accessible without authentication — attacker can enumerate plugins/targets",
            {"accessible_endpoints": unauth_accessible}
        )
        alerts.append(alert)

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
        print("\033[92m[RESULT] {} 未發現異常 — Traefik 路由組態正常\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "target": "{}:{}".format(args.traefik_host, args.traefik_port),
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
    parser.add_argument("--traefik-host", default="localhost",
                        help="Traefik host (default: localhost)")
    parser.add_argument("--traefik-port", type=int, default=2900,
                        help="Traefik API port (default: 2900)")
    parser.add_argument("--output-json", default=None,
                        help="Output report JSON path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
