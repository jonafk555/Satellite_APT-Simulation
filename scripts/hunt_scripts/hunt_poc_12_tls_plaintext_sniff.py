#!/usr/bin/env python3
"""
HUNT-POC12: TLS Disabled → Plaintext Traffic Exposure Detection
TLS 未啟用 → 明文流量暴露偵測
====================================================================

對應攻擊: POC-12 (C-16) TLS Disabled → Telemetry/Command/Auth Plaintext Capture
MITRE ATT&CK: T1040, T1557, T1550.001, T1005

Sigma Rule References:
  web-001 (Traefik Internal API Enumeration)
  openc3-005 (OPENC3__TOKEN modification — tokens captured in plaintext)

偵測項目:
  H12-01: Traefik 端點未啟用 HTTPS (T1040 / C-16)
  H12-02: traefik.yaml 設定缺少 TLS/HTTPS 區塊
  H12-03: 攔截封包或 proxy log 中含 Authorization header (T1550.001)
  H12-04: HTTP 連線含敏感 cookie / CSRF token 明文傳輸
  H12-05: WebSocket 升級使用 ws:// 而非 wss:// (T1557)
  H12-06: poc12_captures/ 目錄中存在已擷取的憑證殘留

Usage:
  python3 hunt_poc_12_tls_plaintext_sniff.py
  python3 hunt_poc_12_tls_plaintext_sniff.py \\
      --traefik-url http://127.0.0.1:2900 \\
      --traefik-config /path/to/traefik.yaml \\
      --capture-dir ./poc_results/poc12_captures \\
      --output-json hunt_poc12_result.json
"""

import argparse
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

HUNT_ID = "HUNT-POC12"
HUNT_NAME = "TLS Disabled Plaintext Traffic Exposure Detection"

SIGMA_REFS = {
    "H12-01": "web-001 (Traefik Internal API Enumeration — no TLS entrypoint detected)",
    "H12-03": "openc3-005 adapted — Authorization header captured in cleartext",
}

# Patterns that should NEVER appear in plain HTTP captures
SENSITIVE_HEADER_PATTERNS = [
    re.compile(rb"authorization\s*:", re.IGNORECASE),
    re.compile(rb"openc3-authorization\s*:", re.IGNORECASE),
    re.compile(rb"cookie\s*:.*session", re.IGNORECASE),
    re.compile(rb"x-csrf-token\s*:", re.IGNORECASE),
]

TLS_CONFIG_INDICATORS = [
    "tls:", "certResolver:", "https:", "entryPoints:", "websecure",
    "HTTPS", "443", "certFile:", "keyFile:", "acme:"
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


def hunt(args):
    alerts = []

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Traefik URL     : {}".format(args.traefik_url))
    print("  Traefik config  : {}".format(args.traefik_config))
    print("  Capture dir     : {}".format(args.capture_dir))
    print("=" * 70)

    # ================================================================
    # H12-01: Traefik HTTP-only probe (T1040 / C-16)
    # ================================================================
    print("\n[PHASE 1] H12-01: Traefik TLS 狀態探測 / TLS status probe...")

    base_url = args.traefik_url.rstrip("/")
    host_port = base_url.replace("http://", "").replace("https://", "")
    parts = host_port.split(":")
    host = parts[0]
    port = int(parts[1]) if len(parts) > 1 else 2900

    http_reachable = False
    https_reachable = False

    # Test plain HTTP
    try:
        import urllib.request
        req = urllib.request.Request(base_url + "/", method="HEAD")
        ctx = __import__("ssl").create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = __import__("ssl").CERT_NONE
        resp = urllib.request.urlopen(req, timeout=5)
        http_reachable = True
        print("\033[93m  [WARN] Traefik 回應 HTTP 明文連線 (port {})\033[0m".format(port))
    except Exception as e:
        if "timed out" in str(e).lower() or "refused" in str(e).lower():
            print("  [--] HTTP port {} 無回應: {}".format(port, str(e)[:60]))
        else:
            http_reachable = True
            print("\033[93m  [WARN] HTTP 端點存在 (可能 4xx/5xx): {}\033[0m".format(str(e)[:60]))

    # Test HTTPS on port 2943 (ssl alternative per traefik-ssl.yaml)
    https_port = 2943
    try:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, https_port), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                https_reachable = True
                print("\033[92m  [OK] HTTPS port {} 可達\033[0m".format(https_port))
    except Exception:
        print("  [--] HTTPS port {} 無法連線".format(https_port))

    if http_reachable and not https_reachable:
        alert = create_alert(
            "H12-01", "CRITICAL", "T1040",
            "Traefik 僅提供 HTTP 明文服務，HTTPS 未啟用 — 全部認證 token 以明文傳輸 (C-16)",
            "Traefik serves HTTP only; HTTPS not enabled — all auth tokens transmitted in plaintext (C-16)",
            {"http_port": port, "https_port": https_port,
             "http_reachable": http_reachable,
             "https_reachable": https_reachable,
             "sigma_ref": SIGMA_REFS["H12-01"],
             "impact": "Authorization headers, cookies, CSRF tokens, WS frames all cleartext"}
        )
        alerts.append(alert)
        print("\033[91m  [CRITICAL] [H12-01] 僅 HTTP — 明文傳輸確認\033[0m")

    # ================================================================
    # H12-02: traefik.yaml configuration audit
    # ================================================================
    print("\n[PHASE 2] H12-02: Traefik 設定檔稽核 / Config file audit...")

    config_path = Path(args.traefik_config) if args.traefik_config else None
    config_searched = []

    # Common locations to search
    search_paths = [
        args.traefik_config,
        "./traefik.yaml",
        "./traefik/traefik.yaml",
        "/etc/traefik/traefik.yaml",
        "../../cosmos-project/openc3-traefik/traefik.yaml",
        "../openc3-traefik/traefik.yaml",
    ]

    found_config = None
    for p in search_paths:
        if p and os.path.exists(p):
            found_config = p
            break

    if found_config:
        print("  [+] 找到設定檔: {}".format(found_config))
        try:
            content = open(found_config).read()
            tls_found = any(ind in content for ind in TLS_CONFIG_INDICATORS)
            if not tls_found:
                alert = create_alert(
                    "H12-02", "CRITICAL", "T1040",
                    "traefik.yaml 無 TLS 設定區塊 — 所有流量以明文處理 (C-16)",
                    "traefik.yaml has no TLS configuration block — all traffic processed in plaintext (C-16)",
                    {"config_file": found_config,
                     "tls_indicators_checked": TLS_CONFIG_INDICATORS,
                     "tls_found": False}
                )
                alerts.append(alert)
                print("\033[91m  [CRITICAL] [H12-02] traefik.yaml 無 TLS 設定\033[0m")
            else:
                matched = [ind for ind in TLS_CONFIG_INDICATORS if ind in content]
                print("\033[92m  [OK] traefik.yaml 含 TLS 指示字: {}\033[0m".format(matched))
        except Exception as e:
            print("  [ERR] 讀取設定檔失敗: {}".format(e))
    else:
        print("\033[93m  [WARN] 找不到 traefik.yaml — 無法執行設定稽核\033[0m")
        alert = create_alert(
            "H12-02", "MEDIUM", "T1040",
            "找不到 traefik.yaml — 無法確認 TLS 設定",
            "Cannot locate traefik.yaml — TLS configuration unverifiable",
            {"search_paths": [p for p in search_paths if p]}
        )
        alerts.append(alert)

    # ================================================================
    # H12-03 / H12-04: Captured credentials in capture directory
    # ================================================================
    print("\n[PHASE 3] H12-03/04: 擷取憑證殘留偵測 / Captured credential artefact scan...")

    capture_dir = Path(args.capture_dir) if args.capture_dir else None
    if capture_dir and capture_dir.exists():
        # Check auth_tokens.txt
        auth_file = capture_dir / "auth_tokens.txt"
        if auth_file.exists() and auth_file.stat().st_size > 0:
            lines = auth_file.read_text(errors="replace").strip().splitlines()
            token_count = len([l for l in lines if l.strip()])
            print("\033[91m  [CRITICAL] [H12-03] auth_tokens.txt 含 {} 條擷取憑證\033[0m".format(token_count))
            alert = create_alert(
                "H12-03", "CRITICAL", "T1550.001",
                "poc12 擷取目錄發現 {} 條明文 auth token — 認證已遭竊取".format(token_count),
                "{} plaintext auth tokens found in poc12 capture dir — credentials stolen".format(token_count),
                {"file": str(auth_file), "token_count": token_count,
                 "preview": lines[:3],
                 "sigma_ref": SIGMA_REFS["H12-03"]}
            )
            alerts.append(alert)
        else:
            if auth_file.exists():
                print("\033[92m  [OK] auth_tokens.txt 存在但為空\033[0m")
            else:
                print("  [--] auth_tokens.txt 不存在 (可能未執行攻擊)")

        # Check http_requests.jsonl for auth headers
        req_file = capture_dir / "http_requests.jsonl"
        if req_file.exists():
            sensitive_count = 0
            with open(req_file, "rb") as f:
                for line in f:
                    for pat in SENSITIVE_HEADER_PATTERNS:
                        if pat.search(line):
                            sensitive_count += 1
                            break
            if sensitive_count > 0:
                alert = create_alert(
                    "H12-04", "HIGH", "T1005",
                    "HTTP 請求記錄含 {} 筆敏感 header (Authorization/Cookie) 明文擷取".format(sensitive_count),
                    "{} HTTP requests with sensitive headers captured in plaintext".format(sensitive_count),
                    {"file": str(req_file), "sensitive_request_count": sensitive_count}
                )
                alerts.append(alert)
                print("\033[91m  [HIGH] [H12-04] {} 筆含敏感 header 的 HTTP 請求\033[0m".format(sensitive_count))
            else:
                print("\033[92m  [OK] http_requests.jsonl 無敏感 header 記錄\033[0m")

        # Check ws_frames.jsonl
        ws_file = capture_dir / "ws_frames.jsonl"
        if ws_file.exists() and ws_file.stat().st_size > 0:
            alert = create_alert(
                "H12-05", "HIGH", "T1557",
                "發現 WebSocket 框架擷取記錄 — 遙測/指令透過 ws:// 傳輸 (T1557)",
                "WebSocket frame captures found — telemetry/commands transmitted via ws:// (T1557)",
                {"file": str(ws_file), "size_bytes": ws_file.stat().st_size}
            )
            alerts.append(alert)
            print("\033[91m  [HIGH] [H12-05] ws_frames.jsonl 含 WebSocket 擷取資料\033[0m")
    else:
        print("  [--] 擷取目錄不存在 (capture_dir={}) — 跳過 H12-03/04/05".format(args.capture_dir))

    # ================================================================
    # H12-06: Check for residual capture directories
    # ================================================================
    print("\n[PHASE 4] H12-06: POC-12 殘留目錄偵測 / Residual capture directory scan...")

    search_dirs = ["./poc_results/poc12_captures", "./poc12_captures", "/tmp/poc12_captures"]
    for d in search_dirs:
        if os.path.exists(d):
            files = list(Path(d).glob("*"))
            if files:
                alert = create_alert(
                    "H12-06", "MEDIUM", "T1005",
                    "發現 poc12 擷取殘留目錄: {} ({} 個檔案)".format(d, len(files)),
                    "POC-12 residual capture directory found: {} ({} files)".format(d, len(files)),
                    {"directory": d, "file_count": len(files),
                     "files": [str(f.name) for f in files[:10]]}
                )
                alerts.append(alert)
                print("\033[93m  [MEDIUM] [H12-06] 殘留目錄: {} ({} files)\033[0m".format(d, len(files)))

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
        "target_url": args.traefik_url,
        "timestamp": datetime.now().isoformat(),
        "status": status,
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "alerts": alerts,
    }


def main():
    parser = argparse.ArgumentParser(
        description="{}: {}".format(HUNT_ID, HUNT_NAME))
    parser.add_argument("--traefik-url", default="http://127.0.0.1:2900",
                        help="Traefik base URL (default: http://127.0.0.1:2900)")
    parser.add_argument("--traefik-config", default=None,
                        help="Path to traefik.yaml for config audit")
    parser.add_argument("--capture-dir", default="./poc_results/poc12_captures",
                        help="Directory containing poc12 capture artefacts")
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
