#!/usr/bin/env python3
"""
HUNT-POC19: TO_LAB 遙測劫持偵測 (ENABLE_OUTPUT 命令注入)
            TO_LAB Telemetry Hijack Detection via ENABLE_OUTPUT Command Injection
================================================================

對應攻擊: POC-19 (CS-02) — TO_LAB ENABLE_OUTPUT 遙測輸出目標竄改
MITRE ATT&CK: T1040, T1565.002, T1498
Sigma 規則: cfs-001 (sigma_rules.yaml — TO_LAB Telemetry Output Hijack)
            cfs_tolab_dest_change (sigma_cfs_command_injection.yaml)
            cfs_telemetry_redirection

偵測項目:
  H19-01: EVS 日誌含 "TO telemetry output enabled for IP X" 且 X 不在白名單
  H19-02: CI_LAB port 收到 APID=0x1880 CC=6 封包 (ENABLE_OUTPUT 命令)
  H19-03: 遙測流量目的地改變 — TO_LAB port 2234 停止接收 → 遙測流向外部
  H19-04: CI_LAB 收到 TO_LAB CMD (APID=0x1880) 來自非授權來源
  H19-05: 遙測劫持還原命令缺失 (ENABLE_OUTPUT restore 未執行)

Usage:
  # EVS 日誌分析
  python3 hunt_poc_19_tolab_telemetry_hijack.py --evs-log /path/to/evs.log

  # 即時 UDP 監聽 (監聽 CI_LAB 命令流)
  python3 hunt_poc_19_tolab_telemetry_hijack.py \\
      --listen --ci-port 1234 --to-port 2234 --duration 60

  # 快速 port 可達性 + 遙測監聽測試
  python3 hunt_poc_19_tolab_telemetry_hijack.py \\
      --check-telemetry --to-port 2234 \\
      --output-json /tmp/hunt_19_result.json
"""

import json
import argparse
import socket
import struct
import re
import sys
import threading
import time
from datetime import datetime
from collections import defaultdict

HUNT_ID   = "HUNT-POC19"
HUNT_NAME = "TO_LAB Telemetry Hijack Detection"

# ============================================================================
# Sigma 規則摘要 (sigma_rules.yaml: cfs-001)
# title: TO_LAB Telemetry Output Hijack
# id: cfs-001
# detection:
#   output_enabled: msg contains 'TO telemetry output enabled for IP'
#   trusted_ips: msg contains 'IP 127.0.0.1' OR 'IP 172.18.0.'
#   condition: output_enabled and not trusted_ips
# level: critical
# ============================================================================

# MsgID 常數 (cFS topic IDs)
APID_CI_LAB_CMD = 0x1884   # CI_LAB_CMD_MID = 0x1800 | 0x84
APID_TO_LAB_CMD = 0x1880   # TO_LAB_CMD_MID = 0x1800 | 0x80
CC_TO_OUTPUT_ENABLE = 0x06  # TO_LAB_OUTPUT_ENABLE_CC

# 合法遙測目的地 IP 白名單
TRUSTED_TM_DESTINATIONS = [
    "127.0.0.1",
    "172.18.0.",   # Docker bridge network prefix
    "10.0.0.",     # Internal network
    "192.168.",    # LAN
]

# EVS 日誌中劫持指標的正規表達式
EVS_HIJACK_PATTERNS = [
    {
        "pattern": r"TO.*telemetry output enabled for IP\s+([\d.]+)",
        "rule": "H19-01",
        "severity": "CRITICAL",
        "mitre": "T1565.002",
        "desc_zh": "EVS: TO_LAB 遙測目的地已被修改 — 劫持指令被執行",
        "desc_en": "EVS: TO_LAB telemetry destination modified — hijack command executed",
        "extract_ip": True,
    },
    {
        "pattern": r"TO.*output.*enabled.*IP\s+([\d.]+)",
        "rule": "H19-01",
        "severity": "CRITICAL",
        "mitre": "T1565.002",
        "desc_zh": "EVS: TO_LAB OUTPUT ENABLED 事件 — 遙測目的地變更",
        "desc_en": "EVS: TO_LAB OUTPUT ENABLED event — telemetry destination changed",
        "extract_ip": True,
    },
    {
        "pattern": r"CI.*No-op.*1880|apid.*0x1880.*noop",
        "rule": "H19-04",
        "severity": "HIGH",
        "mitre": "T1040",
        "desc_zh": "EVS: CI_LAB 收到 TO_LAB 命令 NOOP — 可能為攻擊前偵察",
        "desc_en": "EVS: CI_LAB received TO_LAB NOOP command — possible pre-attack recon",
        "extract_ip": False,
    },
]

# TO_LAB 命令封包識別特徵
TOLAB_ATTACK_SIGNATURES = {
    (APID_TO_LAB_CMD, CC_TO_OUTPUT_ENABLE): {
        "rule": "H19-02",
        "severity": "CRITICAL",
        "mitre": "T1565.002",
        "desc_zh": "偵測到 TO_LAB ENABLE_OUTPUT 命令 (APID=0x1880 CC=0x06) — 遙測劫持命令",
        "desc_en": "TO_LAB ENABLE_OUTPUT command detected (APID=0x1880 CC=0x06) — telemetry hijack command",
    },
    (APID_TO_LAB_CMD, 0x00): {
        "rule": "H19-04",
        "severity": "MEDIUM",
        "mitre": "T1040",
        "desc_zh": "TO_LAB NOOP 命令 (APID=0x1880 CC=0x00) — 可能為攻擊前 SB 路由確認",
        "desc_en": "TO_LAB NOOP (APID=0x1880 CC=0x00) — possible pre-attack SB routing check",
    },
}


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


def parse_ccsds_header(data):
    """解析 CCSDS primary + command secondary header."""
    if len(data) < 8:
        return None
    try:
        w1, w2, pkt_len = struct.unpack(">HHH", data[:6])
        pkt_type  = (w1 >> 12) & 0x01
        apid      = w1 & 0x07FF
        seq_count = w2 & 0x3FFF
        cmd_code  = data[6] & 0x7F if pkt_type == 1 and len(data) > 6 else -1
        # ENABLE_OUTPUT payload: IP string at bytes 8-23
        ip_payload = ""
        if pkt_type == 1 and cmd_code == CC_TO_OUTPUT_ENABLE and len(data) >= 24:
            ip_bytes = data[8:24]
            try:
                ip_payload = ip_bytes.rstrip(b"\x00").decode("ascii", errors="replace")
            except Exception:
                ip_payload = ip_bytes.hex()
        return {
            "type": pkt_type, "apid": apid,
            "seq_count": seq_count, "pkt_length": pkt_len,
            "cmd_code": cmd_code, "ip_payload": ip_payload,
            "raw_hex": data[:32].hex(),
        }
    except Exception:
        return None


def is_trusted_ip(ip_str):
    """判斷 IP 是否在白名單中 / Check if IP is in trusted list."""
    return any(ip_str.startswith(prefix) for prefix in TRUSTED_TM_DESTINATIONS)


def analyze_evs_log(log_file_path, alerts):
    """分析 cFS EVS 日誌中的遙測劫持指標 / Analyze EVS log for hijack indicators."""
    print("\n[H19-01] 分析 EVS 日誌 / Analyzing EVS log: {}".format(log_file_path))
    try:
        with open(log_file_path, "r") as f:
            lines = f.readlines()
        print("  載入 {} 行 / Loaded {} lines".format(len(lines), len(lines)))

        for line in lines:
            for pat_def in EVS_HIJACK_PATTERNS:
                m = re.search(pat_def["pattern"], line, re.IGNORECASE)
                if not m:
                    continue
                detail = {"evs_line": line.strip()}

                # 提取 IP 並檢查白名單
                if pat_def["extract_ip"] and m.lastindex and m.lastindex >= 1:
                    dest_ip = m.group(1)
                    detail["detected_destination"] = dest_ip
                    if is_trusted_ip(dest_ip):
                        print("  [OK] TO_LAB 遙測目的地 {} 在白名單中".format(dest_ip))
                        continue
                    else:
                        detail["trusted"] = False
                        detail["note"] = "IP {} 不在白名單 — 可能為劫持目標".format(dest_ip)
                        alert = create_alert(
                            pat_def["rule"], pat_def["severity"], pat_def["mitre"],
                            pat_def["desc_zh"] + " — 目的地: {}".format(dest_ip),
                            pat_def["desc_en"] + " — destination: {}".format(dest_ip),
                            detail
                        )
                        alerts.append(alert)
                        color = "\033[91m"
                        print("{}  [{}] [{}] 遙測被劫持至 {} — 非白名單 IP!\033[0m".format(
                            color, pat_def["severity"], pat_def["rule"], dest_ip))
                else:
                    alert = create_alert(
                        pat_def["rule"], pat_def["severity"], pat_def["mitre"],
                        pat_def["desc_zh"], pat_def["desc_en"], detail
                    )
                    alerts.append(alert)
                    print("\033[93m  [{}] [{}] {}\033[0m".format(
                        pat_def["severity"], pat_def["rule"], pat_def["desc_zh"]))

        if not any(a["rule_id"] == "H19-01" for a in alerts):
            print("\033[92m  [OK] EVS 日誌中無遙測劫持指標\033[0m")
    except FileNotFoundError:
        print("  [-] EVS log 不存在: {}".format(log_file_path))


def listen_for_hijack_commands(ci_port, allowed_sources, duration, alerts):
    """即時監聽 CI_LAB port，偵測 ENABLE_OUTPUT 命令 / Live listen for ENABLE_OUTPUT."""
    print("\n[H19-02] 即時監聽 CI_LAB port {} / Live listening...".format(ci_port))
    print("  合法來源 / Allowed: {}".format(allowed_sources))
    print("  監聽 {} 秒 / Listening {} seconds...".format(duration, duration))

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", ci_port))
        sock.settimeout(2.0)

        packet_count = 0
        start = time.time()
        while time.time() - start < duration:
            try:
                data, addr = sock.recvfrom(4096)
                packet_count += 1
                src_ip = addr[0]
                pkt = parse_ccsds_header(data)
                if not pkt:
                    continue

                sig_key = (pkt["apid"], pkt["cmd_code"])
                if sig_key in TOLAB_ATTACK_SIGNATURES:
                    sig = TOLAB_ATTACK_SIGNATURES[sig_key]
                    dest_info = ""
                    if pkt["ip_payload"]:
                        dest_info = " → 劫持目的地: {}".format(pkt["ip_payload"])
                        if not is_trusted_ip(pkt["ip_payload"]):
                            sig["severity"] = "CRITICAL"
                    alert = create_alert(
                        sig["rule"], sig["severity"], sig["mitre"],
                        sig["desc_zh"] + dest_info,
                        sig["desc_en"] + (" → hijack dest: {}".format(pkt["ip_payload"]) if pkt["ip_payload"] else ""),
                        {"src_ip": src_ip, "apid": hex(pkt["apid"]),
                         "cmd_code": hex(pkt["cmd_code"]),
                         "dest_ip": pkt["ip_payload"],
                         "raw_hex": pkt["raw_hex"]}
                    )
                    alerts.append(alert)
                    color = "\033[91m" if sig["severity"] == "CRITICAL" else "\033[93m"
                    print("{}  [{}] [{}] ENABLE_OUTPUT from {} → dest={}\033[0m".format(
                        color, sig["severity"], sig["rule"],
                        src_ip, pkt["ip_payload"] or "N/A"))

                # 非授權來源發送 TO_LAB 命令
                if pkt["apid"] == APID_TO_LAB_CMD and src_ip not in allowed_sources:
                    alert = create_alert(
                        "H19-04", "CRITICAL", "T1040",
                        "非授權來源 {} 發送 TO_LAB 命令 — 遙測劫持嘗試".format(src_ip),
                        "Unauthorized source {} sending TO_LAB command — telemetry hijack attempt".format(src_ip),
                        {"src_ip": src_ip, "apid": hex(pkt["apid"]),
                         "cmd_code": hex(pkt["cmd_code"])}
                    )
                    alerts.append(alert)

            except socket.timeout:
                continue

        sock.close()
        print("  監聽完成: {} 封包 / {} packets captured".format(packet_count, packet_count))

    except OSError as e:
        print("  [WARN] 無法綁定 port {} (cFS 已佔用): {}".format(ci_port, e))
        print("  [HINT] 使用 --evs-log 分析已存在的 EVS 日誌")


def check_telemetry_flow(to_port, check_duration, alerts):
    """監聽 TO_LAB 遙測埠，確認遙測是否正常流向此埠 / Check telemetry flow on TO_LAB port."""
    print("\n[H19-03] 遙測流量監聽 (TO_LAB port {}) / Telemetry flow check...".format(to_port))
    print("  監聽 {} 秒確認遙測是否流向此埠 / Listening {}s for telemetry...".format(
        check_duration, check_duration))

    packets_received = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", to_port))
        sock.settimeout(2.0)

        start = time.time()
        while time.time() - start < check_duration:
            try:
                data, addr = sock.recvfrom(4096)
                packets_received.append({
                    "src": "{}:{}".format(addr[0], addr[1]),
                    "len": len(data),
                    "hex_head": data[:8].hex(),
                    "ts": datetime.now().isoformat(),
                })
            except socket.timeout:
                continue
        sock.close()

        if packets_received:
            print("\033[92m  [OK] TO_LAB 遙測正常: {} 封包接收 / {} packets received\033[0m".format(
                len(packets_received), len(packets_received)))
            print("  [INFO] 若 cFS 運行但此處無遙測 → 可能遭劫持!")
        else:
            alert = create_alert(
                "H19-03", "HIGH", "T1498",
                "TO_LAB 遙測埠 {} 無封包 — 若 cFS 運行中，遙測可能已被重導至外部".format(to_port),
                "TO_LAB telemetry port {} received no packets — if cFS running, telemetry may be redirected".format(to_port),
                {"to_port": to_port, "listen_duration_s": check_duration,
                 "packets_received": 0,
                 "note": "Absence of telemetry when cFS is running indicates possible hijack"}
            )
            alerts.append(alert)
            print("\033[93m  [HIGH] [H19-03] TO_LAB 遙測埠無封包 — 遙測可能已被重導\033[0m")

    except OSError as e:
        print("  [WARN] 無法綁定 TO_LAB port {}: {}".format(to_port, e))


def hunt(args):
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  CI_LAB: UDP {}  |  TO_LAB TM: UDP {}".format(args.ci_port, args.to_port))
    print("  Finding: CS-02 | Sigma: cfs-001, cfs_tolab_dest_change")
    print("=" * 70)

    # EVS 日誌分析模式
    if args.evs_log:
        analyze_evs_log(args.evs_log, alerts)

    # 即時 CI_LAB 命令流監聽
    if args.listen:
        allowed = set(args.allowed_sources.split(",")) if args.allowed_sources else {"127.0.0.1"}
        listen_for_hijack_commands(args.ci_port, allowed, args.duration, alerts)

    # 遙測流量監聽
    if args.check_telemetry:
        check_telemetry_flow(args.to_port, args.tm_check_duration, alerts)

    # 若無任何模式被指定，執行快速 port 可達性檢查
    if not args.evs_log and not args.listen and not args.check_telemetry:
        print("\n[INFO] 快速 port 可達性檢查 / Quick reachability check...")
        for port, label in [(args.ci_port, "CI_LAB CMD"), (args.to_port, "TO_LAB TM")]:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(1)
                s.sendto(b"\x00" * 8, ("127.0.0.1", port))
                s.close()
                print("  {} port {}: 可達 (建議使用 --listen 或 --check-telemetry)".format(label, port))
            except Exception:
                print("  {} port {}: 不可達".format(label, port))

    # ================================================================
    # 彙總 / Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警 — TO_LAB 遙測劫持指標確認\033[0m".format(
            HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
        print("\n  [緊急回應] 還原遙測目的地:")
        print("    python3 poc_19_tolab_telemetry_hijack.py --cfs-host 127.0.0.1 \\")
        print("        --attacker-ip 127.0.0.1 --listen-seconds 0  # 僅執行 Phase F restore")
    else:
        print("\033[92m[RESULT] {} 未發現 TO_LAB 遙測劫持指標\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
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
    parser.add_argument("--listen", action="store_true",
                        help="即時監聽 CI_LAB 命令流 / Live listen for ENABLE_OUTPUT commands")
    parser.add_argument("--ci-port", type=int, default=1234,
                        help="CI_LAB UDP 命令埠 / CI_LAB UDP command port")
    parser.add_argument("--to-port", type=int, default=2234,
                        help="TO_LAB UDP 遙測埠 / TO_LAB UDP telemetry port")
    parser.add_argument("--duration", type=int, default=30,
                        help="CI_LAB 監聽秒數 / Listen duration for CI_LAB")
    parser.add_argument("--allowed-sources", default="127.0.0.1",
                        help="合法命令來源 IP / Allowed command source IPs (comma-separated)")
    parser.add_argument("--evs-log", default=None,
                        help="cFS EVS 日誌檔路徑 / cFS EVS log file path")
    parser.add_argument("--check-telemetry", action="store_true",
                        help="監聽 TO_LAB 遙測埠確認流量 / Check TO_LAB telemetry flow")
    parser.add_argument("--tm-check-duration", type=int, default=10,
                        help="遙測流量監聽秒數 / Telemetry check duration seconds")
    parser.add_argument("--output-json", default=None,
                        help="輸出 JSON 報告路徑 / Output JSON report path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
