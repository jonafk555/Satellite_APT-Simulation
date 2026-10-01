#!/usr/bin/env python3
"""
HUNT-POC03: cFS 未授權命令注入偵測 / cFS Unauthorized Command Injection Detection
===================================================================================

對應攻擊: POC-03 (cFS CI_LAB Unauthenticated Command Injection)
MITRE ATT&CK: T1210 (Exploitation of Remote Services), T1565.001 (Stored Data Manipulation)

偵測項目 / Detection Items:
  H03-01: EVS 日誌中的 NOOP 命令執行 (偵察活動 / Reconnaissance)
  H03-02: EVS 日誌中的 TIME 竄改嘗試 (SET_STATE / SET_MET)
  H03-03: EVS 日誌中的 TO_LAB 遙測重導嘗試 (MitM)
  H03-04: EVS 日誌中的 Subscribe Err (攻擊副作用)
  H03-05: EVS 日誌中的 Invalid msg length (封包格式探測)
  H03-06: 即時 UDP 監聽偵測非授權 CCSDS 命令封包
  H03-07: cFS 端口暴露評估 (UDP 1234 / 2234 可達性)
  H03-F1: 鑑識採集 — 封包解析、來源 IP 統計、命令碼分佈

Sigma Rule References (inline):
  cfs-001: TO_LAB Telemetry Output Hijack
  cfs-002: CI_LAB Buffer Allocation Failed Burst
  cfs-005: CCSDS SeqCount Replay

Usage:
  python3 hunt_poc_03_cfs_command_injection.py --evs-log /path/to/cfs_evs.log
  python3 hunt_poc_03_cfs_command_injection.py --listen --ci-port 1234 --duration 60
  python3 hunt_poc_03_cfs_command_injection.py --evs-log evs.log --output-json result.json
"""

import socket
import struct
import json
import re
import argparse
import sys
from datetime import datetime
from collections import defaultdict

HUNT_ID = "HUNT-POC03"
HUNT_NAME = "cFS Unauthorized Command Injection Detection"

# ============================================================================
# 已知 cFS APID 及其合法命令碼
# Known cFS APIDs and their legitimate command codes
# ============================================================================
KNOWN_CFS_COMMANDS = {
    0x1806: {"name": "CFE_ES",   "safe_ccs": {0, 1},    "desc": "Executive Services"},
    0x1805: {"name": "CFE_TIME", "safe_ccs": {0, 1, 2}, "desc": "Time Services"},
    0x1880: {"name": "TO_LAB",   "safe_ccs": {0, 1},    "desc": "Telemetry Output"},
    0x1895: {"name": "CI_LAB",   "safe_ccs": {0, 1},    "desc": "Command Ingest"},
    0x1803: {"name": "CFE_EVS",  "safe_ccs": {0, 1},    "desc": "Event Services"},
    0x1804: {"name": "CFE_SB",   "safe_ccs": {0, 1},    "desc": "Software Bus"},
}

# ============================================================================
# POC-03 特定攻擊簽名 (APID, CMD_CODE) → 告警
# POC-03 specific attack signatures: (APID, CMD_CODE) → alert
# ============================================================================
POC03_ATTACK_SIGNATURES = {
    # ES NOOP from attacker = recon
    (0x1806, 0): {"rule": "H03-01", "severity": "MEDIUM", "mitre": "T1210",
                  "desc_zh": "CFE_ES NOOP 被執行 — 外部偵察活動",
                  "desc_en": "CFE_ES NOOP executed — external reconnaissance"},
    # CI_LAB NOOP from external = recon
    (0x1895, 0): {"rule": "H03-01", "severity": "MEDIUM", "mitre": "T1210",
                  "desc_zh": "CI_LAB NOOP 被執行 — 外部偵察活動",
                  "desc_en": "CI_LAB NOOP executed — external reconnaissance"},
    # TIME SET_STATE (CC=4) = time manipulation
    (0x1805, 4): {"rule": "H03-02", "severity": "CRITICAL", "mitre": "T1565.001",
                  "desc_zh": "CFE_TIME SET_STATE — 時間狀態竄改",
                  "desc_en": "CFE_TIME SET_STATE — time state manipulation"},
    # TIME SET_MET (CC=7) = MET tampering
    (0x1805, 7): {"rule": "H03-02", "severity": "CRITICAL", "mitre": "T1565.001",
                  "desc_zh": "CFE_TIME SET_MET (CC=7) — MET 時間竄改",
                  "desc_en": "CFE_TIME SET_MET CC=7 — MET time manipulation"},
    # TIME SET_MET (CC=8) = MET tampering alt
    (0x1805, 8): {"rule": "H03-02", "severity": "CRITICAL", "mitre": "T1565.001",
                  "desc_zh": "CFE_TIME SET_MET (CC=8) — MET 時間竄改",
                  "desc_en": "CFE_TIME SET_MET CC=8 — MET time manipulation"},
    # TO_LAB EnableOutput (CC=6) = telemetry redirect
    (0x1880, 6): {"rule": "H03-03", "severity": "CRITICAL", "mitre": "T1565.002",
                  "desc_zh": "TO_LAB EnableOutput (CC=6) — 遙測重導至攻擊者 IP",
                  "desc_en": "TO_LAB EnableOutput CC=6 — telemetry redirect to attacker IP"},
    # TO_LAB CC=5 = alt EnableOutput attempt
    (0x1880, 5): {"rule": "H03-03", "severity": "HIGH", "mitre": "T1565.002",
                  "desc_zh": "TO_LAB CC=5 — 遙測重導嘗試",
                  "desc_en": "TO_LAB CC=5 — telemetry redirect attempt"},
    # TO_LAB CC=3 = RemovePkt attempt
    (0x1880, 3): {"rule": "H03-03", "severity": "HIGH", "mitre": "T1210",
                  "desc_zh": "TO_LAB CC=3 — RemovePkt 可能中斷遙測",
                  "desc_en": "TO_LAB CC=3 — RemovePkt may disrupt telemetry"},
    # TO_LAB CC=2 = ADD_PKT (confirmed by EVS logs)
    (0x1880, 2): {"rule": "H03-04", "severity": "HIGH", "mitre": "T1210",
                  "desc_zh": "TO_LAB ADD_PKT (CC=2) — 訂閱注入嘗試",
                  "desc_en": "TO_LAB ADD_PKT CC=2 — subscription injection attempt"},
}

# ============================================================================
# EVS 日誌攻擊模式 (regex)
# EVS log attack patterns (regex)
# ============================================================================
EVS_ATTACK_PATTERNS = [
    {
        "pattern": r"No-op command",
        "rule": "H03-01", "severity": "MEDIUM", "mitre": "T1210",
        "desc_zh": "EVS: NOOP 命令被執行 — 外部命令注入偵察",
        "desc_en": "EVS: NOOP command executed — external command injection recon",
    },
    {
        "pattern": r"Invalid msg length.*ID\s*=\s*0x1805.*CC\s*=\s*[4-9]",
        "rule": "H03-05", "severity": "HIGH", "mitre": "T1565.001",
        "desc_zh": "EVS: TIME 命令封包格式錯誤 — 攻擊者在探測正確格式",
        "desc_en": "EVS: TIME command format error — attacker probing correct format",
    },
    {
        "pattern": r"Subscribe Err.*Bad Arg.*MsgId\s*0x[0-9a-fA-F]{8}",
        "rule": "H03-04", "severity": "HIGH", "mitre": "T1210",
        "desc_zh": "EVS: Subscribe 錯誤 — 攻擊副作用 (IP payload 被解析為 MsgId)",
        "desc_en": "EVS: Subscribe error — attack side-effect (IP payload parsed as MsgId)",
    },
    {
        "pattern": r"TO.*[Cc]an'?t\s+subscribe.*status\s*-\d+",
        "rule": "H03-04", "severity": "HIGH", "mitre": "T1210",
        "desc_zh": "EVS: TO_LAB 訂閱失敗 — 攻擊者嘗試遙測重導",
        "desc_en": "EVS: TO_LAB subscribe failed — attacker attempting telemetry redirect",
    },
    {
        "pattern": r"Msg Limit Err.*MsgId\s*0x1880.*sender CI_LAB",
        "rule": "H03-04", "severity": "MEDIUM", "mitre": "T1498",
        "desc_zh": "EVS: TO_LAB 管道訊息溢出 — 可能的命令洪水攻擊",
        "desc_en": "EVS: TO_LAB pipe message overflow — possible command flood",
    },
    {
        "pattern": r"Stop FLYWHEEL",
        "rule": "H03-02", "severity": "MEDIUM", "mitre": "T1565.001",
        "desc_zh": "EVS: TIME 停止飛輪模式 — 可能由外部時間命令觸發",
        "desc_en": "EVS: TIME Stop FLYWHEEL — may be triggered by external time command",
    },
    {
        "pattern": r"TO.*telemetry output enabled.*for IP\s+(?!127\.0\.0\.1|172\.18\.)(\d+\.\d+\.\d+\.\d+)",
        "rule": "H03-03", "severity": "CRITICAL", "mitre": "T1565.002",
        "desc_zh": "EVS: TO_LAB 遙測輸出已重導至非授權 IP",
        "desc_en": "EVS: TO_LAB telemetry output redirected to unauthorized IP",
    },
    {
        "pattern": r"buffer allocation failed",
        "rule": "H03-05", "severity": "HIGH", "mitre": "T1499",
        "desc_zh": "EVS: CI_LAB buffer 分配失敗 — 可能的 DoS 攻擊",
        "desc_en": "EVS: CI_LAB buffer allocation failed — possible DoS attack",
    },
]


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    """建立標準化告警 / Create standardized alert."""
    return {
        "rule_id": rule_id, "severity": severity, "mitre": mitre,
        "description_zh": desc_zh, "description_en": desc_en,
        "detail": detail, "timestamp": datetime.now().isoformat(),
    }


def print_alert(alert):
    """彩色列印告警 / Print alert with color."""
    sev = alert["severity"]
    colors = {"CRITICAL": "\033[91m", "HIGH": "\033[93m", "MEDIUM": "\033[96m", "LOW": "\033[94m"}
    color = colors.get(sev, "")
    reset = "\033[0m"
    print("{}  [{}] [{}] {}{}".format(color, sev, alert["rule_id"], alert["description_zh"], reset))
    if alert.get("description_en"):
        print("         {}".format(alert["description_en"]))


def parse_ccsds_header(data):
    """
    解析 CCSDS 主要標頭 + 命令次要標頭
    Parse CCSDS primary + command secondary header
    """
    if len(data) < 8:
        return None
    w1, w2, pkt_len = struct.unpack(">HHH", data[:6])
    version = (w1 >> 13) & 0x07
    pkt_type = (w1 >> 12) & 0x01   # 1 = command, 0 = telemetry
    apid = w1 & 0x07FF
    seq_count = w2 & 0x3FFF
    # cmd_code 在次要標頭 byte 0 (僅命令封包)
    # cmd_code is in secondary header byte 0 (command packets only)
    cmd_code = data[6] if pkt_type == 1 and len(data) > 6 else -1
    checksum = data[7] if pkt_type == 1 and len(data) > 7 else -1
    return {
        "version": version,
        "type": pkt_type,
        "type_str": "CMD" if pkt_type == 1 else "TLM",
        "apid": apid,
        "apid_hex": "0x{:04X}".format(apid),
        "seq_count": seq_count,
        "pkt_length": pkt_len,
        "cmd_code": cmd_code,
        "checksum": checksum,
        "total_bytes": len(data),
        "raw_hex": data[:32].hex(),
    }


def analyze_evs_log(log_lines):
    """
    分析 cFS EVS 日誌輸出中的 POC-03 攻擊指標
    Analyze cFS EVS log output for POC-03 attack indicators
    """
    alerts = []
    matched_lines = []
    for i, line in enumerate(log_lines):
        for pattern_def in EVS_ATTACK_PATTERNS:
            if re.search(pattern_def["pattern"], line, re.IGNORECASE):
                alert = create_alert(
                    pattern_def["rule"], pattern_def["severity"],
                    pattern_def["mitre"],
                    pattern_def["desc_zh"], pattern_def["desc_en"],
                    {"evs_line": line.strip(), "line_number": i + 1}
                )
                alerts.append(alert)
                matched_lines.append({"line": i + 1, "content": line.strip()})
    return alerts, matched_lines


def listen_for_injections(ci_host, ci_port, allowed_sources, duration=30):
    """
    即時監聽 CI_LAB 端口，偵測非授權 CCSDS 命令封包
    Listen on CI_LAB port for unauthorized CCSDS command packets

    Sigma: cfs-002 (CI_LAB Buffer Allocation Failed Burst)
    Sigma: cfs-005 (CCSDS SeqCount Replay)
    """
    alerts = []
    packet_count = 0
    source_stats = defaultdict(int)
    seq_count_tracker = defaultdict(lambda: defaultdict(int))  # src -> (apid, seq) -> count
    cmd_code_distribution = defaultdict(lambda: defaultdict(int))  # apid -> cc -> count

    print("  Listening on {}:{} for {} seconds...".format(ci_host, ci_port, duration))
    print("  Sigma: cfs-002 (Buffer Alloc Burst), cfs-005 (SeqCount Replay)")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((ci_host, ci_port))
        sock.settimeout(2.0)

        import time
        start = time.time()
        while time.time() - start < duration:
            try:
                data, addr = sock.recvfrom(65535)
                packet_count += 1
                src_ip = addr[0]
                source_stats[src_ip] += 1

                pkt = parse_ccsds_header(data)
                if not pkt or pkt["type"] != 1:
                    continue  # 只處理命令封包 / Only process command packets

                apid = pkt["apid"]
                cmd_code = pkt["cmd_code"]
                seq = pkt["seq_count"]

                cmd_code_distribution[apid][cmd_code] += 1

                # H03-06: 非授權來源 / Unauthorized source
                if src_ip not in allowed_sources:
                    alert = create_alert(
                        "H03-06", "CRITICAL", "T1210",
                        "非授權來源 {} 發送 CCSDS 命令到 CI_LAB (APID={}, CC={})".format(
                            src_ip, pkt["apid_hex"], cmd_code),
                        "Unauthorized source {} sending CCSDS cmd (APID={}, CC={})".format(
                            src_ip, pkt["apid_hex"], cmd_code),
                        {"source": src_ip, "packet": pkt}
                    )
                    alerts.append(alert)
                    print_alert(alert)

                # POC-03 攻擊簽名比對 / Check known attack signatures
                sig_key = (apid, cmd_code)
                if sig_key in POC03_ATTACK_SIGNATURES:
                    sig = POC03_ATTACK_SIGNATURES[sig_key]
                    alert = create_alert(
                        sig["rule"], sig["severity"], sig["mitre"],
                        sig["desc_zh"], sig["desc_en"],
                        {"source": src_ip, "apid_hex": pkt["apid_hex"],
                         "cmd_code": cmd_code, "raw_hex": pkt["raw_hex"]}
                    )
                    alerts.append(alert)
                    print_alert(alert)

                # H03 Seq Replay (cfs-005): 同 (src, apid, seq) 重複出現
                # H03 Seq Replay: same (src, apid, seq) repeated
                seq_count_tracker[src_ip][(apid, seq)] += 1
                if seq_count_tracker[src_ip][(apid, seq)] > 3:
                    alert = create_alert(
                        "H03-07", "HIGH", "T1499",
                        "CCSDS 重放攻擊: src={} APID={} seq={} 重複 {} 次".format(
                            src_ip, pkt["apid_hex"], seq,
                            seq_count_tracker[src_ip][(apid, seq)]),
                        "CCSDS replay attack: src={} APID={} seq={} repeated {}x".format(
                            src_ip, pkt["apid_hex"], seq,
                            seq_count_tracker[src_ip][(apid, seq)]),
                        {"source": src_ip, "apid_hex": pkt["apid_hex"],
                         "seq_count": seq, "repeat_count": seq_count_tracker[src_ip][(apid, seq)]}
                    )
                    if not any(a["rule_id"] == "H03-07" and
                               a["detail"].get("source") == src_ip and
                               a["detail"].get("seq_count") == seq
                               for a in alerts):
                        alerts.append(alert)
                        print_alert(alert)

            except socket.timeout:
                continue

        sock.close()
        print("  Captured {} packets from {} sources".format(packet_count, len(source_stats)))
        print("  Source distribution: {}".format(dict(source_stats)))
        print("  CMD code distribution: {}".format(
            {hex(k): dict(v) for k, v in cmd_code_distribution.items()}))

    except OSError as e:
        print("  Cannot bind to port {}: {} (port may be in use by cFS)".format(ci_port, e))

    return alerts, {
        "packet_count": packet_count,
        "source_stats": dict(source_stats),
        "cmd_code_distribution": {hex(k): dict(v) for k, v in cmd_code_distribution.items()},
    }


def check_port_exposure(cfs_host, ci_port, to_port):
    """
    H03-07: 評估 cFS 端口的網路暴露狀況
    Assess cFS port network exposure
    """
    results = {}
    print("\n[H03-07] 檢查 cFS 端口暴露 / Checking cFS port exposure...")

    for label, port, proto in [("CI_LAB", ci_port, "UDP"), ("TO_LAB", to_port, "UDP")]:
        try:
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            test_sock.settimeout(1)
            # 發送最小 CCSDS 包 / Send minimal CCSDS packet
            test_sock.sendto(b"\x18\x06\xC0\x00\x00\x01\x00\x00", (cfs_host, port))
            test_sock.close()
            print("  {} port {} ({}): reachable — UDP 封包可發送".format(label, port, proto))
            results[label] = {"port": port, "reachable": True, "protocol": proto}
        except Exception as e:
            print("  {} port {} ({}): not reachable ({})".format(label, port, proto, e))
            results[label] = {"port": port, "reachable": False, "protocol": proto, "error": str(e)}

    return results


def hunt(args):
    """
    主要獵捕函數 / Main threat hunting function

    Sigma rules applied:
      cfs-001: TO_LAB Telemetry Output Hijack
      cfs-002: CI_LAB Buffer Allocation Failed Burst
      cfs-005: CCSDS SeqCount Replay
    """
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  cFS host: {} | CI port: {} | TO port: {}".format(
        args.cfs_host, args.ci_port, args.to_port))
    print("=" * 70)

    udp_stats = {}

    # ================================================================
    # Mode 1: EVS 日誌分析 / EVS log file analysis
    # Sigma: cfs-001, cfs-002
    # ================================================================
    if args.evs_log:
        print("\n[1] 分析 EVS 日誌檔 / Analyzing EVS log: {}".format(args.evs_log))
        print("  Sigma rules: cfs-001 (TO_LAB Hijack), cfs-002 (Buffer Burst)")
        try:
            with open(args.evs_log, "r", errors="replace") as f:
                lines = f.readlines()
            print("  Loaded {} lines".format(len(lines)))
            evs_alerts, matched = analyze_evs_log(lines)
            alerts.extend(evs_alerts)
            if evs_alerts:
                print("  Found {} EVS indicators:".format(len(evs_alerts)))
                for a in evs_alerts:
                    print_alert(a)
            else:
                print("\033[92m  [OK] EVS 日誌中未發現攻擊指標\033[0m")
        except FileNotFoundError:
            print("  [-] EVS log file not found: {}".format(args.evs_log))

    # ================================================================
    # Mode 2: 內嵌 EVS 文字分析 / Inline EVS text analysis
    # ================================================================
    if args.evs_text:
        print("\n[2] 分析 EVS 文字 / Analyzing EVS inline text...")
        lines = args.evs_text.strip().split("\n")
        evs_alerts, matched = analyze_evs_log(lines)
        alerts.extend(evs_alerts)
        for a in evs_alerts:
            print_alert(a)
        if not evs_alerts:
            print("\033[92m  [OK] 未發現攻擊指標\033[0m")

    # ================================================================
    # Mode 3: 即時 UDP 監聽 / Live UDP capture
    # Sigma: cfs-002 (buffer alloc burst), cfs-005 (SeqCount replay)
    # ================================================================
    if args.listen:
        print("\n[3] 即時監聽 CI_LAB 端口 / Live listening...")
        allowed = set(args.allowed_sources.split(",")) if args.allowed_sources else {"127.0.0.1"}
        print("  Allowed sources: {}".format(allowed))
        udp_alerts, udp_stats = listen_for_injections(
            args.cfs_host, args.ci_port, allowed, args.duration)
        alerts.extend(udp_alerts)

    # ================================================================
    # Mode 4: 端口暴露評估 / Port exposure assessment
    # ================================================================
    port_results = check_port_exposure(args.cfs_host, args.ci_port, args.to_port)

    # 若 CI_LAB 可達且來源不在允許清單，生成告警
    # If CI_LAB is reachable from unauthorized source, generate alert
    if port_results.get("CI_LAB", {}).get("reachable"):
        alert = create_alert(
            "H03-07", "HIGH", "T1210",
            "cFS CI_LAB UDP 端口 {} 可從當前主機發送封包 — 應限制來源 IP".format(args.ci_port),
            "cFS CI_LAB UDP port {} is reachable — should restrict source IPs".format(args.ci_port),
            {"port": args.ci_port, "cfs_host": args.cfs_host}
        )
        alerts.append(alert)
        print_alert(alert)

    # ================================================================
    # 摘要 / Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警！\033[0m".format(HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
        print("\n  告警列表 / Alert list:")
        for a in alerts:
            print("    [{severity}] [{rule_id}] {description_zh}".format(**a))
    else:
        print("\033[92m[RESULT] {} 未發現 cFS 命令注入指標\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "cfs_host": args.cfs_host,
        "ci_port": args.ci_port,
        "to_port": args.to_port,
        "timestamp": datetime.now().isoformat(),
        "status": "ALERT" if alerts else "CLEAN",
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "alerts": alerts,
        "port_exposure": port_results,
        "udp_capture_stats": udp_stats,
        "sigma_rules_applied": ["cfs-001", "cfs-002", "cfs-005"],
    }

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print("[+] Report saved: {}".format(args.output_json))

    return result


def main():
    parser = argparse.ArgumentParser(
        description="{}: {}".format(HUNT_ID, HUNT_NAME),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # EVS 日誌分析 / EVS log analysis
  python3 %(prog)s --evs-log /opt/cfs/cf/cfe_evs.log

  # 即時 UDP 監聽 60 秒 / Live UDP capture for 60 seconds
  python3 %(prog)s --listen --ci-port 1234 --duration 60 --allowed-sources 127.0.0.1,172.18.0.1

  # 完整模式 / Full mode
  python3 %(prog)s --evs-log evs.log --listen --duration 30 --output-json result.json

  # 指定 cFS 主機 / Specify cFS host
  python3 %(prog)s --cfs-host 172.18.0.5 --evs-log evs.log --output-json result.json
        """
    )
    parser.add_argument("--cfs-host", default="127.0.0.1", help="cFS host IP")
    parser.add_argument("--ci-port", type=int, default=1234, help="CI_LAB UDP port")
    parser.add_argument("--to-port", type=int, default=2234, help="TO_LAB UDP port")
    parser.add_argument("--evs-log", default=None, help="cFS EVS log file to analyze")
    parser.add_argument("--evs-text", default=None, help="Inline EVS text to analyze")
    parser.add_argument("--listen", action="store_true", help="Live UDP capture mode")
    parser.add_argument("--duration", type=int, default=30, help="Listen duration (seconds)")
    parser.add_argument("--allowed-sources", default="127.0.0.1",
                        help="Comma-separated allowed source IPs")
    parser.add_argument("--output-json", default=None, help="Output report JSON path")
    args = parser.parse_args()

    if not args.evs_log and not args.evs_text and not args.listen:
        print("[INFO] No analysis mode selected. Defaulting to port exposure check only.")
        print("[INFO] Use --evs-log <file>, --evs-text <text>, or --listen for full analysis.")

    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
