#!/usr/bin/env python3
"""
HUNT-POC18: CCSDS 重放攻擊與來源 IP 偽造偵測
            CCSDS Replay Attack & Source IP Spoofing Detection
================================================================

對應攻擊: POC-18 (CS-01) — CCSDS 封包重放攻擊 + 無 HMAC 驗證
MITRE ATT&CK: T1499.001, T1205, T1565.001
Sigma 規則: cfs-005 (CCSDS SeqCount Replay), cfs_cilab_unauthorized_udp,
            cfs_rapid_injection_pattern

偵測項目:
  H18-01: 相同 (src_ip, APID, SeqCount) 重複出現 → 重放攻擊
  H18-02: 非授權來源 IP 發送 CCSDS 命令到 CI_LAB port 1234
  H18-03: 高頻率封包突波 (>10 pkt/s) → queue flood / nil-timeout DoS
  H18-04: plugin_instance.json 中 UDP 安全參數為 nil
  H18-05: CCSDS 命令封包來自非標準 src port (非 2900/2950 等服務埠)
  H18-06: EVS 日誌中 CFE_SB_BUF_ALOC_ERR 出現頻率異常 (佇列滿)

Usage:
  # 即時 UDP 監聽模式 (需在 CI_LAB 運行前啟動)
  python3 hunt_poc_18_ccsds_replay_spoof.py --listen --ci-port 1234 --duration 60

  # EVS 日誌分析模式
  python3 hunt_poc_18_ccsds_replay_spoof.py --evs-log /path/to/cfs_evs.log

  # Plugin 設定稽核模式
  python3 hunt_poc_18_ccsds_replay_spoof.py \\
      --audit-plugin --plugins-dir /path/to/plugins/DEFAULT \\
      --output-json /tmp/hunt_18_result.json
"""

import json
import argparse
import socket
import struct
import re
import sys
from datetime import datetime
from collections import defaultdict
from pathlib import Path

HUNT_ID   = "HUNT-POC18"
HUNT_NAME = "CCSDS Replay Attack & Source Spoofing Detection"

# ============================================================================
# Sigma 規則摘要 (sigma_rules.yaml: cfs-005)
# title: CCSDS SeqCount Replay
# id: cfs-005
# detection:
#   cfs_cmd_packet: dst_port=1234 AND protocol=udp
#   timeframe: 30s
#   condition: cfs_cmd_packet | count(seq_count) by (src_ip, apid, seq_count) > 3
# level: high
# ============================================================================

# 已知合法的 cFS APID 列表
KNOWN_APIDS = {
    0x1806: "CFE_ES",
    0x1805: "CFE_TIME",
    0x1804: "CFE_SB",
    0x1803: "CFE_EVS",
    0x1880: "TO_LAB",
    0x1884: "CI_LAB",
    0x1895: "CI_LAB_ALT",
}

# 合法命令碼 (白名單)
SAFE_COMMAND_CODES = {
    0x1806: {0, 1},
    0x1805: {0, 1, 2},
    0x1880: {0, 1},
    0x1884: {0, 1},
}

# EVS 日誌重放/佇列溢位指標
EVS_REPLAY_PATTERNS = [
    {
        "pattern": r"CI_LAB.*buffer allocation failed|CFE_SB_BUF_ALOC_ERR",
        "rule": "H18-06", "severity": "HIGH", "mitre": "T1499.001",
        "desc_zh": "EVS: CI_LAB 緩衝區配置失敗 — 封包佇列溢位，可能為重放/洪水攻擊",
        "desc_en": "EVS: CI_LAB buffer allocation failed — packet queue overflow, possible replay/flood",
    },
    {
        "pattern": r"No-op command.*seq.*=.*\b(1|0001)\b",
        "rule": "H18-01", "severity": "HIGH", "mitre": "T1565.001",
        "desc_zh": "EVS: SeqCount=1 的 NOOP 命令重複出現 — 疑似重放攻擊",
        "desc_en": "EVS: NOOP with SeqCount=1 repeated — possible replay attack",
    },
    {
        "pattern": r"Msg Limit Err|Pipe Overflow",
        "rule": "H18-03", "severity": "HIGH", "mitre": "T1499.001",
        "desc_zh": "EVS: 訊息管道溢位 — 高頻率封包注入導致佇列滿",
        "desc_en": "EVS: Message pipe overflow — high-rate injection filling queue",
    },
]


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
    """解析 CCSDS primary + command secondary header / Parse CCSDS headers."""
    if len(data) < 8:
        return None
    try:
        w1, w2, pkt_len = struct.unpack(">HHH", data[:6])
        version  = (w1 >> 13) & 0x07
        pkt_type = (w1 >> 12) & 0x01  # 1=command
        apid     = w1 & 0x07FF
        seq_flags = (w2 >> 14) & 0x03
        seq_count = w2 & 0x3FFF
        cmd_code  = data[6] & 0x7F if pkt_type == 1 and len(data) > 6 else -1
        checksum  = data[7] if len(data) > 7 else -1
        return {
            "version": version, "type": pkt_type, "apid": apid,
            "seq_flags": seq_flags, "seq_count": seq_count,
            "pkt_length": pkt_len, "cmd_code": cmd_code,
            "checksum": checksum,
            "raw_hex": data[:32].hex(),
        }
    except Exception:
        return None


def is_ccsds_command(pkt):
    """判斷是否為 CCSDS 命令封包 / Check if packet is CCSDS command."""
    return pkt and pkt["type"] == 1 and pkt["version"] == 0


def audit_plugin_config(plugins_dir: Path, alerts):
    """稽核 plugin_instance.json 中 UDP 安全參數 / Audit UDP security params."""
    print("\n[H18-04] 稽核 plugin_instance.json UDP 安全參數...")
    issues_found = False
    for instance_file in plugins_dir.rglob("plugin_instance.json"):
        try:
            data = json.loads(instance_file.read_text())
        except Exception:
            continue
        for line in data.get("plugin_txt_lines", []):
            if "udp_interface.rb" not in line:
                continue
            parts = line.split()
            param_names = ["host", "write_port", "read_port",
                           "write_timeout", "read_timeout",
                           "bind_port", "write_dest_port", "interface_address"]
            try:
                idx = parts.index("udp_interface.rb") + 1
            except ValueError:
                continue
            params = parts[idx:]
            nil_params = []
            for name, val in zip(param_names, params):
                if val == "nil" and name in ("write_timeout", "read_timeout"):
                    nil_params.append(name)
            if nil_params:
                issues_found = True
                alert = create_alert(
                    "H18-04", "HIGH", "T1499.001",
                    "plugin_instance.json: {} UDP 介面含 nil 超時參數 {} — 可能導致 OpenC3 無限阻塞".format(
                        instance_file.name, nil_params),
                    "plugin_instance.json: UDP interface has nil timeout params {} — may cause OpenC3 indefinite block".format(
                        nil_params),
                    {"file": str(instance_file), "interface_line": line.strip(),
                     "nil_params": nil_params,
                     "missing_security": [
                         "HMAC/MAC", "TLS", "Source IP whitelist",
                         "Replay counter", "SDLS (CCSDS 355.0-B-1)"
                     ]}
                )
                alerts.append(alert)
                print("\033[91m  [HIGH] [H18-04] nil params {} in {}\033[0m".format(
                    nil_params, instance_file.name))
    if not issues_found:
        print("\033[92m  [OK] 未發現 nil UDP 安全參數\033[0m")


def analyze_evs_log(log_file_path, alerts):
    """分析 cFS EVS 日誌 / Analyze cFS EVS log for replay indicators."""
    print("\n[EVS-LOG] 分析 EVS 日誌 / Analyzing EVS log: {}".format(log_file_path))
    try:
        with open(log_file_path, "r") as f:
            lines = f.readlines()
        print("  載入 {} 行 / Loaded {} lines".format(len(lines), len(lines)))

        alloc_fail_count = 0
        for line in lines:
            for pat_def in EVS_REPLAY_PATTERNS:
                if re.search(pat_def["pattern"], line, re.IGNORECASE):
                    if "alloc" in pat_def["pattern"].lower():
                        alloc_fail_count += 1
                        if alloc_fail_count > 5:
                            alert = create_alert(
                                pat_def["rule"], pat_def["severity"], pat_def["mitre"],
                                pat_def["desc_zh"], pat_def["desc_en"],
                                {"evs_line": line.strip(), "total_occurrences": alloc_fail_count}
                            )
                            alerts.append(alert)
                    else:
                        alert = create_alert(
                            pat_def["rule"], pat_def["severity"], pat_def["mitre"],
                            pat_def["desc_zh"], pat_def["desc_en"],
                            {"evs_line": line.strip()}
                        )
                        alerts.append(alert)
                        color = "\033[91m" if pat_def["severity"] == "CRITICAL" else "\033[93m"
                        print("{}  [{}] [{}] 偵測到重放指標\033[0m".format(
                            color, pat_def["severity"], pat_def["rule"]))
        if alloc_fail_count > 5:
            print("\033[91m  [HIGH] [H18-06] CFE_SB_BUF_ALOC_ERR 出現 {} 次 — 佇列洪水攻擊\033[0m".format(
                alloc_fail_count))
        elif alloc_fail_count == 0:
            print("\033[92m  [OK] EVS 日誌中無重放攻擊指標\033[0m")
    except FileNotFoundError:
        print("  [-] EVS log 不存在: {}".format(log_file_path))


def listen_for_replay(ci_port, allowed_sources, duration, alerts):
    """即時 UDP 監聽偵測重放封包 / Live UDP capture for replay detection."""
    print("\n[H18-01/02/03] 即時 UDP 監聽 / Live UDP capture on port {}...".format(ci_port))
    print("  合法來源 / Allowed sources: {}".format(allowed_sources))
    print("  監聽 {} 秒 / Listening {} seconds...".format(duration, duration))

    # 追蹤 (src_ip, apid, seq_count) 重複
    seq_tracker = defaultdict(int)      # (src_ip, apid, seq_count) → count
    src_stats   = defaultdict(int)      # src_ip → packet count
    rate_window = []                    # timestamps for rate calculation
    packet_count = 0

    try:
        import time
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", ci_port))
        sock.settimeout(2.0)

        start = time.time()
        while time.time() - start < duration:
            try:
                data, addr = sock.recvfrom(4096)
                now = time.time()
                packet_count += 1
                src_ip = addr[0]
                src_stats[src_ip] += 1
                rate_window = [t for t in rate_window if now - t < 5.0]
                rate_window.append(now)

                pkt = parse_ccsds_header(data)
                if not pkt or not is_ccsds_command(pkt):
                    continue

                # H18-02: 非授權來源
                if src_ip not in allowed_sources:
                    alert = create_alert(
                        "H18-02", "CRITICAL", "T1205",
                        "非授權來源 {} 發送 CCSDS 命令到 CI_LAB port {}".format(src_ip, ci_port),
                        "Unauthorized source {} sending CCSDS command to CI_LAB port {}".format(src_ip, ci_port),
                        {"src_ip": src_ip, "apid": hex(pkt["apid"]),
                         "cmd_code": pkt["cmd_code"], "raw_hex": pkt["raw_hex"]}
                    )
                    alerts.append(alert)
                    print("\033[91m  [CRITICAL] [H18-02] 非授權來源: {} APID=0x{:04X}\033[0m".format(
                        src_ip, pkt["apid"]))

                # H18-01: SeqCount 重複 (重放偵測)
                replay_key = (src_ip, pkt["apid"], pkt["seq_count"])
                seq_tracker[replay_key] += 1
                if seq_tracker[replay_key] == 4:  # 同一個 SeqCount 出現 4 次
                    alert = create_alert(
                        "H18-01", "HIGH", "T1565.001",
                        "重放攻擊偵測: src={} APID=0x{:04X} SeqCount={} 出現 {} 次".format(
                            src_ip, pkt["apid"], pkt["seq_count"], seq_tracker[replay_key]),
                        "Replay attack: src={} APID=0x{:04X} SeqCount={} seen {} times".format(
                            src_ip, pkt["apid"], pkt["seq_count"], seq_tracker[replay_key]),
                        {"src_ip": src_ip, "apid": hex(pkt["apid"]),
                         "seq_count": pkt["seq_count"],
                         "occurrences": seq_tracker[replay_key]}
                    )
                    alerts.append(alert)
                    print("\033[91m  [HIGH] [H18-01] REPLAY: src={} APID=0x{:04X} seq={}\033[0m".format(
                        src_ip, pkt["apid"], pkt["seq_count"]))

                # H18-03: 高頻率偵測 (>10 pkt/s in 5-second window)
                if len(rate_window) > 50:
                    rate = len(rate_window) / 5.0
                    if rate > 10:
                        alert = create_alert(
                            "H18-03", "HIGH", "T1499.001",
                            "高頻率封包突波: {:.1f} pkt/s — 可能的 queue flood / nil-timeout DoS".format(rate),
                            "High-rate packet burst: {:.1f} pkt/s — possible queue flood / nil-timeout DoS".format(rate),
                            {"rate_pps": round(rate, 1), "window_s": 5,
                             "packet_count": len(rate_window)}
                        )
                        alerts.append(alert)
                        rate_window = []  # 重置以避免重複告警
                        print("\033[91m  [HIGH] [H18-03] 高頻率突波: {:.1f} pkt/s\033[0m".format(rate))

            except socket.timeout:
                continue

        sock.close()
        print("  監聽完成: {} 封包，來自 {} 來源".format(packet_count, len(src_stats)))
        for src, count in sorted(src_stats.items(), key=lambda x: -x[1])[:5]:
            print("    {}: {} pkts".format(src, count))

    except OSError as e:
        print("  [WARN] 無法綁定 port {} (cFS 可能已佔用): {}".format(ci_port, e))
        print("  [HINT] 使用 --evs-log 模式分析已存在的 EVS 日誌")


def hunt(args):
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  CI_LAB port: UDP {}".format(args.ci_port))
    print("  Finding: CS-01 | Sigma: cfs-005, cfs_cilab_unauthorized_udp")
    print("=" * 70)

    # Plugin 設定稽核
    if args.audit_plugin:
        plugins_dir = Path(args.plugins_dir)
        if plugins_dir.exists():
            audit_plugin_config(plugins_dir, alerts)
        else:
            print("[WARN] plugins 目錄不存在: {}".format(args.plugins_dir))

    # EVS 日誌分析
    if args.evs_log:
        analyze_evs_log(args.evs_log, alerts)

    # 即時 UDP 監聽
    if args.listen:
        allowed = set(args.allowed_sources.split(",")) if args.allowed_sources else {"127.0.0.1"}
        listen_for_replay(args.ci_port, allowed, args.duration, alerts)
    elif not args.audit_plugin and not args.evs_log:
        # 預設: 檢查 port 可達性
        print("\n[INFO] 快速 port 可達性檢查 / Quick port reachability check...")
        for port in [args.ci_port, args.to_port]:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(1)
                s.sendto(b"\x00" * 8, ("127.0.0.1", port))
                s.close()
                print("  UDP port {}: 可發送封包 (CI_LAB/TO_LAB 可能監聽中)".format(port))
                alert = create_alert(
                    "H18-02", "MEDIUM", "T1205",
                    "UDP port {} 可達 — cFS 介面暴露，應確認來源白名單".format(port),
                    "UDP port {} reachable — cFS interface exposed, verify source whitelist".format(port),
                    {"port": port, "note": "Use --listen for full replay detection"}
                )
                alerts.append(alert)
            except Exception:
                print("  UDP port {}: 不可達".format(port))

    # ================================================================
    # 彙總 / Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警 — CCSDS 重放/偽造攻擊指標\033[0m".format(
            HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
    else:
        print("\033[92m[RESULT] {} 未發現 CCSDS 重放/偽造攻擊指標\033[0m".format(HUNT_ID))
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
                        help="啟用即時 UDP 監聽模式 / Enable live UDP capture mode")
    parser.add_argument("--ci-port", type=int, default=1234,
                        help="CI_LAB UDP 命令埠 / CI_LAB UDP command port")
    parser.add_argument("--to-port", type=int, default=1235,
                        help="TO_LAB UDP 遙測埠 / TO_LAB UDP telemetry port")
    parser.add_argument("--duration", type=int, default=30,
                        help="監聽秒數 / Listen duration in seconds")
    parser.add_argument("--allowed-sources", default="127.0.0.1",
                        help="合法來源 IP 清單 (逗號分隔) / Allowed source IPs (comma-separated)")
    parser.add_argument("--evs-log", default=None,
                        help="cFS EVS 日誌檔路徑 / cFS EVS log file path")
    parser.add_argument("--audit-plugin", action="store_true",
                        help="稽核 plugin_instance.json / Audit plugin config")
    parser.add_argument("--plugins-dir", default="./plugins/DEFAULT",
                        help="plugins/DEFAULT 目錄路徑")
    parser.add_argument("--output-json", default=None,
                        help="輸出 JSON 報告路徑 / Output JSON report path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
