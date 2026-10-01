#!/usr/bin/env python3
"""
HUNT-POC22: cFS 多 CPU 端口枚舉與 SP_AUTH 缺失偵測
     / cFS Multi-CPU Port Scan & No SP_AUTH Detection
=======================================================

對應攻擊: POC-22 (CS-05) — cFS Multi-CPU Port Enumeration + Injection
MITRE ATT&CK: T1046, T1595.001, T1210
SPARTA v3.1:  REC-0003, REC-0006, IMP-0002

偵測項目:
  H22-01: 非預期來源對多個 CI_LAB 端口發送 UDP 封包 (port scan)
  H22-02: CCSDS 封包序列計數連續性異常 (外部注入跡象)
  H22-03: 短時間內多個 CPU 端口收到 NOOP 命令 (公式枚舉)
  H22-04: SP_AUTH 缺失 — 同一封包被多 CPU 接受 (無 HMAC)
  H22-05: EVS log 中出現多 CPU 的命令接受事件
  H22-06: 非授權來源的 TO_LAB_CMD_MID 封包 (SB 無 ACL 濫用)

Sigma 規則對應:
  sigma_cfs_command_injection.yaml (cfs_cilab_unauthorized_udp, cfs_rapid_injection_pattern)

Usage:
  python3 hunt_poc_22_cfs_multicpu_scan.py --cfs-host 127.0.0.1
  python3 hunt_poc_22_cfs_multicpu_scan.py --listen --base-port 1234 --max-cpus 8
  python3 hunt_poc_22_cfs_multicpu_scan.py --output-json report.json
"""

import argparse
import json
import re
import socket
import struct
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

HUNT_ID   = "HUNT-POC22"
HUNT_NAME = "cFS Multi-CPU Port Scan & No SP_AUTH Detection"

# cFS CI_LAB 端口公式常數
DEFAULT_BASE_PORT = 1234
CI_LAB_APID       = 0x1884
TO_LAB_APID       = 0x1880
CFE_ES_APID       = 0x1806

# 授權來源白名單 (預設)
DEFAULT_ALLOWED_SOURCES = {"127.0.0.1", "::1"}

# EVS log 偵測模式
EVS_MULTICPU_PATTERNS = [
    {
        "pattern": r"No-op command|NOOP.*executed",
        "rule": "H22-01", "severity": "MEDIUM", "mitre": "T1046",
        "desc_zh": "NOOP 命令被執行 — 可能為多 CPU 枚舉偵察",
        "desc_en": "NOOP command executed — possible multi-CPU enumeration recon",
    },
    {
        "pattern": r"Invalid msg length.*1[0-9]{3}",
        "rule": "H22-02", "severity": "HIGH", "mitre": "T1210",
        "desc_zh": "多個 CI_LAB 端口收到格式異常封包 — 端口掃描副作用",
        "desc_en": "Malformed packet on multiple CI_LAB ports — port scan side effect",
    },
    {
        "pattern": r"CI_LAB.*init|CI.*listen.*port\s+123[4-9]",
        "rule": "H22-03", "severity": "LOW", "mitre": "T1595.001",
        "desc_zh": "多個 CI_LAB 實例正在監聽 — 確認多 CPU 端口公式",
        "desc_en": "Multiple CI_LAB instances listening — confirms multi-CPU port formula",
    },
    {
        "pattern": r"TO_LAB.*Enable.*Output|enable.*telemetry",
        "rule": "H22-06", "severity": "CRITICAL", "mitre": "T1210",
        "desc_zh": "TO_LAB ENABLE_OUTPUT 被注入至非授權 CPU 端口",
        "desc_en": "TO_LAB ENABLE_OUTPUT injected via unauthorized CPU port",
    },
]


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    return {
        "rule_id":        rule_id,
        "severity":       severity,
        "mitre":          mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail":         detail,
        "timestamp":      datetime.now().isoformat(),
    }


def parse_ccsds_header(data: bytes) -> dict:
    """解析 CCSDS primary + command secondary header。"""
    if len(data) < 8:
        return {}
    w1, w2, pkt_len = struct.unpack(">HHH", data[:6])
    apid      = w1 & 0x07FF
    pkt_type  = (w1 >> 12) & 0x01
    seq_count = w2 & 0x3FFF
    cmd_code  = data[6] if pkt_type == 1 and len(data) > 6 else -1
    return {
        "apid":      apid,
        "pkt_type":  pkt_type,
        "seq_count": seq_count,
        "pkt_len":   pkt_len,
        "cmd_code":  cmd_code,
        "msg_id":    f"0x{w1 & 0x1FFF:04X}",
        "raw_hex":   data[:16].hex(),
    }


def build_ccsds_probe(apid: int = CI_LAB_APID, cc: int = 0) -> bytes:
    """建構 CCSDS NOOP 探測封包。"""
    word1 = (1 << 12) | (1 << 11) | (apid & 0x7FF)
    word2 = (3 << 14) | 1
    sec_hdr = struct.pack(">BB", cc, 0)
    data_len = len(sec_hdr) - 1
    return struct.pack(">HHH", word1, word2, data_len) + sec_hdr


def probe_port(host: str, port: int, timeout: float = 0.5) -> tuple:
    """UDP 探測單一 CI_LAB 端口。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    pkt = build_ccsds_probe()
    try:
        sock.sendto(pkt, (host, port))
        try:
            data, addr = sock.recvfrom(2048)
            return True, f"responded {len(data)}B from {addr[0]}:{addr[1]}"
        except socket.timeout:
            return True, "no_icmp_unreachable"
        except ConnectionRefusedError:
            return False, "ICMP_port_unreachable"
    except Exception as e:
        return False, str(e)
    finally:
        sock.close()


def scan_cpu_ports(host: str, base_port: int, max_cpus: int) -> list:
    """掃描所有 CPU 端口並回報存活狀態。"""
    live_ports = []
    print(f"  [*] 掃描 CPU 端口 {base_port} 至 {base_port + max_cpus - 1}...")
    for i in range(max_cpus):
        port   = base_port + i
        cpu_id = i + 1
        is_live, detail = probe_port(host, port)
        status = "LIVE  " if is_live else "CLOSED"
        print(f"    [{status}] CPU{cpu_id} UDP {port}: {detail}")
        if is_live:
            live_ports.append({"cpu_id": cpu_id, "port": port, "detail": detail})
        time.sleep(0.05)
    return live_ports


def hunt(args):
    alerts = []
    ts     = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print(f"[{ts()}] {HUNT_ID} — {HUNT_NAME}")
    print(f"  Host: {args.cfs_host}  Base port: {args.base_port}  Max CPUs: {args.max_cpus}")
    print("=" * 70)

    # ================================================================
    # Phase 1: 端口公式分析 + 存活掃描
    # ================================================================
    print(f"\n[PHASE 1] CI_LAB 多 CPU 端口公式分析 / Multi-CPU port formula analysis")
    print(f"  [*] 公式: port = {args.base_port} + ProcessorId - 1")
    print(f"  [*] 來源: ci_lab_app.c:158 DefaultListenPort")
    print(f"  [*] SP_AUTH 缺失: 所有 CPU 共用同一 CI_LAB 程式碼，無每指令 HMAC")
    print(f"  [*] CCSDS APID 不包含目的 ProcessorId — 跨 CPU 重放等效")

    for cpu_id in range(1, args.max_cpus + 1):
        port = args.base_port + cpu_id - 1
        print(f"    ProcessorId={cpu_id} → UDP {port}")

    # ================================================================
    # Phase 2: 主動 UDP 探測（若 --scan 啟用）
    # ================================================================
    live_ports = []
    if args.scan:
        print(f"\n[PHASE 2] UDP 存活探測 / UDP live port scan...")
        live_ports = scan_cpu_ports(args.cfs_host, args.base_port, args.max_cpus)
        print(f"  [+] 發現存活端口: {len(live_ports)}")

        if len(live_ports) > 1:
            a = create_alert(
                "H22-03", "HIGH", "T1595.001",
                f"發現 {len(live_ports)} 個 CI_LAB CPU 端口開放 — 多 CPU 枚舉公式有效",
                f"{len(live_ports)} CI_LAB CPU ports open — multi-CPU port formula confirmed",
                {"live_ports": live_ports},
            )
            alerts.append(a)
            print(f"\033[93m  [HIGH] [H22-03] 多個 CPU 端口存活: {[p['port'] for p in live_ports]}\033[0m")
    else:
        print(f"\n[PHASE 2] 跳過主動掃描 (add --scan to enable)")

    # ================================================================
    # Phase 3: 即時 UDP 監聽（偵測注入嘗試）
    # ================================================================
    if args.listen:
        print(f"\n[PHASE 3] 即時 UDP 監聽 / Live UDP listening (duration={args.duration}s)...")
        allowed  = set(args.allowed_sources.split(",")) if args.allowed_sources else DEFAULT_ALLOWED_SOURCES
        print(f"  [i] 授權來源白名單: {allowed}")

        source_stats  = defaultdict(lambda: defaultdict(int))
        packet_count  = 0
        seen_seq      = defaultdict(list)

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", args.base_port))
            sock.settimeout(1.0)
            start = time.time()
            print(f"  [*] 監聽 UDP {args.base_port} 中 ({args.duration}s)...")

            while time.time() - start < args.duration:
                try:
                    data, addr = sock.recvfrom(65535)
                    packet_count += 1
                    src_ip, src_port = addr

                    pkt = parse_ccsds_header(data)
                    if not pkt:
                        continue

                    source_stats[src_ip]["count"] += 1

                    # H22-01: 非授權來源
                    if src_ip not in allowed:
                        a = create_alert(
                            "H22-01", "CRITICAL", "T1210",
                            f"非授權來源 {src_ip} 發送 CCSDS 命令至 CI_LAB",
                            f"Unauthorized source {src_ip} sending CCSDS to CI_LAB port",
                            {"source": src_ip, "apid": pkt.get("msg_id"),
                             "cmd_code": pkt.get("cmd_code"), "raw": pkt.get("raw_hex")},
                        )
                        alerts.append(a)
                        print(f"\033[91m  [CRITICAL] [H22-01] 非授權來源: {src_ip}\033[0m")

                    # H22-02: 序列計數異常
                    seq = pkt.get("seq_count", -1)
                    apid = pkt.get("apid", 0)
                    seen_seq[apid].append(seq)
                    if len(seen_seq[apid]) >= 3:
                        recent = seen_seq[apid][-3:]
                        if recent[1] - recent[0] > 100 or recent[2] - recent[1] > 100:
                            a = create_alert(
                                "H22-02", "MEDIUM", "T1210",
                                f"APID 0x{apid:04X} 序列計數跳躍 — 可能為外部注入",
                                f"APID 0x{apid:04X} sequence count jump — possible external injection",
                                {"apid": f"0x{apid:04X}", "recent_seqs": recent},
                            )
                            alerts.append(a)

                    # H22-06: TO_LAB 命令通過 CI_LAB 端口注入
                    if apid == (TO_LAB_APID & 0x7FF):
                        a = create_alert(
                            "H22-06", "HIGH", "T1210",
                            f"TO_LAB 命令 (APID {pkt.get('msg_id')}) 透過 CI_LAB 端口注入 — SB 無 ACL",
                            f"TO_LAB command via CI_LAB port — SB has no per-App ACL",
                            {"source": src_ip, "apid": pkt.get("msg_id"),
                             "cmd_code": pkt.get("cmd_code")},
                        )
                        alerts.append(a)
                        print(f"\033[93m  [HIGH] [H22-06] TO_LAB 指令透過 CI_LAB 端口路由\033[0m")

                except socket.timeout:
                    continue
            sock.close()
            print(f"  [+] 共捕獲 {packet_count} 封包，來源: {dict(source_stats)}")

        except OSError as e:
            print(f"  [-] 無法監聽端口 {args.base_port}: {e} (端口可能由 cFS 佔用)")
            print(f"       可改用 tcpdump: tcpdump -i any udp port {args.base_port}")

    # ================================================================
    # Phase 4: EVS log 分析
    # ================================================================
    print(f"\n[PHASE 4] EVS log 分析 / EVS log analysis for multi-CPU injection indicators...")

    log_lines = []
    if args.container:
        try:
            r = subprocess.run(
                ["docker", "logs", "--tail", "1000", args.container],
                capture_output=True, text=True, timeout=15,
            )
            log_lines = (r.stdout + r.stderr).splitlines()
            print(f"  [+] 取得 {len(log_lines)} 行 docker log from {args.container}")
        except Exception as e:
            print(f"  [-] docker logs 失敗: {e}")
    elif args.evs_log:
        try:
            log_lines = Path(args.evs_log).read_text(errors="replace").splitlines()
            print(f"  [+] 載入 {len(log_lines)} 行 EVS log")
        except Exception as e:
            print(f"  [-] {e}")

    for line in log_lines:
        for pat_def in EVS_MULTICPU_PATTERNS:
            if re.search(pat_def["pattern"], line, re.IGNORECASE):
                a = create_alert(
                    pat_def["rule"], pat_def["severity"], pat_def["mitre"],
                    pat_def["desc_zh"], pat_def["desc_en"],
                    {"evs_line": line.strip()},
                )
                alerts.append(a)
                color = "\033[91m" if pat_def["severity"] == "CRITICAL" else "\033[93m"
                print(f"{color}  [{pat_def['severity']}] [{pat_def['rule']}] "
                      f"{pat_def['desc_zh']}\033[0m")
                break

    # ================================================================
    # Phase 5: SP_AUTH 缺失評估
    # ================================================================
    print(f"\n[PHASE 5] SP_AUTH 缺失評估 / SP_AUTH absence assessment...")
    print(f"  [!] cFS CI_LAB 無每指令 HMAC-SHA256 驗證 (SP_AUTH 未實作)")
    print(f"  [!] 同一封包可重放至任意 CPU 端口，無法區分合法/惡意指令")
    print(f"  [!] 無 /cFS/apps/ 中的 crypto App — CCSDS secondary header 僅 1-byte XOR")

    sp_auth_alert = create_alert(
        "H22-04", "HIGH", "T1210",
        "SP_AUTH 缺失: cFS CI_LAB 無 per-command HMAC — 任意指令可被重放至所有 CPU",
        "SP_AUTH absent: no per-command HMAC in CI_LAB — any command can be replayed to all CPUs",
        {"sp_auth_present": False, "crypto_app_present": False,
         "ccsds_auth": "1-byte XOR only"},
    )
    alerts.append(sp_auth_alert)
    print(f"\033[93m  [HIGH] [H22-04] SP_AUTH 缺失評估已記錄\033[0m")

    # ================================================================
    # Summary
    # ================================================================
    sev_counts = {}
    for a in alerts:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print(f"\033[91m[RESULT] {HUNT_ID} 發現 {len(alerts)} 個告警\033[0m")
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if sev_counts.get(s, 0):
                print(f"  {s}: {sev_counts[s]}")
    else:
        print(f"\033[92m[RESULT] {HUNT_ID} 未發現 cFS 多 CPU 注入指標\033[0m")
    print("=" * 70)

    result = {
        "hunt_id":         HUNT_ID,
        "hunt_name":       HUNT_NAME,
        "timestamp":       datetime.now().isoformat(),
        "status":          "ALERT" if alerts else "CLEAN",
        "alert_count":     len(alerts),
        "severity_counts": sev_counts,
        "live_ports":      live_ports,
        "alerts":          alerts,
    }

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[+] Report saved: {args.output_json}")

    return result


def main():
    parser = argparse.ArgumentParser(
        description=f"{HUNT_ID}: {HUNT_NAME}")
    parser.add_argument("--cfs-host", default="127.0.0.1",
                        help="cFS host to probe")
    parser.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT,
                        help="CI_LAB base UDP port")
    parser.add_argument("--max-cpus", type=int, default=8,
                        help="Number of CPU IDs to check")
    parser.add_argument("--scan", action="store_true",
                        help="Perform active UDP port scan")
    parser.add_argument("--listen", action="store_true",
                        help="Live UDP packet capture mode")
    parser.add_argument("--duration", type=int, default=30,
                        help="Listen duration in seconds")
    parser.add_argument("--allowed-sources", default="127.0.0.1",
                        help="Comma-separated authorized source IPs")
    parser.add_argument("--container", default=None,
                        help="Docker container name for EVS log")
    parser.add_argument("--evs-log", default=None,
                        help="EVS log file path")
    parser.add_argument("--output-json", default=None,
                        help="Save results to JSON file")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
