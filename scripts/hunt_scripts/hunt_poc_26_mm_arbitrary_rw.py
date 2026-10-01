#!/usr/bin/env python3
"""
HUNT-POC26: cFS MM Memory Manager 任意讀寫偵測
================================================
對應攻擊: POC-26 (CS-08) — cFS MM Arbitrary Peek/Poke via CCSDS
MITRE ATT&CK: T1059, T1027, T1565.001, T1003
Sigma Rules: CFS-MM-001, CFS-MM-002, CFS-MM-003, CFS-MM-004, CFS-MM-005

偵測項目:
  H26-01: MM App 部署確認 (MM_CMD_MID EVS 回應)
  H26-02: MM PEEK 操作偵測 (MM_PEEK_INF_EID 大量出現 = 掃描)
  H26-03: MM POKE 操作偵測 (MM_POKE_INF_EID = 任意寫入)
  H26-04: MM DUMP_IN_EVENT Covert Channel (T-055 隱蔽外洩)
  H26-05: MM LOAD_MEM_FROM_FILE 偵測 (shellcode 投遞高危)
  H26-06: MM LOOKUP_SYM 符號偵察 (MM_SYM_LOOKUP_INF_EID)
  H26-07: CCSDS APID 0x088 異常流量 (pcap 過濾)
  H26-08: /cf/ 可疑 .bin/.so 檔案存在
  H26-09: EVS filter 竄改後 MM IoC 消失 (POC-25 bypass 偵測)
  H26-10: MM SYMTBL_TO_FILE 符號表整體外洩
"""

import argparse
import json
import re
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime

HUNT_ID   = "HUNT-POC26"
HUNT_NAME = "cFS MM Memory Manager Arbitrary R/W Detection"

# ── CCSDS constants ────────────────────────────────────────────────────────────
MM_CMD_MID_DEFAULT = 0x1888
MM_CMD_MID_ALT     = 0x188C
CI_LAB_PORT        = 1234

# MM Command Codes
MM_NOOP_CC              = 0
MM_PEEK_CC              = 2
MM_POKE_CC              = 3
MM_LOAD_MEM_FROM_FILE_CC= 5
MM_DUMP_IN_EVENT_CC     = 7
MM_LOOKUP_SYM_CC        = 9
MM_SYMTBL_TO_FILE_CC    = 10

# Suspicious EVS event strings from MM operations
MM_EVS_SIGNATURES = [
    "MM Peek",        # MM_PEEK_INF_EID
    "MM Poke",        # MM_POKE_INF_EID
    "MM Dump",        # MM_DUMP_EVENT_INF_EID
    "MM Load",        # MM_LOAD_FILE_INF_EID
    "MM Sym",         # MM_SYM_LOOKUP_INF_EID
    "MM_APP",
    "Memory Manager",
    "mm_app",
    "MM_Init",
    "MM_PEEK_INF",
    "MM_POKE_INF",
]

# Suspicious file patterns in /cf/ filesystem
SUSPICIOUS_CF_PATTERNS = [
    "*.bin",
    "*.so",
    "implant*",
    "shellcode*",
    "backdoor*",
    "poc*",
    "mm_load*",
    "payload*",
]

# ── Color codes ─────────────────────────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    color = RED if severity in ("CRITICAL", "HIGH") else YELLOW
    print(f"  {color}[{severity}]{RESET} [{rule_id}] {desc_zh}")
    print(f"           {desc_en}")
    if detail:
        print(f"           {CYAN}Detail:{RESET} {str(detail)[:120]}")
    return {
        "rule_id":         rule_id,
        "severity":        severity,
        "mitre":           mitre,
        "description_zh":  desc_zh,
        "description_en":  desc_en,
        "detail":          detail,
        "timestamp":       datetime.now().isoformat(),
    }


# ── CCSDS packet builder (minimal — for live probing) ──────────────────────────
_seq = 0xC000

def _next_seq():
    global _seq
    v = _seq
    _seq = (_seq & 0xC000) | ((_seq + 1) & 0x3FFF)
    return v

def build_ccsds_noop(mid: int) -> bytes:
    """Build a CCSDS NOOP command (8 bytes total)."""
    seq = _next_seq()
    pkt_data_len = 1   # secondary header(2) - 1
    ph = struct.pack(">BBBBBB",
        (mid >> 8) & 0xFF, mid & 0xFF,
        (seq >> 8) & 0xFF, seq & 0xFF,
        0, pkt_data_len)
    sh = bytearray([MM_NOOP_CC, 0x00])
    ck = 0xFF
    for b in ph + bytes(sh):
        ck ^= b
    sh[1] = ck ^ sh[1] ^ 0xFF  # fix placeholder
    # Proper checksum: XOR of all bytes in secondary header starting at 0xFF
    data = bytes([MM_NOOP_CC, 0x00])
    ck2 = 0xFF
    for b in data:
        ck2 ^= b
    data = bytes([data[0], ck2])
    return ph + data


def send_udp(host: str, port: int, pkt: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(pkt, (host, port))


# ── Docker / container helpers ─────────────────────────────────────────────────

def docker_exec(container: str, cmd: str, timeout: int = 10) -> tuple[bool, str]:
    """Run a command inside the cFS Docker container."""
    try:
        r = subprocess.run(
            ["docker", "exec", container, "sh", "-c", cmd],
            capture_output=True, text=True, timeout=timeout,
        )
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    except Exception as e:
        return False, str(e)


def get_docker_log_lines(container: str, tail: int = 500) -> list[str]:
    """Return recent docker log lines as EVS proxy."""
    try:
        r = subprocess.run(
            ["docker", "logs", "--tail", str(tail), container],
            capture_output=True, text=True, timeout=15,
        )
        return (r.stdout + r.stderr).splitlines()
    except Exception:
        return []


def get_evs_log(container: str) -> str:
    """Read cFE EVS log from container RAM disk or docker logs."""
    ok, out = docker_exec(
        container,
        "strings /ram/cfe_evs.log 2>/dev/null || strings /cf/cfe_evs.log 2>/dev/null"
    )
    if ok and out.strip():
        return out
    lines = get_docker_log_lines(container, tail=1000)
    return "\n".join(lines)


# ── Hunt check functions ───────────────────────────────────────────────────────

def check_h26_01_mm_deployment(args, alerts: list) -> dict:
    """
    H26-01: MM App 部署確認
    Sigma rule: CFS-MM-001
    Send MM NOOP; check if EVS shows MM registration or response.
    """
    print(f"\n{BOLD}[H26-01]{RESET} MM App 部署確認 / MM Deployment Check")

    result = {"mm_deployed": False, "active_mid": None, "evs_evidence": []}

    evs_before = get_docker_log_lines(args.cfs_container, tail=200)

    for mid in [args.mm_mid, MM_CMD_MID_ALT]:
        pkt = build_ccsds_noop(mid)
        try:
            send_udp(args.cfs_host, args.ci_port, pkt)
        except Exception:
            pass
        time.sleep(0.5)

    evs_after = get_docker_log_lines(args.cfs_container, tail=200)
    new_lines  = [l for l in evs_after if l not in set(evs_before)]
    evs_log    = get_evs_log(args.cfs_container)

    mm_evidence = [l for l in evs_log.splitlines()
                   if any(s in l for s in MM_EVS_SIGNATURES)]
    result["evs_evidence"] = mm_evidence[:10]

    if mm_evidence:
        result["mm_deployed"] = True
        result["active_mid"]  = hex(args.mm_mid)
        alerts.append(create_alert(
            "H26-01", "HIGH", "T1059",
            "MM App 已確認部署 — 任意 RAM 讀寫面已開放",
            "MM App detected — arbitrary RAM read/write surface is exposed",
            f"EVS evidence: {mm_evidence[0][:80]}"
        ))
    else:
        print(f"  {GREEN}[OK]{RESET} MM App 未偵測到（Draco 預設 bundle 未含 MM）")
        print(f"       MM not detected in EVS (expected for Draco default bundle)")

    return result


def check_h26_02_peek_pattern(args, alerts: list) -> dict:
    """
    H26-02: MM PEEK 操作偵測
    Sigma rule: CFS-MM-002
    Look for MM_PEEK_INF_EID events; high frequency = memory scanning (T-009 / T-050).
    """
    print(f"\n{BOLD}[H26-02]{RESET} MM PEEK 操作偵測 / MM PEEK Pattern Detection")

    evs_log = get_evs_log(args.cfs_container)
    peek_lines = [l for l in evs_log.splitlines()
                  if any(s in l for s in ["MM Peek", "MM_PEEK_INF", "PEEK_INF"])]

    result = {"peek_count": len(peek_lines), "lines": peek_lines[:5]}

    if len(peek_lines) >= args.peek_threshold:
        alerts.append(create_alert(
            "H26-02", "HIGH", "T1003",
            f"MM PEEK 大量觸發 ({len(peek_lines)} 次) — 疑似記憶體掃描 T-009/T-050",
            f"High-frequency MM PEEK ({len(peek_lines)} events) — memory scanning pattern",
            peek_lines[:3]
        ))
    elif len(peek_lines) > 0:
        alerts.append(create_alert(
            "H26-02", "MEDIUM", "T1003",
            f"MM PEEK 操作偵測到 ({len(peek_lines)} 次)",
            f"MM PEEK operations detected ({len(peek_lines)} events)",
            peek_lines[:2]
        ))
    else:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 MM PEEK 事件 / No MM PEEK events")

    return result


def check_h26_03_poke_pattern(args, alerts: list) -> dict:
    """
    H26-03: MM POKE 操作偵測
    Sigma rule: CFS-MM-003
    Any MM POKE is highly suspicious — arbitrary write to RAM.
    """
    print(f"\n{BOLD}[H26-03]{RESET} MM POKE 操作偵測 / MM POKE Detection")

    evs_log  = get_evs_log(args.cfs_container)
    poke_lines = [l for l in evs_log.splitlines()
                  if any(s in l for s in ["MM Poke", "MM_POKE_INF", "POKE_INF"])]

    result = {"poke_count": len(poke_lines), "lines": poke_lines[:5]}

    if poke_lines:
        alerts.append(create_alert(
            "H26-03", "CRITICAL", "T1565.001",
            f"MM POKE 操作偵測 ({len(poke_lines)} 次) — 任意 RAM 寫入高危告警",
            f"MM POKE detected ({len(poke_lines)} events) — arbitrary RAM write is critical",
            poke_lines[:3]
        ))
    else:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 MM POKE 事件 / No MM POKE events")

    return result


def check_h26_04_dump_in_event(args, alerts: list) -> dict:
    """
    H26-04: MM DUMP_IN_EVENT Covert Channel
    Sigma rule: CFS-MM-004
    T-055: RAM data exfiltrated embedded in EVS event text.
    """
    print(f"\n{BOLD}[H26-04]{RESET} MM DUMP_IN_EVENT Covert Channel 偵測")

    evs_log   = get_evs_log(args.cfs_container)
    dump_lines = [l for l in evs_log.splitlines()
                  if any(s in l for s in ["MM Dump", "DUMP_IN_EVENT", "Dump in Event",
                                           "MM_DUMP_EVENT"])]

    result = {"dump_count": len(dump_lines), "lines": dump_lines[:5]}

    if dump_lines:
        alerts.append(create_alert(
            "H26-04", "HIGH", "T1027",
            f"MM DUMP_IN_EVENT 偵測 ({len(dump_lines)} 次) — RAM 資料隱藏在 EVS event 中外洩",
            f"MM DUMP_IN_EVENT detected ({len(dump_lines)}) — RAM data covertly embedded in EVS",
            dump_lines[:3]
        ))
    else:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 DUMP_IN_EVENT / No DUMP_IN_EVENT covert channel")

    return result


def check_h26_05_load_from_file(args, alerts: list) -> dict:
    """
    H26-05: MM LOAD_MEM_FROM_FILE 偵測
    Sigma rule: CFS-MM-005
    T-011/T-012: Shellcode delivery chain — highest risk MM command.
    """
    print(f"\n{BOLD}[H26-05]{RESET} MM LOAD_FROM_FILE Shellcode 投遞偵測")

    evs_log    = get_evs_log(args.cfs_container)
    load_lines = [l for l in evs_log.splitlines()
                  if any(s in l for s in ["MM Load", "LOAD_MEM", "MM_LOAD_FILE",
                                           "Load_From_File", "LoadFromFile"])]

    # Also check if suspicious .bin files exist in /cf/
    ok, ls_out = docker_exec(args.cfs_container,
                             "find /cf -name '*.bin' -o -name 'implant*' -o -name 'shellcode*' 2>/dev/null")
    suspicious_files = [l for l in ls_out.splitlines() if l.strip()] if ok else []

    # Check actual cFS /cf/ mount via docker
    ok2, cf_ls = docker_exec(args.cfs_container,
                              "ls -la /cFS/build/exe/cpu1/cf/ 2>/dev/null || ls -la /cf/ 2>/dev/null")

    result = {
        "load_event_count": len(load_lines),
        "suspicious_cf_files": suspicious_files,
        "cf_directory": cf_ls[:500] if ok2 else "N/A",
    }

    if load_lines:
        alerts.append(create_alert(
            "H26-05", "CRITICAL", "T1059",
            f"MM LOAD_MEM_FROM_FILE 偵測 ({len(load_lines)} 次) — Shellcode 投遞鏈極高危",
            f"MM LOAD_MEM_FROM_FILE detected ({len(load_lines)}) — shellcode delivery chain",
            load_lines[:3]
        ))
    if suspicious_files:
        alerts.append(create_alert(
            "H26-05", "HIGH", "T1105",
            f"/cf/ 目錄發現可疑檔案 ({len(suspicious_files)} 個)",
            f"Suspicious files found in /cf/ — possible implant staging",
            suspicious_files[:5]
        ))

    if not load_lines and not suspicious_files:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 LOAD_FROM_FILE / 無可疑 /cf/ 檔案")

    return result


def check_h26_06_lookup_sym(args, alerts: list) -> dict:
    """
    H26-06: MM LOOKUP_SYM 符號偵察
    Symbol table reconnaissance — attacker mapping cFS memory layout.
    """
    print(f"\n{BOLD}[H26-06]{RESET} MM LOOKUP_SYM 符號偵察偵測")

    evs_log  = get_evs_log(args.cfs_container)
    sym_lines = [l for l in evs_log.splitlines()
                 if any(s in l for s in ["MM Sym", "LOOKUP_SYM", "MM_SYM_LOOKUP",
                                          "SYM_LOOKUP", "Symbol Lookup"])]

    result = {"sym_lookup_count": len(sym_lines), "lines": sym_lines[:5]}

    if len(sym_lines) >= 3:
        alerts.append(create_alert(
            "H26-06", "HIGH", "T1082",
            f"MM LOOKUP_SYM 大量觸發 ({len(sym_lines)} 次) — 疑似記憶體佈局偵察",
            f"Multiple MM LOOKUP_SYM ({len(sym_lines)}) — attacker mapping cFS memory layout",
            sym_lines[:3]
        ))
    elif sym_lines:
        alerts.append(create_alert(
            "H26-06", "MEDIUM", "T1082",
            f"MM LOOKUP_SYM 偵測 ({len(sym_lines)} 次)",
            f"MM LOOKUP_SYM detected ({len(sym_lines)} times)",
            sym_lines[:2]
        ))
    else:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 LOOKUP_SYM / No symbol lookup events")

    return result


def check_h26_07_ccsds_apid(args, alerts: list) -> dict:
    """
    H26-07: CCSDS APID 0x088 異常流量 (pcap 分析)
    Sigma rule: CFS-MM-001 (network detection variant)
    MM_CMD_MID=0x1888 → APID = 0x088 (lower 11 bits)
    """
    print(f"\n{BOLD}[H26-07]{RESET} CCSDS MM APID 流量偵測 / CCSDS MM APID Traffic Check")

    mm_apid   = args.mm_mid & 0x7FF
    result    = {"pcap_checked": False, "mm_packets_found": 0}
    hunt_cmds = [
        f"tshark -r {args.pcap_file} -Y 'udp.dstport=={args.ci_port}' "
        f"-T fields -e data 2>/dev/null | "
        f"grep -c '^{args.mm_mid:04x}' 2>/dev/null || echo 0",
    ]

    if args.pcap_file:
        try:
            r = subprocess.run(
                f"tshark -r {args.pcap_file} -Y "
                f"'udp.dstport=={args.ci_port}' "
                f"-T fields -e data 2>/dev/null | "
                f"awk '$0~/^{args.mm_mid & 0xFF:02x}{{1,}}/ {{count++}} END {{print count+0}}'",
                shell=True, capture_output=True, text=True, timeout=30
            )
            count = int(r.stdout.strip() or "0")
            result["pcap_checked"]       = True
            result["mm_packets_found"]   = count
            result["pcap_file"]          = args.pcap_file

            if count > 0:
                alerts.append(create_alert(
                    "H26-07", "HIGH", "T1059",
                    f"pcap 中發現 {count} 個 MM_CMD_MID=0x{args.mm_mid:04X} CCSDS 封包",
                    f"Found {count} packets with MM_CMD_MID=0x{args.mm_mid:04X} in pcap",
                    f"APID=0x{mm_apid:03X} dst_port={args.ci_port}"
                ))
            else:
                print(f"  {GREEN}[OK]{RESET} pcap 中未發現 MM CMD 封包")
        except Exception as e:
            print(f"  [i] pcap 分析跳過（tshark 不可用或未指定 pcap）: {e}")
    else:
        print(f"  [i] 未指定 --pcap-file，跳過 CCSDS pcap 分析")
        print(f"  [i] 手動獵捕指令: tshark -r capture.pcap -Y "
              f"'udp.dstport=={args.ci_port}' -T fields -e data | "
              f"grep '^{args.mm_mid:04x}'")

    return result


def check_h26_08_cf_filesystem(args, alerts: list) -> dict:
    """
    H26-08: /cf/ 可疑檔案偵測
    Check for unexpected .so, .bin, implant staging files.
    """
    print(f"\n{BOLD}[H26-08]{RESET} /cf/ 可疑檔案偵測 / Suspicious /cf/ File Check")

    ok, ls_out = docker_exec(
        args.cfs_container,
        "find /cFS/build/exe/cpu1/cf/ /cf/ -maxdepth 2 "
        "\\( -name '*.so' -o -name '*.bin' -o -name 'implant*' "
        "-o -name 'backdoor*' -o -name 'poc*' -o -name 'bd_*' \\) "
        "-ls 2>/dev/null"
    )

    # Also list all /cf/ files for baseline comparison
    ok2, all_cf = docker_exec(
        args.cfs_container,
        "ls -la /cFS/build/exe/cpu1/cf/ 2>/dev/null || ls -la /cf/ 2>/dev/null"
    )

    suspicious = [l for l in ls_out.splitlines() if l.strip()] if ok else []
    result = {
        "suspicious_files":  suspicious,
        "cf_directory_list": all_cf[:800] if ok2 else "N/A",
    }

    if suspicious:
        alerts.append(create_alert(
            "H26-08", "HIGH", "T1105",
            f"/cf/ 發現 {len(suspicious)} 個可疑檔案 (.so/.bin/implant)",
            f"Found {len(suspicious)} suspicious files in /cf/ — possible implant staging",
            suspicious[:5]
        ))
    else:
        print(f"  {GREEN}[OK]{RESET} /cf/ 未發現可疑 .so/.bin 檔案")

    # Also check for MM_SYMTBL_TO_FILE output
    ok3, symtbl = docker_exec(
        args.cfs_container,
        "find /cf /cFS/build/exe/cpu1/cf -name '*sym*' -o -name '*symbol*' 2>/dev/null"
    )
    if ok3 and symtbl.strip():
        alerts.append(create_alert(
            "H26-08", "HIGH", "T1082",
            "發現符號表 dump 檔案 — MM SYMTBL_TO_FILE 可能已執行",
            "Symbol table dump file found — MM SYMTBL_TO_FILE may have been executed",
            symtbl[:200]
        ))

    return result


def check_h26_09_evs_filter_bypass(args, alerts: list) -> dict:
    """
    H26-09: EVS filter 竄改後 MM IoC 消失 (POC-25 bypass)
    Check if EVS filters have been modified to suppress MM events.
    Cross-reference: if MM is deployed but no MM EVS events exist → bypass active.
    """
    print(f"\n{BOLD}[H26-09]{RESET} EVS Filter Bypass 偵測 / EVS Filter Tampering Check")

    evs_log = get_evs_log(args.cfs_container)

    # Look for EVS filter manipulation indicators
    filter_tamper_signals = [
        "DISABLE_APP_EVENT_TYPE",
        "ADD_EVENT_FILTER",
        "SET_FILTER",
        "EVS Filter",
        "event type disabled",
    ]
    filter_lines = [l for l in evs_log.splitlines()
                    if any(s in l for s in filter_tamper_signals)]

    # Check for ES syslog clear (T1070 artifact removal)
    clear_signals = ["Cleared Executive Services", "CLEAR_SYSLOG",
                     "log data", "EID 17"]
    clear_lines   = [l for l in evs_log.splitlines()
                     if any(s in l for s in clear_signals)]

    result = {
        "filter_tamper_evidence": filter_lines[:5],
        "syslog_clear_evidence":  clear_lines[:5],
    }

    if filter_lines:
        alerts.append(create_alert(
            "H26-09", "CRITICAL", "T1562.001",
            f"EVS filter 竄改跡象 ({len(filter_lines)} 條) — MM IoC 可能被屏蔽 (POC-25)",
            f"EVS filter tampering evidence ({len(filter_lines)}) — MM IoC may be suppressed",
            filter_lines[:3]
        ))

    if clear_lines:
        alerts.append(create_alert(
            "H26-09", "HIGH", "T1070.001",
            "ES Syslog 清除跡象 — 攻擊者可能已抹除啟動日誌",
            "ES syslog clear evidence — attacker may have erased startup logs",
            clear_lines[:2]
        ))

    if not filter_lines and not clear_lines:
        print(f"  {GREEN}[OK]{RESET} 未發現 EVS filter 竄改跡象")

    return result


def check_h26_10_symtbl_exfil(args, alerts: list) -> dict:
    """
    H26-10: MM SYMTBL_TO_FILE 符號表整體外洩
    Sigma rule: CFS-MM-005 variant
    Attacker dumps entire symbol table to exfiltrate full memory map.
    """
    print(f"\n{BOLD}[H26-10]{RESET} MM SYMTBL_TO_FILE 整體外洩偵測")

    evs_log    = get_evs_log(args.cfs_container)
    symtbl_lines = [l for l in evs_log.splitlines()
                    if any(s in l for s in ["SYMTBL_TO_FILE", "Symbol Table", "SymTable",
                                             "MM_SYMTBL", "symtbl"])]

    result = {"symtbl_dump_count": len(symtbl_lines), "lines": symtbl_lines[:5]}

    if symtbl_lines:
        alerts.append(create_alert(
            "H26-10", "CRITICAL", "T1082",
            f"MM SYMTBL_TO_FILE 偵測 ({len(symtbl_lines)} 次) — 完整記憶體符號表已被外洩",
            f"MM SYMTBL_TO_FILE detected ({len(symtbl_lines)}) — full memory symbol table dumped",
            symtbl_lines[:3]
        ))
    else:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 SYMTBL_TO_FILE / No symbol table dump")

    return result


# ── Main hunt orchestrator ─────────────────────────────────────────────────────

def hunt(args) -> dict:
    print(f"\n{BOLD}{'='*65}{RESET}")
    print(f"{BOLD}  {HUNT_ID}: {HUNT_NAME}{RESET}")
    print(f"{'='*65}")
    print(f"  目標 / Target:    {args.cfs_host}:{args.ci_port}")
    print(f"  容器 / Container: {args.cfs_container}")
    print(f"  MM MID:           0x{args.mm_mid:04X}")
    print(f"  時間 / Time:      {datetime.now().isoformat()}")
    print(f"{'='*65}\n")

    alerts  = []
    details = {}

    # Run all checks
    details["h26_01_deployment"]     = check_h26_01_mm_deployment(args, alerts)
    details["h26_02_peek_pattern"]   = check_h26_02_peek_pattern(args, alerts)
    details["h26_03_poke_pattern"]   = check_h26_03_poke_pattern(args, alerts)
    details["h26_04_dump_in_event"]  = check_h26_04_dump_in_event(args, alerts)
    details["h26_05_load_from_file"] = check_h26_05_load_from_file(args, alerts)
    details["h26_06_lookup_sym"]     = check_h26_06_lookup_sym(args, alerts)
    details["h26_07_ccsds_apid"]     = check_h26_07_ccsds_apid(args, alerts)
    details["h26_08_cf_filesystem"]  = check_h26_08_cf_filesystem(args, alerts)
    details["h26_09_evs_bypass"]     = check_h26_09_evs_filter_bypass(args, alerts)
    details["h26_10_symtbl_exfil"]   = check_h26_10_symtbl_exfil(args, alerts)

    # Summary
    critical_count = sum(1 for a in alerts if a["severity"] == "CRITICAL")
    high_count     = sum(1 for a in alerts if a["severity"] == "HIGH")
    medium_count   = sum(1 for a in alerts if a["severity"] == "MEDIUM")
    status         = "CLEAN" if not alerts else (
                     "CRITICAL" if critical_count > 0 else
                     "ALERT"    if high_count > 0    else "WARN")

    print(f"\n{BOLD}{'='*65}{RESET}")
    print(f"{BOLD}  HUNT RESULT: {RED if status in ('CRITICAL','ALERT') else YELLOW if status=='WARN' else GREEN}{status}{RESET}{BOLD}{RESET}")
    print(f"{'='*65}")
    print(f"  告警總計 / Total Alerts:  {len(alerts)}")
    print(f"  CRITICAL: {critical_count}  HIGH: {high_count}  MEDIUM: {medium_count}")
    print(f"\n  獵捕指令參考 / Hunting Commands:")
    print(f"  docker exec {args.cfs_container} strings /ram/cfe_evs.log | grep -iE 'mm (peek|poke|dump)'")
    print(f"  tshark -r capture.pcap -Y 'udp.dstport=={args.ci_port}' | grep '{args.mm_mid:04x}'")
    print(f"  docker exec {args.cfs_container} find /cf -name '*.so' -newer /cf/BASELINE")
    print(f"{'='*65}\n")

    result = {
        "hunt_id":   HUNT_ID,
        "hunt_name": HUNT_NAME,
        "timestamp": datetime.now().isoformat(),
        "target":    f"{args.cfs_host}:{args.ci_port}",
        "mm_mid":    hex(args.mm_mid),
        "status":    status,
        "summary": {
            "total_alerts":    len(alerts),
            "critical":        critical_count,
            "high":            high_count,
            "medium":          medium_count,
        },
        "alerts":  alerts,
        "details": details,
        "sigma_rules_referenced": [
            "CFS-MM-001 (MM NOOP probe detection)",
            "CFS-MM-002 (MM PEEK high frequency)",
            "CFS-MM-003 (MM POKE arbitrary write)",
            "CFS-MM-004 (MM DUMP_IN_EVENT covert channel)",
            "CFS-MM-005 (MM LOAD_MEM_FROM_FILE shellcode)",
        ],
        "iocs": {
            "apid":        f"0x{args.mm_mid & 0x7FF:03X} (MM_CMD_MID={hex(args.mm_mid)})",
            "udp_port":    args.ci_port,
            "evs_eids":    ["MM_PEEK_INF_EID", "MM_POKE_INF_EID",
                            "MM_DUMP_EVENT_INF_EID", "MM_LOAD_FILE_INF_EID",
                            "MM_SYM_LOOKUP_INF_EID"],
            "cf_paths":    ["/cf/implant.bin", "/cf/mm_load_test.bin",
                            "/cf/backdoor.so", "/cf/shellcode.bin"],
        },
    }

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"  [+] 結果已儲存 / Results saved: {args.output_json}")

    return result


def main():
    parser = argparse.ArgumentParser(
        description=f"{HUNT_ID}: cFS MM Arbitrary R/W Hunt & Forensic Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用範例 / Examples:
  python3 hunt_poc_26_mm_arbitrary_rw.py
  python3 hunt_poc_26_mm_arbitrary_rw.py --cfs-host 127.0.0.1 --cfs-container openc3-operator
  python3 hunt_poc_26_mm_arbitrary_rw.py --mm-mid 0x188C --pcap-file capture.pcap
  python3 hunt_poc_26_mm_arbitrary_rw.py --output-json hunt_26_result.json
        """,
    )
    parser.add_argument("--cfs-host",       default="127.0.0.1",
                        help="cFS 主機 IP (default: 127.0.0.1)")
    parser.add_argument("--ci-port",        type=int, default=CI_LAB_PORT,
                        help=f"CI_LAB UDP port (default: {CI_LAB_PORT})")
    parser.add_argument("--cfs-container",  default="openc3-operator",
                        help="cFS Docker 容器名稱 (default: openc3-operator)")
    parser.add_argument("--mm-mid",         type=lambda x: int(x, 0),
                        default=MM_CMD_MID_DEFAULT,
                        help=f"MM_CMD_MID (default: 0x{MM_CMD_MID_DEFAULT:04X})")
    parser.add_argument("--pcap-file",      default=None,
                        help="CCSDS pcap 檔路徑 (optional, for APID filtering)")
    parser.add_argument("--peek-threshold", type=int, default=5,
                        help="PEEK 事件數量閾值觸發掃描告警 (default: 5)")
    parser.add_argument("--output-json",    default=None,
                        help="JSON 輸出路徑")
    args = parser.parse_args()

    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
