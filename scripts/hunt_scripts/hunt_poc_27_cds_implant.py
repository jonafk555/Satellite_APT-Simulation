#!/usr/bin/env python3
"""
HUNT-POC27: cFS CDS 持久化植入偵測
=====================================
對應攻擊: POC-27 (CS-15) — cFS CDS Critical Data Store Persistent Implant
MITRE ATT&CK: T1542.003, T1565.001, T1053.003, T1070.006
Sigma Rules: CFS-CDS-001, CFS-CDS-002, CFS-CDS-003, CFS-CDS-004, CFS-CDS-005

偵測項目:
  H27-01: ES_DUMP_CDS_REGISTRY 偵察指令偵測
  H27-02: CDS 備份檔完整性驗證 (EEPROM.DAT / cfe_cds.dat SHA256)
  H27-03: CDS backing file 可疑內容掃描 (植入 magic bytes)
  H27-04: ES ProcessorReset 外部觸發偵測 (T1053.003)
  H27-05: MM POKE 至已知 CDS 符號 (SC_AppData / HS_AppData)
  H27-06: CDS 檔案時間戳異常 (近期修改)
  H27-07: FM COPY 覆寫 CDS 檔案 (檔案向量偵測)
  H27-08: ES Syslog 清除跡象 (T1070.006)
  H27-09: CDS CRC 竄改偵測 (CRC 欄位合法性)
  H27-10: 已知 CDS block 名稱異常枚舉
"""

import argparse
import hashlib
import json
import re
import socket
import struct
import subprocess
import sys
import time
import zlib
from datetime import datetime

HUNT_ID   = "HUNT-POC27"
HUNT_NAME = "cFS CDS Critical Data Store Persistent Implant Detection"

# ── Constants ──────────────────────────────────────────────────────────────────
MM_CMD_MID_DEFAULT  = 0x1888
CFE_ES_CMD_MID      = 0x1806
CI_LAB_PORT         = 1234

# Known CDS block names — unexpected presence of these in registry dump is IoC
KNOWN_CDS_BLOCKS = [
    "SC.StateData", "SC.RtsInfo", "SC.AtsInfo",
    "HS.AppMon", "HS.MsgActs",
    "FM.FreeSpace",
    "TO.DataConfig", "CI.CmdConfig",
    "MM.AppState", "CFE_TBL.Reg",
    "BD.ActivateFlag",      # POC-27/28 backdoor CDS name — HIGH IoC
]

# Suspicious CDS block names never present in legitimate cFS
SUSPICIOUS_CDS_NAMES = [
    "BD.", "BACKDOOR.", "IMPLANT.", "POC", "HACK.", "RAT.",
    "C2.", "CNC.", "SHELL.", "PAYLOAD.",
]

# CDS backing file candidates
CDS_FILE_CANDIDATES = [
    "/cFS/build/exe/cpu1/EEPROM.DAT",
    "/cFS/build/exe/cpu1/cf/cfe_cds.dat",
    "/cf/cfe_cds.dat",
    "/ram/cfe_cds.dat",
]

# POC-27 implant magic bytes
CDS_IMPLANT_MAGIC = bytes.fromhex("DEADC0DE504F433237415054")  # "DEADCODE" + "POC27APT"

# Color codes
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
        "rule_id":        rule_id,
        "severity":       severity,
        "mitre":          mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail":         detail,
        "timestamp":      datetime.now().isoformat(),
    }


def docker_exec(container: str, cmd: str, timeout: int = 15) -> tuple[bool, str]:
    try:
        r = subprocess.run(
            ["docker", "exec", container, "sh", "-c", cmd],
            capture_output=True, text=True, timeout=timeout,
        )
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    except Exception as e:
        return False, str(e)


def get_evs_log(container: str) -> str:
    ok, out = docker_exec(
        container,
        "strings /ram/cfe_evs.log 2>/dev/null || strings /cf/cfe_evs.log 2>/dev/null"
    )
    if ok and out.strip():
        return out
    try:
        r = subprocess.run(["docker", "logs", "--tail", "1000", container],
                           capture_output=True, text=True, timeout=15)
        return r.stdout + r.stderr
    except Exception:
        return ""


def find_cds_file(container: str) -> list[str]:
    """Locate CDS backing files inside the container."""
    found = []
    for path in CDS_FILE_CANDIDATES:
        ok, out = docker_exec(container, f"test -f {path} && echo EXISTS")
        if ok and "EXISTS" in out:
            found.append(path)
    # Also try find
    ok, out = docker_exec(
        container,
        "find /cFS -name 'EEPROM*' -o -name '*cds*' 2>/dev/null | head -10"
    )
    if ok:
        for l in out.splitlines():
            if l.strip() and l.strip() not in found:
                found.append(l.strip())
    return found


# ── Hunt checks ────────────────────────────────────────────────────────────────

def check_h27_01_cds_registry_dump(args, alerts: list) -> dict:
    """
    H27-01: ES_DUMP_CDS_REGISTRY 偵察指令偵測
    Sigma rule: CFS-CDS-001
    Attacker uses ES_DUMP_CDS_REGISTRY to enumerate all CDS block names.
    """
    print(f"\n{BOLD}[H27-01]{RESET} ES_DUMP_CDS_REGISTRY 偵察偵測")

    evs_log = get_evs_log(args.cfs_container)
    dump_signals = ["DUMP_CDS_REGISTRY", "CDS Registry", "cds_registry_dump",
                    "DumpCDSRegistry", "CDS_REGISTRY"]
    dump_lines = [l for l in evs_log.splitlines()
                  if any(s in l for s in dump_signals)]

    # Check if dump output file exists in /cf/
    ok, dump_file_out = docker_exec(
        args.cfs_container,
        "find /cFS/build/exe/cpu1/cf /cf -name '*cds_registry*' -o -name '*cds_dump*' 2>/dev/null"
    )
    dump_files = [l for l in dump_file_out.splitlines() if l.strip()] if ok else []

    result = {"evs_lines": dump_lines[:5], "dump_files": dump_files}

    if dump_lines:
        alerts.append(create_alert(
            "H27-01", "HIGH", "T1082",
            f"ES_DUMP_CDS_REGISTRY 偵測 ({len(dump_lines)} 次) — CDS block 枚舉偵察",
            f"ES_DUMP_CDS_REGISTRY detected ({len(dump_lines)}) — CDS block enumeration recon",
            dump_lines[:3]
        ))

    if dump_files:
        alerts.append(create_alert(
            "H27-01", "HIGH", "T1082",
            f"CDS registry dump 輸出檔案存在 ({len(dump_files)} 個)",
            f"CDS registry dump output files found in /cf/",
            dump_files[:3]
        ))

    if not dump_lines and not dump_files:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 CDS registry dump 活動")

    return result


def check_h27_02_cds_file_integrity(args, alerts: list) -> dict:
    """
    H27-02: CDS 備份檔完整性驗證
    Sigma rule: CFS-CDS-002
    Compare SHA256 of CDS backing file vs baseline.
    """
    print(f"\n{BOLD}[H27-02]{RESET} CDS 備份檔完整性驗證 / CDS File Integrity Check")

    cds_files = find_cds_file(args.cfs_container)
    result    = {"cds_files_found": cds_files, "hashes": {}, "integrity_ok": True}

    if not cds_files:
        print(f"  [i] CDS 備份檔未找到 — CF app 可能未部署")
        return result

    for cds_path in cds_files:
        ok, hash_out = docker_exec(
            args.cfs_container,
            f"sha256sum {cds_path} 2>/dev/null"
        )
        if ok and hash_out:
            hash_val = hash_out.split()[0] if hash_out.split() else "N/A"
            result["hashes"][cds_path] = hash_val
            print(f"  [i] {cds_path}: SHA256={hash_val[:16]}...")

            # Compare with baseline if provided
            if args.cds_baseline_hash and hash_val != args.cds_baseline_hash:
                result["integrity_ok"] = False
                alerts.append(create_alert(
                    "H27-02", "CRITICAL", "T1565.001",
                    f"CDS 備份檔 SHA256 不符基線！植入可能已成功",
                    f"CDS backing file SHA256 mismatch! Implant may have succeeded",
                    f"file={cds_path} current={hash_val[:16]}... baseline={args.cds_baseline_hash[:16]}..."
                ))
            else:
                print(f"  {GREEN}[OK]{RESET} {cds_path} 雜湊已記錄（需建立基線比對）")

    return result


def check_h27_03_cds_implant_magic(args, alerts: list) -> dict:
    """
    H27-03: CDS backing file 可疑 magic bytes 掃描
    Sigma rule: CFS-CDS-003
    Search for POC-27 implant magic: DEADC0DE + "POC27APT"
    """
    print(f"\n{BOLD}[H27-03]{RESET} CDS 植入 Magic Bytes 掃描 / Implant Magic Scan")

    cds_files = find_cds_file(args.cfs_container)
    result    = {"cds_files": cds_files, "implant_found": False}

    for cds_path in cds_files:
        # Search for known magic bytes pattern
        ok, grep_out = docker_exec(
            args.cfs_container,
            f"strings {cds_path} 2>/dev/null | grep -i 'POC27\\|DEADCODE\\|POC2\\|IMPLANT'"
        )
        if ok and grep_out.strip():
            result["implant_found"] = True
            alerts.append(create_alert(
                "H27-03", "CRITICAL", "T1542.003",
                f"CDS 檔案中發現植入 magic bytes — 持久化 implant 已確認",
                f"Implant magic bytes found in CDS file — persistent implant confirmed",
                f"file={cds_path} match={grep_out[:80]}"
            ))

        # Also check for BD.ActivateFlag CDS block (POC-28 backdoor trigger)
        ok2, bd_flag = docker_exec(
            args.cfs_container,
            f"strings {cds_path} 2>/dev/null | grep -i 'BD\\.\\|ActivateFlag\\|BACKDOOR'"
        )
        if ok2 and bd_flag.strip():
            alerts.append(create_alert(
                "H27-03", "CRITICAL", "T1542.003",
                "CDS 中發現後門啟動 flag 字串 (BD.ActivateFlag) — 跨重啟後門植入",
                "Backdoor activation flag found in CDS (BD.ActivateFlag) — cross-reset implant",
                f"file={cds_path} content={bd_flag[:60]}"
            ))

    if not cds_files:
        print(f"  [i] 未找到 CDS 備份檔，跳過 magic scan")
    elif not result["implant_found"]:
        print(f"  {GREEN}[OK]{RESET} CDS 檔案未發現已知植入 magic bytes")

    return result


def check_h27_04_processor_reset(args, alerts: list) -> dict:
    """
    H27-04: ES ProcessorReset 外部觸發偵測
    Sigma rule: CFS-CDS-004
    Unexpected processor reset triggered by ground command is suspicious.
    """
    print(f"\n{BOLD}[H27-04]{RESET} ES ProcessorReset 外部觸發偵測")

    evs_log = get_evs_log(args.cfs_container)
    reset_signals = ["ProcessorReset", "Processor Reset", "ES_RESTART",
                     "cFE Startup Complete", "cFE Reset", "ResetType"]
    reset_lines   = [l for l in evs_log.splitlines()
                     if any(s in l for s in reset_signals)]

    result = {"reset_events": reset_lines[:5]}

    if len(reset_lines) >= 2:
        alerts.append(create_alert(
            "H27-04", "HIGH", "T1053.003",
            f"多次 ProcessorReset 事件 ({len(reset_lines)} 次) — 疑似持久化測試",
            f"Multiple ProcessorReset events ({len(reset_lines)}) — possible persistence testing",
            reset_lines[:3]
        ))
    elif reset_lines:
        print(f"  [i] ProcessorReset 事件：{reset_lines[0][:80]}")
        print(f"       單次重啟可能正常，但需結合其他 IoC 評估")
    else:
        print(f"  {GREEN}[OK]{RESET} 未偵測到異常 ProcessorReset 事件")

    return result


def check_h27_05_mm_poke_cds_symbols(args, alerts: list) -> dict:
    """
    H27-05: MM POKE 至已知 CDS 符號 (SC_AppData / HS_AppData)
    High-risk: attacker writing to app state symbols that back CDS blocks.
    """
    print(f"\n{BOLD}[H27-05]{RESET} MM POKE 至 CDS 符號偵測")

    evs_log = get_evs_log(args.cfs_container)
    # Look for POKE events near CDS-relevant symbol names
    poke_cds_lines = []
    for line in evs_log.splitlines():
        if ("MM Poke" in line or "POKE_INF" in line or "MM_POKE" in line):
            if any(sym in line for sym in ["SC_AppData", "HS_AppData",
                                            "CFE_ES_Global", "SC.", "HS."]):
                poke_cds_lines.append(line)

    # Also check for ES_DELETE_CDS events (attacker removing evidence)
    delete_cds_lines = [l for l in evs_log.splitlines()
                        if any(s in l for s in ["DELETE_CDS", "CDS_DELETED",
                                                  "ES_CDS_DELETED"])]

    result = {
        "poke_cds_lines":   poke_cds_lines[:5],
        "delete_cds_lines": delete_cds_lines[:5],
    }

    if poke_cds_lines:
        alerts.append(create_alert(
            "H27-05", "CRITICAL", "T1565.001",
            f"MM POKE 指向 CDS 相關符號 ({len(poke_cds_lines)} 次) — 持久化植入嘗試",
            f"MM POKE targeting CDS symbols ({len(poke_cds_lines)}) — persistence implant attempt",
            poke_cds_lines[:3]
        ))

    if delete_cds_lines:
        alerts.append(create_alert(
            "H27-05", "HIGH", "T1070.006",
            f"ES_DELETE_CDS 偵測 ({len(delete_cds_lines)} 次) — 攻擊者可能清除 CDS 植入痕跡",
            f"ES_DELETE_CDS detected ({len(delete_cds_lines)}) — attacker removing CDS evidence",
            delete_cds_lines[:3]
        ))

    if not poke_cds_lines and not delete_cds_lines:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 MM POKE 至 CDS 符號")

    return result


def check_h27_06_cds_file_mtime(args, alerts: list) -> dict:
    """
    H27-06: CDS 檔案時間戳異常 (近期修改)
    Sigma rule: CFS-CDS-005
    CDS file modified recently outside of normal startup window.
    """
    print(f"\n{BOLD}[H27-06]{RESET} CDS 檔案時間戳偵測 / CDS File mtime Check")

    cds_files = find_cds_file(args.cfs_container)
    result    = {"file_mtimes": {}}

    for cds_path in cds_files:
        ok, stat_out = docker_exec(
            args.cfs_container,
            f"stat {cds_path} 2>/dev/null | grep -i 'modify\\|Modify'"
        )
        if ok and stat_out:
            result["file_mtimes"][cds_path] = stat_out.strip()
            print(f"  [i] {cds_path}: {stat_out.strip()[:80]}")

            # Check if file modified very recently (in last hour — suspicious)
            ok2, recent = docker_exec(
                args.cfs_container,
                f"find {cds_path} -newer /proc/1 -maxdepth 0 2>/dev/null | wc -l"
            )
            # Alternative: check mtime via python in container
            ok3, mtime_check = docker_exec(
                args.cfs_container,
                f"python3 -c \"import os,time; st=os.stat('{cds_path}'); "
                f"age=time.time()-st.st_mtime; print('RECENT' if age<3600 else 'OLD', age)\" 2>/dev/null"
            )
            if ok3 and "RECENT" in mtime_check:
                age_str = mtime_check.split()[-1] if mtime_check.split() else "?"
                alerts.append(create_alert(
                    "H27-06", "HIGH", "T1070.006",
                    f"CDS 備份檔在過去 1 小時內被修改 ({cds_path})",
                    f"CDS backing file modified within last hour — suspicious timing",
                    f"file={cds_path} age_seconds={age_str}"
                ))

    if not cds_files:
        print(f"  [i] 未找到 CDS 備份檔")
    elif not result["file_mtimes"]:
        print(f"  [i] 無法讀取 CDS 檔案時間戳")

    return result


def check_h27_07_fm_copy_cds(args, alerts: list) -> dict:
    """
    H27-07: FM COPY 覆寫 CDS 檔案 (檔案向量偵測)
    T-014: File-based CDS implant bypasses all MM POKE IoC.
    """
    print(f"\n{BOLD}[H27-07]{RESET} FM COPY CDS 檔案向量偵測")

    evs_log = get_evs_log(args.cfs_container)
    fm_copy_signals = ["FM_COPY", "FM Copy", "FM_COPY_CMD",
                       "cfe_cds", "cds_modified", "cds_backup"]
    fm_copy_lines   = [l for l in evs_log.splitlines()
                       if any(s in l for s in fm_copy_signals)]

    # Check for multiple CDS-named files (backup/modified variants)
    ok, cf_list = docker_exec(
        args.cfs_container,
        "find /cFS/build/exe/cpu1/cf /cf -name '*cds*' 2>/dev/null"
    )
    cds_variants = [l for l in cf_list.splitlines() if l.strip()] if ok else []

    result = {"fm_copy_events": fm_copy_lines[:5], "cds_file_variants": cds_variants}

    if fm_copy_lines:
        alerts.append(create_alert(
            "H27-07", "HIGH", "T1565.001",
            f"FM COPY 涉及 CDS 檔案 ({len(fm_copy_lines)} 次) — 檔案向量 CDS 植入嘗試",
            f"FM COPY involving CDS files ({len(fm_copy_lines)}) — file-vector CDS implant",
            fm_copy_lines[:3]
        ))

    if len(cds_variants) > 1:
        alerts.append(create_alert(
            "H27-07", "HIGH", "T1565.001",
            f"發現多個 CDS 相關檔案 ({len(cds_variants)} 個) — 可能有備份/修改版本",
            f"Multiple CDS-related files found ({len(cds_variants)}) — modified variants",
            cds_variants[:5]
        ))

    if not fm_copy_lines and len(cds_variants) <= 1:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 FM COPY CDS 檔案向量活動")

    return result


def check_h27_08_syslog_clear(args, alerts: list) -> dict:
    """
    H27-08: ES Syslog 清除跡象
    T1070.006: Indicator removal — attacker clears ES log to hide CDS operations.
    """
    print(f"\n{BOLD}[H27-08]{RESET} ES Syslog 清除偵測 / ES Syslog Clear Detection")

    evs_log = get_evs_log(args.cfs_container)
    clear_signals = [
        "Cleared Executive Services log",  # EID 17 - CLEAR_SYSLOG confirmed
        "CLEAR_SYSLOG",
        "Clear System Log",
        "ES log data",
    ]
    clear_lines = [l for l in evs_log.splitlines()
                   if any(s in l for s in clear_signals)]

    result = {"syslog_clear_events": clear_lines[:5]}

    if clear_lines:
        alerts.append(create_alert(
            "H27-08", "HIGH", "T1070.006",
            f"ES Syslog 清除偵測 ({len(clear_lines)} 次 EID 17) — 攻擊者抹除啟動日誌",
            f"ES Syslog cleared ({len(clear_lines)} × EID 17) — attacker erasing startup logs",
            clear_lines[:3]
        ))
    else:
        print(f"  {GREEN}[OK]{RESET} 未偵測到 ES Syslog 清除操作")

    return result


def check_h27_09_cds_crc_tamper(args, alerts: list) -> dict:
    """
    H27-09: CDS CRC 竄改偵測
    Verify CRC-32 of first 256 bytes of CDS blocks matches expected value.
    Look for suspiciously uniform CRC (e.g., all zeros = forged).
    """
    print(f"\n{BOLD}[H27-09]{RESET} CDS CRC 竄改偵測 / CDS CRC Tamper Check")

    cds_files = find_cds_file(args.cfs_container)
    result    = {"crc_checks": []}

    for cds_path in cds_files:
        # Read first 1KB of CDS file for CRC analysis
        ok, hex_data = docker_exec(
            args.cfs_container,
            f"python3 -c \"data=open('{cds_path}','rb').read(1024); "
            f"import zlib; print(hex(zlib.crc32(data)&0xFFFFFFFF))\" 2>/dev/null"
        )
        if ok and hex_data.strip():
            crc_val = hex_data.strip()
            result["crc_checks"].append({"file": cds_path, "crc32_first1k": crc_val})
            print(f"  [i] {cds_path}: CRC32(first1KB)={crc_val}")

            # CRC of all-zeros = 0xD202EF8D — suspicious if whole region is zeroed
            if crc_val in ["0xd202ef8d", "0x00000000", "0xffffffff"]:
                alerts.append(create_alert(
                    "H27-09", "MEDIUM", "T1565.001",
                    f"CDS 檔案 CRC 值可疑 ({crc_val}) — 可能被清零/填充",
                    f"Suspicious CDS CRC value ({crc_val}) — may be zeroed or forged",
                    f"file={cds_path}"
                ))

    if not cds_files:
        print(f"  [i] 未找到 CDS 備份檔")

    return result


def check_h27_10_cds_block_enum(args, alerts: list) -> dict:
    """
    H27-10: 已知 CDS block 名稱異常枚舉
    Parse CDS registry dump or EVS for unexpected/suspicious CDS block names.
    """
    print(f"\n{BOLD}[H27-10]{RESET} CDS Block 名稱異常偵測 / Suspicious CDS Block Names")

    evs_log = get_evs_log(args.cfs_container)
    suspicious_found = []

    for line in evs_log.splitlines():
        for sus_name in SUSPICIOUS_CDS_NAMES:
            if sus_name.upper() in line.upper() or sus_name.lower() in line.lower():
                suspicious_found.append(line)
                break

    # Also search CDS registry dump file if it exists
    ok, reg_content = docker_exec(
        args.cfs_container,
        "strings /cFS/build/exe/cpu1/cf/cds_registry_dump.dat 2>/dev/null | "
        "grep -iE 'BD\\.|BACKDOOR|IMPLANT|POC|HACK|SHELL|PAYLOAD' | head -20"
    )
    registry_suspicious = [l for l in reg_content.splitlines() if l.strip()] if ok else []

    result = {
        "suspicious_evs_lines": suspicious_found[:5],
        "suspicious_registry":  registry_suspicious[:5],
    }

    if suspicious_found:
        alerts.append(create_alert(
            "H27-10", "CRITICAL", "T1542.003",
            f"EVS 中發現可疑 CDS block 名稱 ({len(suspicious_found)} 條)",
            f"Suspicious CDS block names in EVS ({len(suspicious_found)}) — backdoor registration",
            suspicious_found[:3]
        ))

    if registry_suspicious:
        alerts.append(create_alert(
            "H27-10", "CRITICAL", "T1542.003",
            f"CDS registry dump 中發現可疑 block 名稱",
            f"Suspicious CDS block names in registry dump — backdoor blocks registered",
            registry_suspicious[:3]
        ))

    if not suspicious_found and not registry_suspicious:
        print(f"  {GREEN}[OK]{RESET} 未發現可疑 CDS block 名稱")

    return result


# ── Main ───────────────────────────────────────────────────────────────────────

def hunt(args) -> dict:
    print(f"\n{BOLD}{'='*65}{RESET}")
    print(f"{BOLD}  {HUNT_ID}: {HUNT_NAME}{RESET}")
    print(f"{'='*65}")
    print(f"  目標 / Target:    {args.cfs_host}:{args.ci_port}")
    print(f"  容器 / Container: {args.cfs_container}")
    print(f"  時間 / Time:      {datetime.now().isoformat()}")
    print(f"{'='*65}\n")

    alerts  = []
    details = {}

    details["h27_01_registry_dump"]    = check_h27_01_cds_registry_dump(args, alerts)
    details["h27_02_file_integrity"]   = check_h27_02_cds_file_integrity(args, alerts)
    details["h27_03_implant_magic"]    = check_h27_03_cds_implant_magic(args, alerts)
    details["h27_04_processor_reset"]  = check_h27_04_processor_reset(args, alerts)
    details["h27_05_mm_poke_cds"]      = check_h27_05_mm_poke_cds_symbols(args, alerts)
    details["h27_06_cds_mtime"]        = check_h27_06_cds_file_mtime(args, alerts)
    details["h27_07_fm_copy_cds"]      = check_h27_07_fm_copy_cds(args, alerts)
    details["h27_08_syslog_clear"]     = check_h27_08_syslog_clear(args, alerts)
    details["h27_09_cds_crc"]          = check_h27_09_cds_crc_tamper(args, alerts)
    details["h27_10_block_enum"]       = check_h27_10_cds_block_enum(args, alerts)

    critical_count = sum(1 for a in alerts if a["severity"] == "CRITICAL")
    high_count     = sum(1 for a in alerts if a["severity"] == "HIGH")
    medium_count   = sum(1 for a in alerts if a["severity"] == "MEDIUM")
    status         = "CLEAN" if not alerts else (
                     "CRITICAL" if critical_count > 0 else
                     "ALERT"    if high_count > 0    else "WARN")

    print(f"\n{BOLD}{'='*65}{RESET}")
    print(f"{BOLD}  HUNT RESULT: {RED if status in ('CRITICAL','ALERT') else YELLOW if status=='WARN' else GREEN}{status}{RESET}{BOLD}{RESET}")
    print(f"{'='*65}")
    print(f"  告警總計: {len(alerts)}  CRITICAL: {critical_count}  HIGH: {high_count}  MEDIUM: {medium_count}")
    print(f"\n  獵捕指令參考:")
    print(f"  docker exec {args.cfs_container} sha256sum /cFS/build/exe/cpu1/EEPROM.DAT")
    print(f"  docker exec {args.cfs_container} strings /cFS/build/exe/cpu1/EEPROM.DAT | grep -iE 'BD\\.|POC27|DEADCODE'")
    print(f"  docker exec {args.cfs_container} strings /ram/cfe_evs.log | grep -iE 'cds|ProcessorReset|DUMP_CDS'")
    print(f"{'='*65}\n")

    result = {
        "hunt_id":   HUNT_ID,
        "hunt_name": HUNT_NAME,
        "timestamp": datetime.now().isoformat(),
        "target":    f"{args.cfs_host}:{args.ci_port}",
        "status":    status,
        "summary": {
            "total_alerts": len(alerts),
            "critical":     critical_count,
            "high":         high_count,
            "medium":       medium_count,
        },
        "alerts":  alerts,
        "details": details,
        "sigma_rules_referenced": [
            "CFS-CDS-001 (ES_DUMP_CDS_REGISTRY recon)",
            "CFS-CDS-002 (CDS file integrity hash)",
            "CFS-CDS-003 (CDS implant magic bytes)",
            "CFS-CDS-004 (ES ProcessorReset trigger)",
            "CFS-CDS-005 (CDS file mtime anomaly)",
        ],
        "iocs": {
            "cds_implant_magic": CDS_IMPLANT_MAGIC.hex(),
            "cds_backing_files": CDS_FILE_CANDIDATES,
            "evs_eids": [
                "ES_CDS_REGISTERED_EID",
                "ES_CDS_DELETED_EID",
                "ES_CDS_REGISTRY_DUMP_EID",
                "ES_RESTART_EID",
                "MM_POKE_INF_EID (at SC_AppData/HS_AppData)",
                "FM_COPY_CMD_EID (covering cfe_cds.dat)",
            ],
            "suspicious_cds_blocks": SUSPICIOUS_CDS_NAMES,
        },
    }

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"  [+] 結果已儲存: {args.output_json}")

    return result


def main():
    parser = argparse.ArgumentParser(
        description=f"{HUNT_ID}: cFS CDS Persistent Implant Hunt & Forensic Detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用範例:
  python3 hunt_poc_27_cds_implant.py
  python3 hunt_poc_27_cds_implant.py --cds-baseline-hash <sha256>
  python3 hunt_poc_27_cds_implant.py --output-json hunt_27_result.json
        """,
    )
    parser.add_argument("--cfs-host",           default="127.0.0.1")
    parser.add_argument("--ci-port",            type=int, default=CI_LAB_PORT)
    parser.add_argument("--cfs-container",      default="openc3-operator")
    parser.add_argument("--cds-baseline-hash",  default=None,
                        help="CDS 備份檔 SHA256 基線值（用於完整性比對）")
    parser.add_argument("--output-json",        default=None)
    args = parser.parse_args()

    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
