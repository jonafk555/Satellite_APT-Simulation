#!/usr/bin/env python3
"""
HUNT-POC21: SCH_LAB 未簽章排程表替換偵測 / SCH_LAB Unsigned Table Replacement Detection
=========================================================================================

對應攻擊: POC-21 (CS-04) — SCH_LAB Unsigned Table Replacement
MITRE ATT&CK: T1565.001, T1485, T1053.005
SPARTA v3.1:  IMP-0002, IMP-0003, PER-0001

偵測項目:
  H21-01: SCH_LAB table 檔案大小異常 (非預期大小)
  H21-02: SCH_LAB table 建立/修改時間戳異常 (近期修改)
  H21-03: cFE FS header ContentType/SubType 欄位正確但 HMAC 缺失
  H21-04: 排程表所有 Entry Period=0 (任務全面靜默)
  H21-05: 排程表中出現非預期 MsgID (命令注入)
  H21-06: CFE_TBL EVS 事件 EID 12 "File Loaded to Table" (重新載入觸發)
  H21-07: cFS /cf/ 目錄中發現可疑 .tbl 備份檔

Sigma 規則對應:
  sigma_cfs_command_injection.yaml (cfs_es_shell_injection)

Usage:
  python3 hunt_poc_21_schlab_table_replace.py --container openc3-operator
  python3 hunt_poc_21_schlab_table_replace.py --tbl-file /tmp/sch_lab_table.tbl
  python3 hunt_poc_21_schlab_table_replace.py --container openc3-operator --output-json report.json
"""

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

HUNT_ID   = "HUNT-POC21"
HUNT_NAME = "SCH_LAB Unsigned Table Replacement Detection"

# cFE FS 常數
CFE_FS_CONTENT_ID  = 0x63464531   # 'cFE1'
CFE_FS_SUBTYPE_TBL = 0x00000008   # CFE_FS_SubType_TBL_IMG

# SCH_LAB table 布局常數
MAX_SCHEDULE_ENTRIES = 32
MAX_ARGS_PER_ENTRY   = 32
ENTRY_SIZE           = 4 + 4 + 4 + (MAX_ARGS_PER_ENTRY * 2)  # 76 bytes
TABLE_DATA_SZ        = 4 + MAX_SCHEDULE_ENTRIES * ENTRY_SIZE  # 2436 bytes
FS_HDR_SIZE          = 64
TBL_HDR_SIZE         = 52
FULL_HDR_SZ          = FS_HDR_SIZE + TBL_HDR_SIZE  # 116 bytes
EXPECTED_FILE_SIZE   = FULL_HDR_SZ + TABLE_DATA_SZ  # 2552 bytes

# 已知合法 MsgID 白名單（HK request 等預設排程訊息）
KNOWN_SAFE_MSG_IDS = {
    0x00000000,  # disabled entry
    0x00000880,  # CFE_ES HK request (typical)
    0x00000883,  # CFE_EVS HK request
    0x00000884,  # CFE_TIME HK request
    0x00000885,  # CFE_SB HK request
    0x00000886,  # CFE_TBL HK request
}

# EVS log patterns 對應 table 載入事件
EVS_TABLE_LOAD_PATTERNS = [
    {
        "pattern": r"File Loaded to Table|CFE_TBL.*Load.*EID.*12|TBL.*File Loaded",
        "rule": "H21-06", "severity": "HIGH", "mitre": "T1565.001",
        "desc_zh": "CFE_TBL EID 12 — 排程表被重新載入（可能是惡意表替換後觸發）",
        "desc_en": "CFE_TBL EID 12 — schedule table reloaded (possible post-replace trigger)",
    },
    {
        "pattern": r"SCH_LAB.*table|sch_lab_table.*tbl",
        "rule": "H21-07", "severity": "MEDIUM", "mitre": "T1565.001",
        "desc_zh": "EVS log 中出現 SCH_LAB table 參照 — 確認操作時間",
        "desc_en": "SCH_LAB table reference in EVS log — confirm operation timing",
    },
    {
        "pattern": r"Table.*Serv.*Load|CFE_TBL.*LOAD_CC|CFE_TBL.*Load.*Image",
        "rule": "H21-06", "severity": "HIGH", "mitre": "T1053.005",
        "desc_zh": "Table Services 載入命令 — 排程表被外部觸發重載",
        "desc_en": "Table Services load command — schedule table force-reloaded externally",
    },
    {
        "pattern": r"SCH.*period.*0|all.*entries.*disabled|schedule.*empty",
        "rule": "H21-04", "severity": "CRITICAL", "mitre": "T1485",
        "desc_zh": "排程表所有項目已停用 — 任務 HK 訊息將完全靜默",
        "desc_en": "All schedule entries disabled — mission HK messages silenced",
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


def docker_cp_tbl(container: str, remote_path: str, local_path: str) -> bool:
    """從容器中提取 SCH_LAB table 檔案。"""
    try:
        r = subprocess.run(
            ["docker", "cp", f"{container}:{remote_path}", local_path],
            capture_output=True, timeout=15,
        )
        return r.returncode == 0
    except Exception:
        return False


def docker_exec_ls(container: str, path: str) -> list:
    """列出容器內目錄。"""
    try:
        r = subprocess.run(
            ["docker", "exec", container, "ls", "-la", path],
            capture_output=True, text=True, timeout=10,
        )
        return r.stdout.splitlines()
    except Exception:
        return []


def docker_logs_lines(container: str, tail: int = 500) -> list:
    """取得容器最近 docker logs 行。"""
    try:
        r = subprocess.run(
            ["docker", "logs", "--tail", str(tail), container],
            capture_output=True, text=True, timeout=15,
        )
        return (r.stdout + r.stderr).splitlines()
    except Exception:
        return []


def parse_tbl_binary(raw: bytes) -> dict:
    """解析 SCH_LAB table binary，回傳結構化資料。"""
    result = {"entries": [], "errors": []}
    if len(raw) < FULL_HDR_SZ:
        result["errors"].append(f"File too short: {len(raw)} bytes")
        return result

    content_type = struct.unpack_from(">I", raw, 0)[0]
    subtype      = struct.unpack_from(">I", raw, 4)[0]
    description  = raw[32:64].rstrip(b"\x00").decode(errors="replace")
    tbl_name     = raw[FS_HDR_SIZE + 12:FS_HDR_SIZE + 52].rstrip(b"\x00").decode(errors="replace")

    result["content_type"] = f"0x{content_type:08X}"
    result["subtype"]      = f"0x{subtype:08X}"
    result["description"]  = description
    result["tbl_name"]     = tbl_name
    result["content_type_ok"] = (content_type == CFE_FS_CONTENT_ID)
    result["subtype_ok"]      = (subtype == CFE_FS_SUBTYPE_TBL)
    result["hmac_present"]    = False  # cFE does NOT include HMAC

    if len(raw) < FULL_HDR_SZ + 4:
        return result

    tbl_data = raw[FULL_HDR_SZ:]
    offset   = 0
    tick_rate = struct.unpack_from("<I", tbl_data, offset)[0]
    offset   += 4
    result["tick_rate"] = tick_rate

    for i in range(MAX_SCHEDULE_ENTRIES):
        if offset + ENTRY_SIZE > len(tbl_data):
            break
        msg_id     = struct.unpack_from("<I", tbl_data, offset)[0]; offset += 4
        period     = struct.unpack_from("<I", tbl_data, offset)[0]; offset += 4
        msg_offset = struct.unpack_from("<I", tbl_data, offset)[0]; offset += 4
        offset    += MAX_ARGS_PER_ENTRY * 2
        if msg_id != 0 or period != 0:
            result["entries"].append({
                "index":  i,
                "msg_id": f"0x{msg_id:08X}",
                "period": period,
                "offset": msg_offset,
            })

    return result


def hunt(args):
    alerts     = []
    ts         = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print(f"[{ts()}] {HUNT_ID} — {HUNT_NAME}")
    if args.container:
        print(f"  Container: {args.container}  TBL: {args.tbl_path}")
    if args.tbl_file:
        print(f"  Local TBL file: {args.tbl_file}")
    print("=" * 70)

    tbl_raw = None

    # ================================================================
    # Phase 1: 取得 SCH_LAB table binary
    # ================================================================
    print(f"\n[PHASE 1] 取得 SCH_LAB table / Acquiring SCH_LAB table binary...")

    if args.tbl_file and os.path.exists(args.tbl_file):
        print(f"  [+] 使用本地檔案: {args.tbl_file}")
        tbl_raw = Path(args.tbl_file).read_bytes()
    elif args.container:
        with tempfile.TemporaryDirectory() as tmpdir:
            local_path = os.path.join(tmpdir, "sch_lab_table.tbl")
            ok = docker_cp_tbl(args.container, args.tbl_path, local_path)
            if ok and os.path.exists(local_path):
                tbl_raw = Path(local_path).read_bytes()
                print(f"  [+] 從容器提取成功: {len(tbl_raw)} bytes")
            else:
                print(f"  [-] 無法從容器 '{args.container}' 提取 table")
                print(f"       手動提取: docker cp {args.container}:{args.tbl_path} /tmp/check.tbl")
    else:
        print("  [-] 未指定 --container 或 --tbl-file — 跳過 table 解析")

    # ================================================================
    # Phase 2: 解析並驗證 table 內容
    # ================================================================
    if tbl_raw:
        print(f"\n[PHASE 2] 解析 SCH_LAB table 內容 / Parsing table binary...")

        # H21-01: 檔案大小異常
        if len(tbl_raw) != EXPECTED_FILE_SIZE:
            a = create_alert(
                "H21-01", "HIGH", "T1565.001",
                f"SCH_LAB table 大小異常: {len(tbl_raw)} bytes (預期 {EXPECTED_FILE_SIZE})",
                f"SCH_LAB table size anomaly: {len(tbl_raw)} bytes (expected {EXPECTED_FILE_SIZE})",
                {"actual_size": len(tbl_raw), "expected_size": EXPECTED_FILE_SIZE},
            )
            alerts.append(a)
            print(f"\033[93m  [HIGH] [H21-01] 大小異常: {len(tbl_raw)} != {EXPECTED_FILE_SIZE} bytes\033[0m")
        else:
            print(f"\033[92m  [OK] File size: {len(tbl_raw)} bytes (correct)\033[0m")

        parsed = parse_tbl_binary(tbl_raw)

        # H21-03: cFE header 校驗
        if not parsed.get("content_type_ok"):
            a = create_alert(
                "H21-03", "HIGH", "T1565.001",
                f"cFE ContentType 錯誤: {parsed.get('content_type')} (應為 0x63464531)",
                f"cFE ContentType mismatch: {parsed.get('content_type')} (expected 0x63464531)",
                {"content_type": parsed.get("content_type")},
            )
            alerts.append(a)
            print(f"\033[91m  [HIGH] [H21-03] ContentType 不匹配\033[0m")
        else:
            print(f"\033[92m  [OK] ContentType: {parsed.get('content_type')} (cFE1)\033[0m")
            print(f"\033[93m  [WARN] [H21-03] HMAC/簽章欄位不存在 — 任何人可偽造此 header\033[0m")

        # H21-04: 所有 entry disabled
        entries = parsed.get("entries", [])
        print(f"  [i] 有效 entries 數量: {len(entries)}")
        if len(entries) == 0:
            a = create_alert(
                "H21-04", "CRITICAL", "T1485",
                "排程表全部 Entry 已停用 (Period=0) — 任務 HK 訊息全面靜默",
                "All schedule entries disabled (Period=0) — mission HK messages silenced",
                {"active_entries": 0, "max_entries": MAX_SCHEDULE_ENTRIES},
            )
            alerts.append(a)
            print(f"\033[91m  [CRITICAL] [H21-04] 排程表全部停用！\033[0m")

        # H21-05: 非預期 MsgID 注入
        for entry in entries:
            msg_id_int = int(entry["msg_id"], 16)
            if msg_id_int not in KNOWN_SAFE_MSG_IDS:
                a = create_alert(
                    "H21-05", "CRITICAL", "T1053.005",
                    f"排程表發現非預期 MsgID {entry['msg_id']} — 可能為命令注入",
                    f"Unexpected MsgID {entry['msg_id']} in schedule table — possible command injection",
                    {"entry_index": entry["index"], "msg_id": entry["msg_id"],
                     "period": entry["period"]},
                )
                alerts.append(a)
                print(f"\033[91m  [CRITICAL] [H21-05] 非預期 MsgID: {entry['msg_id']} "
                      f"(Entry[{entry['index']}], Period={entry['period']})\033[0m")

    # ================================================================
    # Phase 3: 容器 /cf/ 目錄可疑檔案檢查
    # ================================================================
    if args.container:
        print(f"\n[PHASE 3] 檢查 /cf/ 可疑檔案 / Scanning container /cf/ for anomalies...")
        ls_lines = docker_exec_ls(args.container, "/cf/")
        for line in ls_lines:
            if ".tbl" in line.lower() and "sch_lab" in line.lower():
                print(f"  [i] 發現 tbl 檔案: {line.strip()}")
            if "evil" in line.lower() or "backup" in line.lower() or "orig" in line.lower():
                a = create_alert(
                    "H21-07", "HIGH", "T1565.001",
                    f"在 /cf/ 發現可疑命名的 .tbl 檔案: {line.strip()}",
                    f"Suspicious .tbl filename found in /cf/: {line.strip()}",
                    {"ls_entry": line.strip()},
                )
                alerts.append(a)
                print(f"\033[93m  [HIGH] [H21-07] 可疑 tbl 檔案: {line.strip()}\033[0m")

    # ================================================================
    # Phase 4: EVS log 分析
    # ================================================================
    print(f"\n[PHASE 4] 分析 EVS 日誌 / Analyzing EVS log for table load events...")

    log_lines = []
    if args.container:
        log_lines = docker_logs_lines(args.container, tail=1000)
        print(f"  [+] 取得 {len(log_lines)} 行 docker log")
    elif args.evs_log:
        try:
            log_lines = Path(args.evs_log).read_text(errors="replace").splitlines()
            print(f"  [+] 載入 EVS log: {len(log_lines)} 行")
        except FileNotFoundError:
            print(f"  [-] EVS log 不存在: {args.evs_log}")

    for line in log_lines:
        for pat_def in EVS_TABLE_LOAD_PATTERNS:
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
                print(f"    Log: {line.strip()[:120]}")
                break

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
        print(f"\033[92m[RESULT] {HUNT_ID} 未發現 SCH_LAB 表替換指標\033[0m")
    print("=" * 70)

    result = {
        "hunt_id":       HUNT_ID,
        "hunt_name":     HUNT_NAME,
        "timestamp":     datetime.now().isoformat(),
        "status":        "ALERT" if alerts else "CLEAN",
        "alert_count":   len(alerts),
        "severity_counts": sev_counts,
        "alerts":        alerts,
    }

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[+] Report saved: {args.output_json}")

    return result


def main():
    parser = argparse.ArgumentParser(
        description=f"{HUNT_ID}: {HUNT_NAME}")
    parser.add_argument("--container", default=None,
                        help="Docker container name (e.g. openc3-operator)")
    parser.add_argument("--tbl-path", default="/cf/sch_lab_table.tbl",
                        help="Path to SCH_LAB table inside container")
    parser.add_argument("--tbl-file", default=None,
                        help="Local .tbl file to analyze directly")
    parser.add_argument("--evs-log", default=None,
                        help="EVS log file to analyze")
    parser.add_argument("--output-json", default=None,
                        help="Save results to JSON file")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
