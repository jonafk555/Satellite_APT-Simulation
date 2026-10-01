#!/usr/bin/env python3
"""
HUNT-POC23: cFS 建構安全加固缺失稽核 / cFS Build Hardening Audit
=================================================================

對應攻擊: POC-23 (CS-06) — cFS Build Hardening Configuration Audit
MITRE ATT&CK: T1203, T1068
SPARTA v3.1:  EX-0001.02

偵測項目:
  H23-01: CMakeLists.txt / .cmake 缺少 -fstack-protector-strong (Stack Canary)
  H23-02: 缺少 -fPIE / -pie (ASLR / Position Independent Executable)
  H23-03: 缺少 -D_FORTIFY_SOURCE=2 (FORTIFY_SOURCE)
  H23-04: 缺少 -Wl,-z,relro / -Wl,-z,now (RELRO)
  H23-05: 缺少 -fcf-protection (Intel CET / CFI)
  H23-06: 發現主動警告抑制: -Wno-stringop-overflow 等
  H23-07: Docker compose 缺少容器安全加固 (no-new-privileges, cap_drop)
  H23-08: 執行檔 ELF 分析確認缺少 RELRO / PIE

Sigma 規則對應:
  無直接 Sigma 規則 — 此為靜態稽核 / build-time 檢查

Usage:
  python3 hunt_poc_23_build_hardening_audit.py --cfs-root ../../cFS
  python3 hunt_poc_23_build_hardening_audit.py --cfs-root /opt/cFS --container cfs
  python3 hunt_poc_23_build_hardening_audit.py --output-json report.json
"""

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from datetime import datetime
from pathlib import Path

HUNT_ID   = "HUNT-POC23"
HUNT_NAME = "cFS Build Hardening Configuration Audit"

# 安全加固旗標定義 (flag, 名稱, 影響說明, severity, rule_id)
HARDENING_FLAGS = [
    ("-fstack-protector-strong", "Stack Canary",              "T1203", "CRITICAL", "H23-01"),
    ("-fPIE",                    "PIE (ASLR)",                "T1068", "CRITICAL", "H23-02"),
    ("-pie",                     "pie linker flag",           "T1068", "HIGH",     "H23-02"),
    ("-D_FORTIFY_SOURCE=2",      "FORTIFY_SOURCE=2",          "T1203", "HIGH",     "H23-03"),
    ("-Wl,-z,relro",             "RELRO",                     "T1068", "HIGH",     "H23-04"),
    ("-Wl,-z,now",               "Bind-Now (Full RELRO)",     "T1068", "HIGH",     "H23-04"),
    ("-fcf-protection",          "Intel CET / CFI",           "T1203", "MEDIUM",   "H23-05"),
    ("-fstack-clash-protection", "Stack Clash Protection",    "T1203", "MEDIUM",   "H23-05"),
    ("-D_GLIBCXX_ASSERTIONS",    "libstdc++ assertions",      "T1203", "LOW",      "H23-05"),
]

# 主動警告抑制 (標記 buffer 相關警告被壓制)
WARNING_SUPPRESSIONS = [
    ("-Wno-stringop-overflow",  "H23-06", "HIGH"),
    ("-Wno-stringop-truncation","H23-06", "HIGH"),
    ("-Wno-format-overflow",    "H23-06", "MEDIUM"),
    ("-Wno-format-truncation",  "H23-06", "MEDIUM"),
]

# Docker 容器加固檢查項目
CONTAINER_HARDENING_CHECKS = [
    ("security_opt.*no-new-privileges", "no-new-privileges",  "H23-07", "HIGH"),
    ("cap_drop.*ALL",                   "cap_drop: ALL",       "H23-07", "HIGH"),
    ("read_only.*true",                 "read_only filesystem","H23-07", "MEDIUM"),
    ("seccomp",                         "seccomp profile",     "H23-07", "MEDIUM"),
    ("apparmor",                        "AppArmor profile",    "H23-07", "LOW"),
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


def scan_cmake_file(path: Path) -> dict:
    """掃描單一 cmake 檔案的加固旗標存在性。"""
    try:
        content = path.read_text(errors="replace")
    except Exception:
        return {}
    results = {}
    for flag, _, _, _, _ in HARDENING_FLAGS:
        results[flag] = flag in content
    for flag, _, _ in WARNING_SUPPRESSIONS:
        results[flag] = flag in content
    return results


def hunt(args):
    alerts = []
    ts     = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print(f"[{ts()}] {HUNT_ID} — {HUNT_NAME}")
    if args.cfs_root:
        print(f"  cFS root: {args.cfs_root}")
    print("=" * 70)

    # ================================================================
    # Phase 1: cmake 檔案掃描
    # ================================================================
    print(f"\n[PHASE 1] 掃描 CMakeLists.txt / .cmake 加固旗標 / cmake flag scan...")

    cfs_root = Path(args.cfs_root).resolve() if args.cfs_root else None
    global_found = {flag: False for flag, _, _, _, _ in HARDENING_FLAGS}
    global_found.update({w: False for w, _, _ in WARNING_SUPPRESSIONS})
    cmake_scanned = 0

    if cfs_root and cfs_root.exists():
        cmake_files = list(cfs_root.rglob("CMakeLists.txt")) + list(cfs_root.rglob("*.cmake"))
        cmake_scanned = len(cmake_files)
        print(f"  [+] 找到 {cmake_scanned} 個 cmake 檔案")

        for cfile in cmake_files:
            r = scan_cmake_file(cfile)
            for flag in global_found:
                if r.get(flag, False):
                    global_found[flag] = True
    else:
        print(f"  [-] cFS root 不存在或未指定: {args.cfs_root}")
        print(f"       可指定: --cfs-root /path/to/cFS")

    # 根據掃描結果產生告警
    print(f"\n  加固旗標摘要 / Hardening flag summary ({cmake_scanned} files scanned):")
    missing_flags = []
    for flag, name, mitre, severity, rule_id in HARDENING_FLAGS:
        found = global_found.get(flag, False)
        sym   = "+" if found else "!"
        print(f"    [{sym}] {'FOUND   ' if found else 'MISSING '} {flag:<35s} ({name})")
        if not found:
            missing_flags.append(flag)
            a = create_alert(
                rule_id, severity, mitre,
                f"建構旗標缺失: {flag} ({name}) — 增加記憶體破壞漏洞可利用性",
                f"Missing hardening flag: {flag} ({name}) — increases memory corruption exploitability",
                {"flag": flag, "name": name, "cmake_files_scanned": cmake_scanned},
            )
            alerts.append(a)
            color = "\033[91m" if severity in ("CRITICAL", "HIGH") else "\033[93m"
            print(f"  {color}  [{severity}] [{rule_id}] 缺少 {flag}\033[0m")

    # ================================================================
    # Phase 2: 警告抑制旗標偵測
    # ================================================================
    print(f"\n[PHASE 2] 警告抑制旗標偵測 / Warning suppression flags detection...")
    active_suppressions = []
    for flag, rule_id, severity in WARNING_SUPPRESSIONS:
        found = global_found.get(flag, False)
        if found:
            active_suppressions.append(flag)
            a = create_alert(
                rule_id, severity, "T1203",
                f"主動警告抑制: {flag} — 掩蓋 buffer 相關編譯器警告",
                f"Active warning suppression: {flag} — masks buffer-related compiler warnings",
                {"suppression_flag": flag},
            )
            alerts.append(a)
            print(f"\033[93m  [{severity}] [{rule_id}] 主動抑制: {flag}\033[0m")
        else:
            print(f"\033[92m  [OK] {flag} 未啟用\033[0m")

    if active_suppressions:
        print(f"\n  [!] {len(active_suppressions)} 個 buffer 警告被主動抑制 — "
              f"開發者無法看到 buffer overflow 警告")

    # ================================================================
    # Phase 3: global_build_options.cmake 詳細檢查
    # ================================================================
    print(f"\n[PHASE 3] global_build_options.cmake 檢查 / global build options review...")
    if cfs_root and cfs_root.exists():
        opts_files = list(cfs_root.rglob("global_build_options.cmake"))
        if opts_files:
            opts_path = opts_files[0]
            print(f"  [+] 發現: {opts_path}")
            try:
                content = opts_path.read_text(errors="replace")
                has_asan = "fsanitize=address" in content or "ENABLE_ASAN" in content
                print(f"  [i] ASAN: {'有條件啟用 (環境變數 ENABLE_ASAN=1)' if has_asan else '未配置'}")
                print(f"  [!] 預設建構無任何記憶體安全緩解措施")
                if not has_asan:
                    a = create_alert(
                        "H23-05", "MEDIUM", "T1203",
                        "global_build_options.cmake 未配置任何記憶體安全工具",
                        "global_build_options.cmake has no memory safety tooling configured",
                        {"file": str(opts_path), "asan_available": False},
                    )
                    alerts.append(a)
            except Exception as e:
                print(f"  [-] 讀取失敗: {e}")
        else:
            print(f"  [-] global_build_options.cmake 未找到")
    else:
        print(f"  [-] cFS root 未提供 — 跳過")

    # ================================================================
    # Phase 4: Docker compose 容器加固檢查
    # ================================================================
    print(f"\n[PHASE 4] Docker compose 容器加固檢查 / Container hardening check...")
    compose_paths = []
    if cfs_root:
        compose_paths = [
            cfs_root.parent / "cosmos-project" / "compose.yaml",
            cfs_root.parent / "compose.yaml",
            cfs_root.parent / "docker-compose.yml",
        ]
    if args.compose_file:
        compose_paths.insert(0, Path(args.compose_file))

    compose_content = None
    compose_used    = None
    for cp in compose_paths:
        if cp.exists():
            compose_content = cp.read_text(errors="replace")
            compose_used    = str(cp)
            print(f"  [+] 使用 compose 檔案: {cp}")
            break

    if compose_content:
        for pattern, feature, rule_id, severity in CONTAINER_HARDENING_CHECKS:
            found = bool(re.search(pattern, compose_content, re.IGNORECASE))
            sym   = "+" if found else "!"
            print(f"    [{sym}] {'PRESENT' if found else 'MISSING'} {feature}")
            if not found:
                a = create_alert(
                    rule_id, severity, "T1203",
                    f"容器加固缺失: {feature} — 提升容器逃逸可利用性",
                    f"Container hardening missing: {feature} — increases container escape risk",
                    {"feature": feature, "compose_file": compose_used},
                )
                alerts.append(a)
    else:
        print(f"  [-] compose.yaml 未找到 — 跳過容器加固檢查")
        print(f"       手動驗證: docker inspect <container> | grep -i security")

    # ================================================================
    # Phase 5: 執行檔 ELF 加固驗證
    # ================================================================
    print(f"\n[PHASE 5] ELF 執行檔加固驗證 / ELF binary hardening check (readelf)...")
    binaries_to_check = ["/cf/core-cpu1", "/cFS/build/exe/cpu1/core-cpu1"]

    if args.container:
        for binary in binaries_to_check:
            try:
                r = subprocess.run(
                    ["docker", "exec", args.container, "sh", "-c",
                     f"readelf -d {binary} 2>/dev/null || echo NOT_FOUND"],
                    capture_output=True, text=True, timeout=12,
                )
                output = r.stdout
                if "NOT_FOUND" in output:
                    print(f"  [-] {binary}: 不存在於 {args.container}")
                    continue

                has_relro  = "BIND_NOW" in output or "(BIND_NOW)" in output
                has_pie    = "(DEBUG)" in output
                print(f"  [i] {binary}:")
                print(f"      RELRO:     {'YES' if has_relro else 'NO  ← MISSING'}")
                print(f"      PIE guess: {'likely' if has_pie else 'unlikely ← MISSING'}")

                if not has_relro:
                    a = create_alert(
                        "H23-08", "HIGH", "T1068",
                        f"{binary} 缺少 Full RELRO — GOT 可寫入 → GOT overwrite 攻擊",
                        f"{binary} missing Full RELRO — GOT writable, enables GOT overwrite",
                        {"binary": binary, "relro": False},
                    )
                    alerts.append(a)
                    print(f"\033[91m  [HIGH] [H23-08] {binary}: 缺少 RELRO\033[0m")

                if not has_pie:
                    a = create_alert(
                        "H23-08", "HIGH", "T1068",
                        f"{binary} 可能非 PIE — 固定記憶體佈局 → ROP gadget 地址可預測",
                        f"{binary} possibly non-PIE — fixed memory layout enables ROP",
                        {"binary": binary, "pie_likely": False},
                    )
                    alerts.append(a)
                    print(f"\033[93m  [HIGH] [H23-08] {binary}: PIE 不確定\033[0m")
                break
            except FileNotFoundError:
                print(f"  [-] docker 不可用 — 跳過 ELF 檢查")
                break
            except Exception as e:
                print(f"  [-] {e}")
    else:
        print(f"  [-] 未指定 --container — 跳過 ELF 驗證")
        print(f"       手動驗證: docker exec <cfs_container> readelf -d /cf/core-cpu1")

    # ================================================================
    # Summary
    # ================================================================
    sev_counts = {}
    for a in alerts:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print(f"\033[91m[RESULT] {HUNT_ID} 發現 {len(alerts)} 個建構加固缺失\033[0m")
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if sev_counts.get(s, 0):
                print(f"  {s}: {sev_counts[s]}")
        print(f"\n  缺失旗標 ({len(missing_flags)}): {missing_flags}")
        print(f"  主動抑制 ({len(active_suppressions)}): {active_suppressions}")
    else:
        print(f"\033[92m[RESULT] {HUNT_ID} 建構加固配置符合預期\033[0m")
    print("=" * 70)

    result = {
        "hunt_id":             HUNT_ID,
        "hunt_name":           HUNT_NAME,
        "timestamp":           datetime.now().isoformat(),
        "status":              "ALERT" if alerts else "CLEAN",
        "alert_count":         len(alerts),
        "severity_counts":     sev_counts,
        "missing_flags":       missing_flags,
        "active_suppressions": active_suppressions,
        "cmake_files_scanned": cmake_scanned,
        "alerts":              alerts,
    }

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[+] Report saved: {args.output_json}")

    return result


def main():
    parser = argparse.ArgumentParser(
        description=f"{HUNT_ID}: {HUNT_NAME}")
    parser.add_argument("--cfs-root", default=None,
                        help="cFS source tree root directory")
    parser.add_argument("--container", default=None,
                        help="Docker container for binary ELF check")
    parser.add_argument("--compose-file", default=None,
                        help="Path to docker compose.yaml")
    parser.add_argument("--output-json", default=None,
                        help="Save results to JSON file")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
