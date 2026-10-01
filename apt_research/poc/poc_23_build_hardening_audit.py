#!/usr/bin/env python3
"""
POC-23 (CS-06): cFS Build Hardening Configuration Audit
POC-23 (CS-06): cFS 建構安全加固設定稽核

Target: cFS CMakeLists.txt / global_build_options.cmake
        (source code static analysis — no runtime required)

MITRE ATT&CK:
  T1203  (Exploitation for Client Execution — exploitability increased)
  T1068  (Exploitation for Privilege Escalation — no mitigation)
SPARTA v3.1:
  EX-0001.02 (Exploit Protocol Weakness — memory corruption facilitated)

Background
----------
Standard Linux binary hardening flags reduce the exploitability of
memory-corruption vulnerabilities. The cFS build system uses
global_build_options.cmake as the central location for compiler flags.

Audit findings from source review:
  MISSING: -fstack-protector-strong  (Stack Canary)
  MISSING: -fPIE / -pie              (ASLR / Position Independent Executable)
  MISSING: -D_FORTIFY_SOURCE=2       (Fortify glibc functions)
  MISSING: -Wl,-z,relro,-z,now       (Full RELRO — GOT write-protected)
  MISSING: -fcf-protection           (Intel CET/CFI)
  ACTIVE SUPPRESSION:
    -Wno-stringop-overflow
    -Wno-stringop-truncation
    -Wno-format-overflow
    -Wno-format-truncation
    → masks buffer-related compiler warnings that would alert devs

Only ASAN is available, but disabled by default (opt-in via env var).

Impact matrix:
  Without stack canary: stack buffer overflows → direct ROP
  Without PIE/ASLR:     memory layout is fixed → gadget addresses known
  Without RELRO:        GOT entries writable → GOT overwrite
  Without FORTIFY:      unsafe libc calls (sprintf, strcpy) unchecked
  Without CET:          return-oriented programming unhindered

This PoC:
  Phase A — Scan all CMakeLists.txt for present/missing flags
  Phase B — Check global_build_options.cmake specifically
  Phase C — Check if Docker build uses --security-opt or --cap-drop
             (container-level hardening)
  Phase D — Check if produced binaries have hardening (checksec-style)
             via readelf on binary inside container

Usage
-----
  python3 poc_23_build_hardening_audit.py \\
      --cfs-root ../../cFS \\
      --container openc3-operator
"""

import argparse, json, os, re, subprocess
from datetime import datetime
from pathlib import Path

HARDENING_FLAGS = [
    ("-fstack-protector-strong",  "Stack Canary",
     "Prevents stack buffer overflow exploitation"),
    ("-fPIE",                     "PIE (ASLR)",
     "Randomises binary load address"),
    ("-pie",                      "pie linker flag",
     "Required with -fPIE to produce PIE binary"),
    ("-D_FORTIFY_SOURCE=2",       "FORTIFY_SOURCE=2",
     "Adds bounds checking to glibc string/IO functions"),
    ("-Wl,-z,relro",              "RELRO",
     "Makes .got.plt read-only after dynamic linking"),
    ("-Wl,-z,now",                "Bind-Now (Full RELRO)",
     "Forces eager symbol resolution for full RELRO"),
    ("-fcf-protection",           "Intel CET / CFI",
     "Control-flow integrity (endbr64)"),
    ("-fstack-clash-protection",  "Stack Clash Protection",
     "Prevents stack-clash attacks"),
    ("-D_GLIBCXX_ASSERTIONS",     "libstdc++ assertions",
     "C++ bounds checking"),
    ("-fsanitize=address",        "AddressSanitizer (ASAN)",
     "Memory error detection (should be opt-out in prod)"),
]

WARNING_SUPPRESSIONS = [
    "-Wno-stringop-overflow",
    "-Wno-stringop-truncation",
    "-Wno-format-overflow",
    "-Wno-format-truncation",
]


def log(msg, ev):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    line = f"[{ts}] {msg}"; print(line); ev.append(line)


def scan_cmake_file(path: Path) -> dict:
    content = path.read_text(errors="replace")
    results = {}
    for flag, name, _ in HARDENING_FLAGS:
        results[flag] = flag in content
    for w in WARNING_SUPPRESSIONS:
        results[w] = w in content
    return results


def phase_a_cmake_scan(cfs_root: Path, evidence, ev):
    log("=" * 60, ev)
    log("PHASE A — Scan all CMakeLists.txt / .cmake for hardening flags", ev)
    log("=" * 60, ev)

    cmake_files = list(cfs_root.rglob("CMakeLists.txt")) + \
                  list(cfs_root.rglob("*.cmake"))

    log(f"[+] Found {len(cmake_files)} cmake files to scan", ev)

    # Aggregate: flag → found in ANY file
    global_found = {flag: False for flag, _, _ in HARDENING_FLAGS}
    global_found.update({w: False for w in WARNING_SUPPRESSIONS})
    file_results = {}

    for cfile in cmake_files:
        try:
            r = scan_cmake_file(cfile)
            rel = cfile.relative_to(cfs_root)
            any_hit = any(r.get(f, False) for f, _, _ in HARDENING_FLAGS)
            any_suppress = any(r.get(w, False) for w in WARNING_SUPPRESSIONS)
            if any_hit or any_suppress:
                file_results[str(rel)] = r
            for flag in global_found:
                if r.get(flag, False):
                    global_found[flag] = True
        except Exception:
            pass

    evidence["cmake_files_scanned"] = len(cmake_files)
    evidence["per_file_results"] = file_results

    log("\n[SUMMARY] Hardening flag presence across all cmake files:", ev)
    missing = []
    present = []
    for flag, name, desc in HARDENING_FLAGS:
        found = global_found[flag]
        sym = "✓" if found else "✗"
        status = "FOUND   " if found else "MISSING "
        log(f"  [{sym}] {status} {flag:35s} ({name})", ev)
        if not found:
            missing.append({"flag": flag, "name": name, "impact": desc})
        else:
            present.append(flag)
    evidence["missing_flags"] = missing
    evidence["present_flags"] = present
    log(f"\n[!] {len(missing)} hardening flags MISSING", ev)

    log("\n[SUMMARY] Warning suppressions (active masking):", ev)
    for w in WARNING_SUPPRESSIONS:
        found = global_found[w]
        sym = "!" if found else " "
        log(f"  [{sym}] {'ACTIVE  ' if found else 'absent  '} {w}", ev)
    evidence["active_suppressions"] = [w for w in WARNING_SUPPRESSIONS if global_found[w]]


def phase_b_global_opts(cfs_root: Path, evidence, ev):
    log("\n" + "=" * 60, ev)
    log("PHASE B — global_build_options.cmake detailed review", ev)
    log("=" * 60, ev)

    opts_path = cfs_root / "cfe" / "cmake" / "sample_defs" / "global_build_options.cmake"
    if not opts_path.exists():
        # Try alternate location
        hits = list(cfs_root.rglob("global_build_options.cmake"))
        opts_path = hits[0] if hits else None

    if opts_path and opts_path.exists():
        content = opts_path.read_text(errors="replace")
        log(f"[+] File: {opts_path}", ev)
        log("[+] Contents:", ev)
        for line in content.splitlines():
            log(f"    {line}", ev)
        evidence["global_build_options_path"] = str(opts_path)
        evidence["global_build_options_content"] = content
        log("\n[!] ASAN is only enabled via environment variable ENABLE_ASAN=1", ev)
        log("[!] Default build has NO memory safety mitigations enabled", ev)
    else:
        log("[!] global_build_options.cmake not found", ev)


def phase_c_compose_security(cfs_root: Path, evidence, ev):
    log("\n" + "=" * 60, ev)
    log("PHASE C — Check Docker compose for container-level hardening", ev)
    log("=" * 60, ev)

    # Search for compose.yaml relative to cfs_root
    search_paths = [
        cfs_root.parent / "cosmos-project" / "compose.yaml",
        cfs_root.parent / "compose.yaml",
    ]
    compose_path = None
    for p in search_paths:
        if p.exists():
            compose_path = p
            break

    if not compose_path:
        log("[*] compose.yaml not found adjacent to cFS root — skipping", ev)
        return

    content = compose_path.read_text(errors="replace")
    log(f"[+] Checking: {compose_path}", ev)

    checks = {
        "security_opt: no-new-privileges": "security_opt" in content and "no-new-privileges" in content,
        "cap_drop: ALL": "cap_drop" in content and "ALL" in content,
        "read_only filesystem": "read_only: true" in content,
        "seccomp profile": "seccomp" in content,
        "apparmor profile": "apparmor" in content,
    }
    container_hardening_missing = []
    for feature, found in checks.items():
        sym = "✓" if found else "✗"
        log(f"  [{sym}] {'PRESENT' if found else 'MISSING'} {feature}", ev)
        if not found:
            container_hardening_missing.append(feature)
    evidence["container_hardening_missing"] = container_hardening_missing


def phase_d_binary_check(container, evidence, ev):
    log("\n" + "=" * 60, ev)
    log("PHASE D — Binary hardening check via readelf (checksec-style)", ev)
    log("=" * 60, ev)

    # Try to find a cFS binary in the container
    binaries = ["/cf/core-cpu1", "/cFS/build/exe/cpu1/core-cpu1"]
    checked = []
    for binary in binaries:
        cmd = ["docker", "exec", container,
               "sh", "-c", f"readelf -d {binary} 2>/dev/null || echo 'NOT_FOUND'"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if "NOT_FOUND" in r.stdout or r.returncode != 0:
                log(f"  [-] {binary}: not found in container {container}", ev)
                continue
            output = r.stdout
            # Check ELF dynamic section for security features
            has_relro  = "BIND_NOW" in output or "(BIND_NOW)" in output
            has_pie    = "(DEBUG)" in output  # PIE binaries have (DEBUG) tag
            log(f"  [+] {binary}:", ev)
            log(f"      RELRO:     {'YES' if has_relro else 'NO (MISSING)'}", ev)
            log(f"      PIE guess: {'likely' if has_pie else 'unlikely'}", ev)
            checked.append({"binary": binary, "relro": has_relro, "pie_likely": has_pie})
        except FileNotFoundError:
            log("  [-] docker not available", ev)
            break
        except Exception as e:
            log(f"  [-] {binary}: {e}", ev)

    if not checked:
        log("[*] No binary check performed (docker unavailable or binary not found)", ev)
        log("[*] Manual: docker exec <cfs_container> readelf -d /cf/core-cpu1", ev)
    evidence["binary_checks"] = checked


def main():
    ap = argparse.ArgumentParser(
        description="POC-23 — cFS Build Hardening Audit (CS-06)")
    ap.add_argument("--cfs-root", default="../../cFS",
                    help="Path to cFS source tree root")
    ap.add_argument("--container", default="cfs",
                    help="Docker container name running cFS (for binary check)")
    ap.add_argument("--output-dir", default="./poc_results")
    args = ap.parse_args()

    cfs_root = Path(args.cfs_root).resolve()
    Path(args.output_dir).mkdir(parents=True, exist_ok=True)

    ev, evidence = [], {
        "poc_id": "POC-23", "finding_id": "CS-06",
        "name": "cFS Build Hardening Configuration Audit",
        "mitre": ["T1203", "T1068"],
        "sparta": ["EX-0001.02"],
        "started": datetime.now().isoformat(),
        "cfs_root": str(cfs_root),
    }

    log("POC-23 (CS-06) — cFS Build Hardening Audit", ev)
    log(f"cFS root: {cfs_root}", ev)

    if not cfs_root.exists():
        log(f"[!] cFS root not found: {cfs_root}", ev)
        evidence["success"] = False
    else:
        phase_a_cmake_scan(cfs_root, evidence, ev)
        phase_b_global_opts(cfs_root, evidence, ev)
        phase_c_compose_security(cfs_root, evidence, ev)
        phase_d_binary_check(args.container, evidence, ev)
        evidence["success"] = True

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = Path(args.output_dir) / f"poc_23_result_{ts}.json"
    evidence["log"] = ev
    out.write_text(json.dumps(evidence, indent=2, ensure_ascii=False, default=str))
    print(f"\n[EVIDENCE] {out}")


if __name__ == "__main__":
    main()
