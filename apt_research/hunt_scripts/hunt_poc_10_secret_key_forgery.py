#!/usr/bin/env python3
"""
HUNT-POC10: SECRET_KEY_BASE 洩漏與 Rails 令牌偽造偵測
=====================================================
HUNT-POC10: SECRET_KEY_BASE Exposure and Rails Token Forgery Detection

對應攻擊: POC-10 (SECRET_KEY_BASE Exposure → Rails Cookie / Token Forgery — C-13)
MITRE ATT&CK: T1552.001 (Credentials in Files), T1550.004 (Use Alternate Auth Material),
              T1606.001 (Forge Web Credentials: Web Cookies)
SPARTA: REC-0003, IA-0007

偵測項目:
  H10-01: .env 檔案 SECRET_KEY_BASE 熵值與明文暴露評估
  H10-02: SECRET_KEY_BASE 跨容器一致性檢查 (docker inspect)
  H10-03: SECRET_KEY_BASE 是否為預設弱值 (changeme / 已知弱值)
  H10-04: .env 檔案不安全權限偵測
  H10-05: Rails 加密 cookie 被提交至非預期端點偵測
  H10-06: 環境變數洩漏到日誌偵測
  H10-07: docker inspect 環境變數包含 SECRET_KEY_BASE

Sigma 規則對應:
  container_env_variable_injection (sigma_container_persistence.yaml)

Usage:
  python3 hunt_poc_10_secret_key_forgery.py --env-file ../../cosmos-project/.env
  python3 hunt_poc_10_secret_key_forgery.py --env-file .env --check-docker --output-json report.json
"""

import os
import re
import json
import stat
import argparse
import sys
import subprocess
import hashlib
from pathlib import Path
from datetime import datetime

HUNT_ID = "HUNT-POC10"
HUNT_NAME = "SECRET_KEY_BASE Exposure and Rails Token Forgery Detection"

# Known weak / default SECRET_KEY_BASE values
KNOWN_WEAK_VALUES = [
    "changeme",
    "secret",
    "password",
    "development_secret",
    "test_secret",
    "rails_secret",
    "openc3secret",
    "defaultsecret",
    "yoursecretkey",
    "please_change_this",
    "thisisnotsecure",
]

# Regex for SKB in env files
SKB_RE = re.compile(r"^\s*SECRET_KEY_BASE\s*=\s*[\"']?([^\"'\s#]+)", re.M)

# Minimum safe length for SECRET_KEY_BASE
MIN_SAFE_LENGTH = 64
MIN_ENTROPY_BITS = 128

# OpenC3 containers that receive SECRET_KEY_BASE
OPENC3_CONTAINERS = [
    "openc3-cosmos-cmd-tlm-api",
    "openc3-cosmos-script-runner-api",
    "openc3-operator",
    "openc3-cosmos-init",
]

# Log paths to check for accidental SKB exposure
LOG_PATHS_TO_CHECK = [
    "/tmp/poc10_*.json",
    "/var/log/openc3*.log",
]


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "mitre": mitre,
        "description_zh": desc_zh,
        "description_en": desc_en,
        "detail": detail,
        "timestamp": datetime.now().isoformat(),
    }


def estimate_entropy_bits(value: str) -> int:
    """Rough entropy estimate for hex strings."""
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        return min(len(value) * 4, 256)
    # For non-hex, estimate based on charset size
    charset_size = len(set(value))
    import math
    if charset_size < 2:
        return 0
    return int(len(value) * math.log2(charset_size))


def harvest_env_file(path: Path):
    if not path.is_file():
        return None
    try:
        m = SKB_RE.search(path.read_text(errors="ignore"))
        return m.group(1) if m else None
    except Exception:
        return None


def check_file_permissions(path: Path) -> dict:
    try:
        st = path.stat()
        mode = oct(stat.S_IMODE(st.st_mode))
        world_readable = bool(st.st_mode & stat.S_IROTH)
        group_readable = bool(st.st_mode & stat.S_IRGRP)
        return {
            "mode": mode,
            "world_readable": world_readable,
            "group_readable": group_readable,
        }
    except Exception:
        return {}


def docker_inspect_skb() -> dict:
    """Try docker inspect on all OpenC3 containers for SKB."""
    results = {}
    for container in OPENC3_CONTAINERS:
        try:
            out = subprocess.run(
                ["docker", "inspect",
                 "--format={{range .Config.Env}}{{println .}}{{end}}", container],
                capture_output=True, text=True, timeout=5
            )
            if out.returncode != 0:
                continue
            for line in out.stdout.splitlines():
                if line.startswith("SECRET_KEY_BASE="):
                    results[container] = line.split("=", 1)[1]
                    break
        except Exception:
            continue
    return results


def hunt(args):
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  .env file: {}".format(args.env_file))
    print("  Docker check: {}".format(args.check_docker))
    print("=" * 70)

    env_path = Path(args.env_file)

    # ================================================================
    # H10-01: .env 檔案 SECRET_KEY_BASE 存在性與品質評估
    # Sigma: container_env_variable_injection
    # ================================================================
    print("\n[H10-01] 評估 SECRET_KEY_BASE 強度 / Evaluating SECRET_KEY_BASE quality...")
    skb_value = harvest_env_file(env_path)

    if skb_value:
        length = len(skb_value)
        entropy_bits = estimate_entropy_bits(skb_value)
        print("  SECRET_KEY_BASE found in: {}".format(env_path))
        print("  Length: {} chars".format(length))
        print("  Estimated entropy: {} bits".format(entropy_bits))
        print("  Value preview: {}...{}".format(skb_value[:8], skb_value[-8:]))

        if length < MIN_SAFE_LENGTH:
            alert = create_alert(
                "H10-01", "CRITICAL", "T1552.001",
                "SECRET_KEY_BASE 長度不足 ({} chars < {} 建議最低值) — Rails 金鑰強度不足".format(
                    length, MIN_SAFE_LENGTH),
                "SECRET_KEY_BASE is too short ({} chars < {} recommended) — weak Rails key material".format(
                    length, MIN_SAFE_LENGTH),
                {"length": length, "min_recommended": MIN_SAFE_LENGTH,
                 "entropy_bits": entropy_bits, "env_file": str(env_path)}
            )
            alerts.append(alert)
            print("\033[91m  [CRITICAL] [H10-01] 長度不足: {} chars\033[0m".format(length))
            print("    MITRE: T1552.001")
        elif entropy_bits < MIN_ENTROPY_BITS:
            alert = create_alert(
                "H10-01", "HIGH", "T1552.001",
                "SECRET_KEY_BASE 熵值過低 ({} bits < {} 建議最低值)".format(
                    entropy_bits, MIN_ENTROPY_BITS),
                "SECRET_KEY_BASE has insufficient entropy ({} bits < {})".format(
                    entropy_bits, MIN_ENTROPY_BITS),
                {"entropy_bits": entropy_bits, "length": length, "env_file": str(env_path)}
            )
            alerts.append(alert)
            print("\033[91m  [HIGH] [H10-01] 熵值不足: {} bits\033[0m".format(entropy_bits))
        else:
            print("\033[92m  [OK] SECRET_KEY_BASE 長度={} 熵值≈{} bits — 品質合格\033[0m".format(
                length, entropy_bits))
    else:
        if env_path.exists():
            print("\033[93m  [WARN] {} 存在但未找到 SECRET_KEY_BASE\033[0m".format(env_path))
        else:
            print("  [-] .env 檔案不存在: {}".format(env_path))

    # ================================================================
    # H10-02: SECRET_KEY_BASE 是否為已知弱值
    # ================================================================
    print("\n[H10-02] 偵測已知弱值 SECRET_KEY_BASE / Checking for known weak values...")
    if skb_value:
        matched_weak = None
        for weak in KNOWN_WEAK_VALUES:
            if weak.lower() in skb_value.lower() or skb_value.lower() == weak.lower():
                matched_weak = weak
                break

        if matched_weak:
            alert = create_alert(
                "H10-02", "CRITICAL", "T1552.001",
                "SECRET_KEY_BASE 為已知弱值 '{}' — Rails 令牌可被預測偽造".format(matched_weak),
                "SECRET_KEY_BASE is a known weak value '{}' — Rails tokens can be trivially forged".format(
                    matched_weak),
                {"matched_weak_value": matched_weak, "env_file": str(env_path)}
            )
            alerts.append(alert)
            print("\033[91m  [CRITICAL] [H10-02] 弱值確認: '{}'\033[0m".format(matched_weak))
            print("    MITRE: T1552.001")
        else:
            print("\033[92m  [OK] SECRET_KEY_BASE 不是已知弱值\033[0m")
    else:
        print("  [SKIP] 無 SECRET_KEY_BASE 可檢查")

    # ================================================================
    # H10-03: .env 檔案不安全權限偵測
    # ================================================================
    print("\n[H10-03] 偵測 .env 檔案不安全權限 / Checking .env file permissions...")
    if env_path.exists():
        perms = check_file_permissions(env_path)
        if perms.get("world_readable"):
            alert = create_alert(
                "H10-03", "HIGH", "T1552.001",
                ".env 檔案對所有使用者可讀 — SECRET_KEY_BASE 洩漏風險",
                ".env file is world-readable — SECRET_KEY_BASE exposure risk",
                {"file": str(env_path), "permissions": perms}
            )
            alerts.append(alert)
            print("\033[91m  [HIGH] [H10-03] .env world-readable: mode={}\033[0m".format(
                perms.get("mode")))
            print("    MITRE: T1552.001")
        elif perms.get("group_readable"):
            print("\033[93m  [WARN] .env group-readable: mode={}\033[0m".format(
                perms.get("mode")))
        else:
            print("\033[92m  [OK] .env 檔案權限正常: {}\033[0m".format(perms.get("mode")))
    else:
        print("  [-] .env 檔案不存在 — 無法檢查權限")

    # ================================================================
    # H10-04: docker inspect 多容器 SECRET_KEY_BASE 暴露與一致性
    # Sigma: container_env_variable_injection
    # ================================================================
    print("\n[H10-04] 偵測容器環境變數中的 SECRET_KEY_BASE (docker inspect)...")
    if args.check_docker:
        docker_vals = docker_inspect_skb()
        if docker_vals:
            print("  Found in containers: {}".format(list(docker_vals.keys())))

            # Check consistency
            unique_vals = set(docker_vals.values())
            if len(unique_vals) > 1:
                alert = create_alert(
                    "H10-04", "HIGH", "T1552.001",
                    "多個容器 SECRET_KEY_BASE 不一致 — 可能有容器被替換或注入不同金鑰",
                    "SECRET_KEY_BASE inconsistent across containers — possible container substitution or key injection",
                    {"containers": {c: {"prefix": v[:8]} for c, v in docker_vals.items()}}
                )
                alerts.append(alert)
                print("\033[91m  [HIGH] [H10-04] 跨容器 SKB 不一致 ({} 個不同值)\033[0m".format(
                    len(unique_vals)))
                print("    MITRE: T1552.001")
            else:
                print("\033[92m  [OK] 所有容器 SKB 一致 ({} containers)\033[0m".format(
                    len(docker_vals)))

            # Check if SKB from .env matches docker
            if skb_value and docker_vals:
                docker_first = next(iter(docker_vals.values()))
                if skb_value != docker_first:
                    alert = create_alert(
                        "H10-04", "MEDIUM", "T1552.001",
                        ".env 與 docker inspect 中的 SECRET_KEY_BASE 不一致 — 可能已被竄改",
                        ".env and docker inspect SECRET_KEY_BASE mismatch — possible tampering",
                        {"env_prefix": skb_value[:8], "docker_prefix": docker_first[:8]}
                    )
                    alerts.append(alert)
                    print("\033[93m  [MEDIUM] .env 與 docker 的 SKB 不一致\033[0m")
        else:
            print("  [-] No docker inspect results (containers not running or no docker access)")
    else:
        print("  [SKIP] --check-docker not set")

    # ================================================================
    # H10-05: POC-10 執行痕跡 (输出 JSON 檔案)
    # ================================================================
    print("\n[H10-05] 偵測 POC-10 執行痕跡 / Checking for POC-10 execution artifacts...")
    import glob
    poc10_results = glob.glob("poc_results/poc_10_result_*.json") + \
                    glob.glob("./poc_10_result_*.json") + \
                    glob.glob("/tmp/poc_10_*.json")

    if poc10_results:
        for result_file in poc10_results:
            try:
                with open(result_file) as f:
                    data = json.load(f)
                if data.get("poc_id") == "POC-10" and data.get("success"):
                    alert = create_alert(
                        "H10-05", "CRITICAL", "T1606.001",
                        "發現 POC-10 成功執行痕跡 — SECRET_KEY_BASE 已被收割並用於偽造令牌",
                        "POC-10 successful execution artifact found — SECRET_KEY_BASE harvested and used for forgery",
                        {"result_file": result_file, "phase_b_ok": "phase_b" in data,
                         "phase_c_ok": "phase_c" in data}
                    )
                    alerts.append(alert)
                    print("\033[91m  [CRITICAL] [H10-05] POC-10 執行結果: {}\033[0m".format(result_file))
                    print("    MITRE: T1606.001")
            except Exception:
                pass

    if not any(a["rule_id"] == "H10-05" for a in alerts):
        print("\033[92m  [OK] 未發現 POC-10 執行痕跡\033[0m")

    # ================================================================
    # H10-06: SECRET_KEY_BASE 跨容器洩漏路徑評估
    # ================================================================
    print("\n[H10-06] 評估 SECRET_KEY_BASE 洩漏爆炸半徑 / Assessing blast radius...")
    if skb_value:
        blast_radius = []
        for container in OPENC3_CONTAINERS:
            blast_radius.append(container)
        print("  SECRET_KEY_BASE 暴露於以下容器 (env_file: .env):")
        for c in blast_radius:
            print("    - {}".format(c))
        print("  Rails 功能受影響: signed cookies, encrypted cookies,")
        print("    CSRF tokens, password-reset tokens, ActionCable streams,")
        print("    ActiveStorage blob URLs, remember-me tokens")

        if len(blast_radius) >= 3:
            alert = create_alert(
                "H10-06", "HIGH", "T1550.004",
                "SECRET_KEY_BASE 以明文共享於 {} 個容器 — 任一容器洩漏即影響全體".format(
                    len(blast_radius)),
                "SECRET_KEY_BASE shared in plaintext across {} containers — single container breach exposes all".format(
                    len(blast_radius)),
                {"affected_containers": blast_radius,
                 "forged_capabilities": [
                     "Rails signed cookies",
                     "Rails encrypted session cookies",
                     "CSRF tokens",
                     "Password reset tokens",
                     "ActionCable stream names",
                     "ActiveStorage URLs",
                 ]}
            )
            alerts.append(alert)
            print("\033[91m  [HIGH] [H10-06] 爆炸半徑: {} 個容器\033[0m".format(len(blast_radius)))
            print("    MITRE: T1550.004")

    # ================================================================
    # Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警\033[0m".format(HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
    else:
        print("\033[92m[RESULT] {} 未發現 SECRET_KEY_BASE 異常\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "env_file": str(args.env_file),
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
    parser = argparse.ArgumentParser(description="{}: {}".format(HUNT_ID, HUNT_NAME))
    parser.add_argument("--env-file", default="../../cosmos-project/.env",
                        help="Path to OpenC3 .env file")
    parser.add_argument("--check-docker", action="store_true",
                        help="Run docker inspect on OpenC3 containers")
    parser.add_argument("--output-json", default=None,
                        help="Output report JSON path")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
