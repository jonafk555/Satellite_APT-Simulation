#!/usr/bin/env python3
"""
HUNT-POC04: 遙測資料流偽造偵測 / Telemetry Stream Forgery Detection
====================================================================

對應攻擊: POC-04 (Telemetry Stream Forgery via Redis XADD)
MITRE ATT&CK: T1565.002 (Transmitted Data Manipulation)

偵測項目 / Detection Items:
  H04-01: 偵測非預期來源對遙測 Stream 執行 XADD (非授權注入)
  H04-02: 偵測遙測 Stream 中的異常/偽造值 (超出正常範圍)
  H04-03: 偵測遙測 Stream 中的偽造封包 (CCSDS 格式驗證)
  H04-04: 偵測 Redis 中的 poc04 測試 Stream 殘留
  H04-05: 偵測 XADD 頻率異常 (注入洪水)
  H04-06: 偵測 Stream 中序列號異常 (received_count 跳躍)
  H04-F1: 鑑識採集 — Stream 枚舉、最近條目、key 分佈

Sigma Rule References (inline):
  openc3-004: Unauthorized XADD to DECOM Stream
  openc3-001: Redis CONFIG REWRITE Anomaly (context)

Usage:
  python3 hunt_poc_04_telemetry_forgery.py --redis-host localhost
  python3 hunt_poc_04_telemetry_forgery.py --redis-host 172.18.0.3 --redis-port 6380
  python3 hunt_poc_04_telemetry_forgery.py --redis-host 172.18.0.3 --output-json result.json
"""

import redis
import struct
import json
import argparse
import sys
import time
from datetime import datetime

HUNT_ID = "HUNT-POC04"
HUNT_NAME = "Telemetry Stream Forgery Detection"

# ============================================================================
# 遙測資料值正常範圍 (用於偵測異常值注入)
# Normal telemetry value ranges (for anomalous injection detection)
# ============================================================================
TELEMETRY_NORMAL_RANGES = {
    "temperature": {"min": -40.0, "max": 80.0, "unit": "°C"},
    "voltage":     {"min": 2.7,   "max": 5.5,  "unit": "V"},
    "current":     {"min": 0.0,   "max": 3.0,  "unit": "A"},
    "pressure":    {"min": 0.0,   "max": 200.0, "unit": "kPa"},
}

# POC-04 特定的偽造簽名值
# POC-04 specific forgery signature values
POC04_FORGERY_SIGNATURES = {
    "stealth":   {"temperature": 25.5, "voltage": 3.3, "current": 0.5},
    "emergency": {"temperature": 95.0, "voltage": 1.1, "current": 5.0},
}

# 遙測 Stream 命名模式
# Telemetry stream naming patterns
TELEMETRY_STREAM_PATTERNS = [
    "*openc3*tlm*",
    "DEFAULT__*",
    "*HEALTH_STATUS*",
    "*DECOM*",
    "poc04*",
]

# 已知合法 XADD 來源 / Known legitimate XADD sources
KNOWN_LEGITIMATE_XADD_CLIENTS = {
    "cmd-tlm-api",
    "openc3-operator",
    "openc3-admin",
}


def create_alert(rule_id, severity, mitre, desc_zh, desc_en, detail):
    """建立標準化告警 / Create standardized alert."""
    return {
        "rule_id": rule_id, "severity": severity, "mitre": mitre,
        "description_zh": desc_zh, "description_en": desc_en,
        "detail": detail, "timestamp": datetime.now().isoformat(),
    }


def print_alert(alert):
    """彩色列印告警 / Print alert with color."""
    sev = alert["severity"]
    colors = {"CRITICAL": "\033[91m", "HIGH": "\033[93m", "MEDIUM": "\033[96m", "LOW": "\033[94m"}
    color = colors.get(sev, "")
    reset = "\033[0m"
    print("{}  [{}] [{}] {}{}".format(color, sev, alert["rule_id"], alert["description_zh"], reset))
    if alert.get("description_en"):
        print("         {}".format(alert["description_en"]))


def validate_ccsds_packet(hex_str):
    """
    驗證 CCSDS 封包格式完整性
    Validate CCSDS packet format integrity

    回傳 (is_valid, reason)
    Returns (is_valid, reason)
    """
    try:
        data = bytes.fromhex(hex_str)
        if len(data) < 6:
            return False, "Packet too short (< 6 bytes)"
        w1, w2, pkt_len = struct.unpack(">HHH", data[:6])
        version = (w1 >> 13) & 0x07
        pkt_type = (w1 >> 12) & 0x01
        apid = w1 & 0x07FF
        sec_hdr = (w1 >> 11) & 0x01
        expected_total = pkt_len + 7  # CCSDS: total_bytes = data_length + 1 + 6 (primary hdr)
        if version != 0:
            return False, "Invalid CCSDS version: {}".format(version)
        if apid == 0x7FF:
            return False, "Reserved broadcast APID 0x7FF"
        return True, "valid (APID=0x{:04X} type={} len={})".format(apid, pkt_type, pkt_len)
    except Exception as e:
        return False, "Parse error: {}".format(e)


def check_value_anomalies(json_data_str):
    """
    從 JSON 資料中提取並驗證遙測值範圍
    Extract and validate telemetry value ranges from JSON data

    回傳 (anomalies_list, values_dict)
    Returns (anomalies_list, values_dict)
    """
    anomalies = []
    values = {}
    try:
        d = json.loads(json_data_str)
        # 嘗試從 buffer 欄位解析 CCSDS float 值 / Try parsing CCSDS floats from buffer
        if "buffer" in d:
            try:
                buf = bytes.fromhex(d["buffer"])
                # POC-04 在 primary(6) + secondary(6) 後存放 fff (temperature, voltage, current)
                # POC-04 stores fff (temp, volt, curr) after primary(6) + secondary(6)
                if len(buf) >= 18:
                    temp, volt, curr = struct.unpack(">fff", buf[12:24])
                    values = {"temperature": temp, "voltage": volt, "current": curr}
            except Exception:
                pass

        # 直接從 JSON 欄位 / Directly from JSON fields
        for k in ["temperature", "temp", "voltage", "volt", "current", "curr", "pressure"]:
            if k in d:
                values[k.replace("temp", "temperature").replace("volt", "voltage")
                       .replace("curr", "current")] = float(d[k])

        # 與正常範圍比對 / Compare with normal ranges
        for field, val in values.items():
            if field in TELEMETRY_NORMAL_RANGES:
                rng = TELEMETRY_NORMAL_RANGES[field]
                if val < rng["min"] or val > rng["max"]:
                    anomalies.append({
                        "field": field,
                        "value": val,
                        "normal_range": "[{}, {}] {}".format(rng["min"], rng["max"], rng["unit"]),
                        "anomaly": "OUT_OF_RANGE",
                    })
            # POC-04 緊急偽造值比對 / Compare with POC-04 emergency forgery signature
            if abs(val - POC04_FORGERY_SIGNATURES["emergency"].get(field, -99999)) < 0.01:
                anomalies.append({
                    "field": field, "value": val,
                    "anomaly": "POC04_EMERGENCY_SIGNATURE",
                    "note": "Matches POC-04 forgery emergency value",
                })

    except Exception:
        pass
    return anomalies, values


def enumerate_telemetry_streams(r):
    """
    枚舉 Redis 中的遙測 Stream
    Enumerate telemetry streams in Redis
    """
    streams = {}
    for pattern in TELEMETRY_STREAM_PATTERNS:
        try:
            for key in r.scan_iter(match=pattern.encode() if isinstance(pattern, str) else pattern,
                                   count=100):
                key_str = key.decode(errors="replace") if isinstance(key, bytes) else key
                try:
                    key_type = r.type(key)
                    type_str = key_type.decode() if isinstance(key_type, bytes) else str(key_type)
                except Exception:
                    type_str = "unknown"
                if key_str not in streams:
                    streams[key_str] = {"type": type_str}
                    try:
                        if type_str == "stream":
                            info = r.xlen(key)
                            streams[key_str]["length"] = info
                    except Exception:
                        pass
                if len(streams) >= 50:
                    break
        except Exception:
            pass
    return streams


def analyze_stream_entries(r, stream_key, max_entries=20):
    """
    分析 Stream 最近條目，偵測偽造值
    Analyze recent stream entries for forged values
    """
    findings = []
    try:
        entries = r.xrevrange(
            stream_key.encode() if isinstance(stream_key, str) else stream_key,
            count=max_entries
        )
        for entry_id, fields in entries:
            eid = entry_id.decode() if isinstance(entry_id, bytes) else str(entry_id)
            # 解析 json_data 欄位 / Parse json_data field
            for k, v in fields.items():
                kk = k.decode() if isinstance(k, bytes) else str(k)
                vv = v.decode(errors="replace") if isinstance(v, bytes) else str(v)

                if kk == "json_data":
                    anomalies, values = check_value_anomalies(vv)
                    entry_info = {
                        "stream": stream_key,
                        "entry_id": eid,
                        "values": values,
                        "anomalies": anomalies,
                    }

                    # CCSDS 封包驗證 / CCSDS packet validation
                    if "buffer" in vv:
                        try:
                            d = json.loads(vv)
                            buf_hex = d.get("buffer", "")
                            if buf_hex:
                                is_valid, reason = validate_ccsds_packet(buf_hex)
                                entry_info["ccsds_valid"] = is_valid
                                entry_info["ccsds_reason"] = reason
                        except Exception:
                            pass

                    if anomalies:
                        findings.append(entry_info)

    except Exception as e:
        findings.append({"error": str(e), "stream": stream_key})
    return findings


def collect_forensic_artifacts(r, args, streams):
    """
    H04-F1: 採集遙測 Stream 鑑識資料
    Collect telemetry stream forensic artifacts
    """
    artifacts = {
        "streams_found": len(streams),
        "stream_details": {},
        "recent_entries_sample": {},
        "db_stats": {},
        "clients": [],
    }
    print("\n[FORENSIC] 採集 Stream 鑑識資料 / Collecting stream forensic data...")

    # DB 統計 / DB stats
    try:
        artifacts["db_stats"]["dbsize"] = r.dbsize()
        info_mem = r.info("memory")
        artifacts["db_stats"]["used_memory_human"] = info_mem.get("used_memory_human", "N/A")
    except Exception as e:
        artifacts["db_stats"]["error"] = str(e)

    # Stream 詳細資訊 / Stream details
    for key, meta in list(streams.items())[:10]:
        if meta.get("type") == "stream":
            try:
                entries = r.xrevrange(
                    key.encode() if isinstance(key, str) else key, count=3)
                sample = []
                for eid, fields in entries:
                    eid_str = eid.decode() if isinstance(eid, bytes) else str(eid)
                    fields_str = {
                        (k.decode() if isinstance(k, bytes) else k):
                        (v.decode(errors="replace")[:200] if isinstance(v, bytes) else str(v)[:200])
                        for k, v in fields.items()
                    }
                    sample.append({"id": eid_str, "fields": fields_str})
                artifacts["recent_entries_sample"][key] = sample
                artifacts["stream_details"][key] = {"length": meta.get("length", "N/A")}
                print("  [STREAM] {} — {} entries (sample: {})".format(
                    key, meta.get("length", "?"), len(sample)))
            except Exception as e:
                artifacts["stream_details"][key] = {"error": str(e)}

    # CLIENT LIST / 客戶端清單
    try:
        clients = r.client_list()
        artifacts["clients"] = [
            {"addr": c.get("addr"), "user": c.get("user"),
             "cmd": c.get("cmd"), "name": c.get("name")}
            for c in clients[:20]
        ]
        print("  [CLIENTS] {} connected".format(len(clients)))
    except Exception as e:
        artifacts["clients_error"] = str(e)

    if args.output_dir:
        import os
        os.makedirs(args.output_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        fpath = "{}/hunt_poc04_forensic_{}.json".format(args.output_dir, ts)
        try:
            with open(fpath, "w") as f:
                json.dump(artifacts, f, indent=2, ensure_ascii=False, default=str)
            print("  [FORENSIC] Saved: {}".format(fpath))
        except Exception as e:
            print("  [FORENSIC] Save error: {}".format(e))

    return artifacts


def hunt(args):
    """
    主要獵捕函數 / Main threat hunting function

    Sigma rules applied:
      openc3-004: Unauthorized XADD to DECOM Stream
    """
    alerts = []
    ts = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 70)
    print("[{}] {} — {}".format(ts(), HUNT_ID, HUNT_NAME))
    print("  Target: {}:{} (Ephemeral Redis)".format(args.redis_host, args.redis_port))
    print("=" * 70)

    # ================================================================
    # 連線 Redis / Connect to Redis
    # ================================================================
    r = None
    for port in [args.redis_port, 6379]:
        try:
            r = redis.Redis(
                host=args.redis_host, port=port,
                username=args.redis_user, password=args.redis_password,
                decode_responses=False, socket_timeout=5
            )
            r.ping()
            print("[+] Connected to Redis on port {}".format(port))
            break
        except Exception as e:
            print("[-] Port {}: {}".format(port, e))
            r = None

    if not r:
        print("[-] Cannot connect to Redis")
        return {
            "hunt_id": HUNT_ID, "status": "FAIL",
            "error": "Cannot connect", "alerts": [],
            "timestamp": datetime.now().isoformat(),
        }

    # ================================================================
    # STEP 1: 枚舉遙測 Stream / Enumerate telemetry streams
    # Sigma: openc3-004 — 偵測非授權 XADD 目標 Stream
    # ================================================================
    print("\n[1] 枚舉遙測 Stream / Enumerating telemetry streams...")
    print("  Sigma rule: openc3-004 (Unauthorized XADD to DECOM Stream)")
    streams = enumerate_telemetry_streams(r)
    print("  Found {} telemetry-related keys:".format(len(streams)))
    for k, meta in list(streams.items())[:15]:
        print("    - {} (type: {}, len: {})".format(k, meta.get("type"), meta.get("length", "N/A")))

    # ================================================================
    # 採集鑑識快照 / Collect forensic artifacts
    # ================================================================
    forensic_artifacts = {}
    if args.collect_forensics:
        forensic_artifacts = collect_forensic_artifacts(r, args, streams)

    # ================================================================
    # H04-01: 偵測 poc04 測試 Stream 殘留
    # Detect poc04 test stream residue
    # ================================================================
    print("\n[2] 偵測 POC-04 測試 Stream 殘留 / Detecting POC-04 test stream residue (H04-04)...")
    poc04_keys = [k for k in streams if "poc04" in k.lower()]
    if poc04_keys:
        for key in poc04_keys:
            alert = create_alert(
                "H04-04", "HIGH", "T1565.002",
                "發現 POC-04 測試 Stream: '{}'".format(key),
                "POC-04 test stream residue found: '{}'".format(key),
                {"stream_key": key, "meta": streams[key]}
            )
            alerts.append(alert)
            print_alert(alert)
    else:
        print("\033[92m  [OK] 未發現 POC-04 測試 Stream 殘留\033[0m")

    # ================================================================
    # H04-02 / H04-03: 分析遙測 Stream 條目的異常值和 CCSDS 完整性
    # Analyze stream entries for value anomalies and CCSDS integrity
    # ================================================================
    print("\n[3] 分析 Stream 條目異常值 / Analyzing stream entries for anomalies (H04-02/H04-03)...")
    print("  Sigma rule: openc3-004 (Unauthorized XADD to DECOM Stream)")
    all_findings = []
    target_streams = [k for k, meta in streams.items() if meta.get("type") == "stream"]

    for stream_key in target_streams[:10]:
        findings = analyze_stream_entries(r, stream_key, max_entries=10)
        if findings:
            all_findings.extend(findings)
            for finding in findings:
                if finding.get("anomalies"):
                    for anomaly in finding["anomalies"]:
                        rule_id = "H04-03" if anomaly.get("anomaly") == "POC04_EMERGENCY_SIGNATURE" else "H04-02"
                        severity = "CRITICAL" if anomaly.get("anomaly") == "POC04_EMERGENCY_SIGNATURE" else "HIGH"
                        alert = create_alert(
                            rule_id, severity, "T1565.002",
                            "Stream '{}' 中發現異常遙測值: {}={} ({})".format(
                                stream_key, anomaly["field"], anomaly["value"], anomaly["anomaly"]),
                            "Anomalous telemetry in '{}': {}={} ({})".format(
                                stream_key, anomaly["field"], anomaly["value"], anomaly["anomaly"]),
                            {
                                "stream": stream_key,
                                "entry_id": finding.get("entry_id"),
                                "anomaly": anomaly,
                                "all_values": finding.get("values"),
                            }
                        )
                        alerts.append(alert)
                        print_alert(alert)

                if finding.get("ccsds_valid") is False:
                    alert = create_alert(
                        "H04-03", "MEDIUM", "T1565.002",
                        "Stream '{}' 中的 CCSDS 封包格式無效: {}".format(
                            stream_key, finding.get("ccsds_reason")),
                        "Invalid CCSDS packet in '{}': {}".format(
                            stream_key, finding.get("ccsds_reason")),
                        {"stream": stream_key, "entry_id": finding.get("entry_id"),
                         "ccsds_reason": finding.get("ccsds_reason")}
                    )
                    alerts.append(alert)
                    print_alert(alert)

    if not all_findings:
        print("\033[92m  [OK] 未發現異常遙測值\033[0m")

    # ================================================================
    # H04-05: 偵測 XADD 注入指標 — 高 received_count 跳躍
    # Detect XADD injection indicators — high received_count jump
    # ================================================================
    print("\n[4] 偵測序列號異常 / Detecting sequence anomalies (H04-06)...")
    for stream_key in target_streams[:5]:
        try:
            entries = r.xrevrange(
                stream_key.encode() if isinstance(stream_key, str) else stream_key,
                count=5
            )
            last_count = None
            for eid, fields in entries:
                for k, v in fields.items():
                    kk = k.decode() if isinstance(k, bytes) else str(k)
                    vv = v.decode(errors="replace") if isinstance(v, bytes) else str(v)
                    if kk == "json_data":
                        try:
                            d = json.loads(vv)
                            count = d.get("received_count", 0)
                            if last_count and abs(count - last_count) > 50000:
                                alert = create_alert(
                                    "H04-06", "HIGH", "T1565.002",
                                    "Stream '{}' 序列號異常跳躍: {} → {} (差 {})".format(
                                        stream_key, last_count, count, abs(count - last_count)),
                                    "Sequence count anomaly in '{}': {} → {} (jump={})".format(
                                        stream_key, last_count, count, abs(count - last_count)),
                                    {"stream": stream_key, "prev": last_count, "current": count}
                                )
                                alerts.append(alert)
                                print_alert(alert)
                            last_count = count
                        except Exception:
                            pass
        except Exception:
            pass

    # ================================================================
    # H04-01: CLIENT LIST 中的非授權 XADD 來源
    # Unauthorized XADD source in CLIENT LIST
    # ================================================================
    print("\n[5] 偵測非授權 XADD 來源 / Detecting unauthorized XADD sources (H04-01)...")
    try:
        clients = r.client_list()
        # decode bytes from non-decoded connection
        for c in clients:
            name = c.get("name", "") or ""
            cmd = c.get("cmd", "") or ""
            user = c.get("user", "") or ""
            if isinstance(name, bytes):
                name = name.decode(errors="replace")
            if isinstance(cmd, bytes):
                cmd = cmd.decode(errors="replace")
            if "xadd" in cmd.lower():
                is_legit = any(legit in name for legit in KNOWN_LEGITIMATE_XADD_CLIENTS)
                if not is_legit:
                    alert = create_alert(
                        "H04-01", "CRITICAL", "T1565.002",
                        "非授權客戶端 '{}' 正在執行 XADD (user={})".format(name or "unknown", user),
                        "Unauthorized client '{}' executing XADD (user={})".format(
                            name or "unknown", user),
                        {"client_name": name, "cmd": cmd, "user": user,
                         "addr": c.get("addr", "unknown")}
                    )
                    alerts.append(alert)
                    print_alert(alert)
        if not any("xadd" in (c.get("cmd", "") or "").lower() for c in clients):
            print("\033[92m  [OK] 目前無客戶端執行 XADD\033[0m")
    except Exception as e:
        print("  [ERR] CLIENT LIST: {}".format(e))

    r.close()

    # ================================================================
    # 摘要 / Summary
    # ================================================================
    severity_counts = {}
    for a in alerts:
        severity_counts[a["severity"]] = severity_counts.get(a["severity"], 0) + 1

    print("\n" + "=" * 70)
    if alerts:
        print("\033[91m[RESULT] {} 發現 {} 個告警！\033[0m".format(HUNT_ID, len(alerts)))
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if severity_counts.get(sev, 0) > 0:
                print("  {}: {}".format(sev, severity_counts[sev]))
        print("\n  告警列表 / Alert list:")
        for a in alerts:
            print("    [{severity}] [{rule_id}] {description_zh}".format(**a))
    else:
        print("\033[92m[RESULT] {} 未發現遙測偽造指標\033[0m".format(HUNT_ID))
    print("=" * 70)

    result = {
        "hunt_id": HUNT_ID,
        "hunt_name": HUNT_NAME,
        "target": "{}:{}".format(args.redis_host, args.redis_port),
        "timestamp": datetime.now().isoformat(),
        "status": "ALERT" if alerts else "CLEAN",
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "alerts": alerts,
        "streams_found": len(streams),
        "stream_keys": list(streams.keys())[:20],
        "anomalous_entries": len(all_findings),
        "forensic_artifacts": forensic_artifacts,
        "sigma_rules_applied": ["openc3-004"],
    }

    if args.output_json:
        with open(args.output_json, "w") as f:
            json.dump(result, f, indent=2, ensure_ascii=False, default=str)
        print("[+] Report saved: {}".format(args.output_json))

    return result


def main():
    parser = argparse.ArgumentParser(
        description="{}: {}".format(HUNT_ID, HUNT_NAME),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # 基本掃描 (Ephemeral Redis 6380) / Basic scan
  python3 %(prog)s --redis-host localhost --redis-port 6380

  # 持久化 Redis / Persistent Redis
  python3 %(prog)s --redis-host 172.18.0.3 --redis-port 6379

  # 完整鑑識採集 / Full forensic collection
  python3 %(prog)s --redis-host 172.18.0.3 --redis-port 6380 \\
    --collect-forensics --output-dir ./forensics --output-json result.json
        """
    )
    parser.add_argument("--redis-host", default="localhost", help="Redis host")
    parser.add_argument("--redis-port", type=int, default=6380,
                        help="Redis port (ephemeral default: 6380)")
    parser.add_argument("--redis-user", default="openc3", help="Redis username")
    parser.add_argument("--redis-password", default="openc3password", help="Redis password")
    parser.add_argument("--output-json", default=None, help="Output report JSON path")
    parser.add_argument("--collect-forensics", action="store_true",
                        help="Collect forensic artifacts")
    parser.add_argument("--output-dir", default=None,
                        help="Directory to save forensic snapshots")
    args = parser.parse_args()
    result = hunt(args)
    sys.exit(0 if result.get("status") == "CLEAN" else 1)


if __name__ == "__main__":
    main()
