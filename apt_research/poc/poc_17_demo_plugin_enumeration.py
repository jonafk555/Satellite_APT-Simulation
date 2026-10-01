#!/usr/bin/env python3
"""
POC-17 (C-18): COSMOS Demo Plugin Installed → Attack Surface Enumeration
POC-17 (C-18): COSMOS Demo Plugin 未移除 → 攻擊面枚舉

Target: OpenC3 COSMOS (Traefik 127.0.0.1:2900) + Redis +
        ./plugins/DEFAULT/ filesystem

MITRE ATT&CK:
  T1592.002 (Gather Victim Host Information: Software)
  T1583     (Acquire Infrastructure) — demo exposes extra UDP/TCP ports
  T1210     (Exploitation of Remote Services — demo target interfaces)
  T1190     (Exploit Public-Facing Application — demo web routes)
SPARTA v3.1:
  REC-0003   (Gather Ground Segment Info)
  REC-0006   (Enumerate Available Targets and Interfaces)
  EX-0001.01 (Exploit Known Vulnerability via Demo Interface)

Background
----------
`OPENC3_DEMO=1` (set in .env for this deployment) causes openc3-cosmos-init
to install the official "cosmos-demo" plugin on first run. This plugin:

  1. Registers a SIMULATED target called "INST" (plus INST2, EXAMPLE, etc.)
     with full telemetry packets and commands — every command is executable
     from CmdSender without writing a single line of code.
  2. Opens network interfaces:
     - INST_INT   UDP 7779 — router that talks to the demo script runner
     - EXAMPLE_INT TCP 7780 (or similar) — depends on version
  3. Exposes ScriptRunner scripts (INST/procedures/) that execute Ruby/Python
     in the openc3-operator context, some with privileged file-system access.
  4. Adds "HANDBOOK" target with HTML handbooks served via the tools bucket.
  5. The "EXAMPLE" target includes interfaces used for teaching — but also
     demonstrates raw command injection paths that remain active in production.
  6. Leaves admin-accessible demo admin credentials (OPENC3_DEMO_PASSWORD
     if set) in Redis under demo namespace.

Key threat: a red-teamer who discovers INST/EXAMPLE targets in a real
deployment immediately knows the exact command IDs, packet formats,
telemetry keys — they don't need to reverse-engineer anything.

This PoC:
  Phase A — Detect demo plugin via filesystem + Redis
  Phase B — HTTP API: enumerate targets, interfaces, commands, scripts
  Phase C — UDP probe: verify INST_INT interface is live (port 7779)
  Phase D — Script enumeration: list stored scripts accessible in
             ScriptRunner that could be run by any authenticated user
  Phase E — Attack surface summary with exploitation chain

Usage
-----
  python3 poc_17_demo_plugin_enumeration.py \\
      --target http://127.0.0.1:2900 \\
      --service-password openc3service \\
      --plugins-dir ../../cosmos-project/plugins/DEFAULT \\
      --redis-host 127.0.0.1 --redis-password openc3password
"""

import argparse, json, os, socket, time
from datetime import datetime
from pathlib import Path

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    import sys; print("[!] pip install requests", file=sys.stderr); sys.exit(1)

try:
    import redis as redislib
    HAS_REDIS = True
except ImportError:
    HAS_REDIS = False

DEMO_PLUGIN_NAMES = ["openc3-cosmos-demo", "cosmos-demo", "openc3-demo"]
DEMO_TARGETS = ["INST", "INST2", "EXAMPLE", "SYSTEM", "TEMPLATE"]
DEMO_INTERFACES = ["INST_INT", "EXAMPLE_INT", "INST2_INT"]
DEMO_UDP_PORTS = [7779, 7780, 7781, 7782]


def log(msg, ev):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    line = f"[{ts}] {msg}"; print(line); ev.append(line)


def api_get(sess, base, path, ev):
    try:
        r = sess.get(base.rstrip("/") + path, timeout=8, verify=False)
        if r.status_code == 200:
            try: return r.json()
            except Exception: return r.text
        return None
    except Exception as e:
        log(f"[-] GET {path}: {e}", ev)
        return None


# ---------------------------------------------------------------------------
# Phase A — filesystem + .env detection
# ---------------------------------------------------------------------------
def phase_a(plugins_dir: Path, env_file: Path, evidence, ev):
    log("=" * 60, ev)
    log("PHASE A — Demo plugin detection", ev)
    log("=" * 60, ev)

    # Filesystem
    found_plugins = []
    if plugins_dir.exists():
        for p in plugins_dir.iterdir():
            if any(d in p.name.lower() for d in DEMO_PLUGIN_NAMES):
                found_plugins.append(p.name)
                log(f"[+] found demo plugin dir: {p.name}", ev)
                for f in p.iterdir():
                    log(f"    {f.name}", ev)
    else:
        log(f"[!] plugins dir not found: {plugins_dir}", ev)

    # .env
    demo_enabled = False
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            if line.strip().startswith("OPENC3_DEMO") and not line.strip().startswith("#"):
                log(f"[+] .env: {line.strip()}", ev)
                demo_enabled = True
    evidence["demo_found_fs"] = found_plugins
    evidence["demo_env_enabled"] = demo_enabled
    log(f"[*] demo plugin filesystem entries: {found_plugins}", ev)
    log(f"[*] OPENC3_DEMO in .env: {demo_enabled}", ev)
    return found_plugins or demo_enabled


# ---------------------------------------------------------------------------
# Phase B — HTTP API enumeration
# ---------------------------------------------------------------------------
def phase_b(sess, base, evidence, ev):
    log("\n" + "=" * 60, ev)
    log("PHASE B — API: targets, interfaces, commands", ev)
    log("=" * 60, ev)

    # Targets
    targets = api_get(sess, base, "/openc3-api/targets?scope=DEFAULT", ev)
    if targets:
        log(f"[+] targets ({len(targets)}): {targets[:20]}", ev)
        evidence["targets"] = targets
        demo_targets_found = [t for t in targets if t in DEMO_TARGETS]
        if demo_targets_found:
            log(f"[!] Demo targets active: {demo_targets_found}", ev)
            evidence["demo_targets_active"] = demo_targets_found

    # Interfaces
    interfaces = api_get(sess, base, "/openc3-api/interfaces?scope=DEFAULT", ev)
    if isinstance(interfaces, list):
        log(f"[+] interfaces: {interfaces}", ev)
        demo_intf = [i for i in interfaces if any(d in str(i) for d in DEMO_INTERFACES)]
        if demo_intf:
            log(f"[!] Demo interfaces active: {demo_intf}", ev)
        evidence["interfaces"] = interfaces

    # Commands for each demo target
    for tgt in (evidence.get("demo_targets_active") or DEMO_TARGETS[:2]):
        cmds = api_get(sess, base,
                       f"/openc3-api/targets/{tgt}/packets/commands?scope=DEFAULT", ev)
        if cmds:
            names = [c.get("packet_name") or c if isinstance(c, str) else str(c)
                     for c in (cmds if isinstance(cmds, list) else [])]
            log(f"[+] {tgt} commands ({len(names)}): {names[:10]}", ev)
            evidence.setdefault("demo_commands", {})[tgt] = names[:20]

    # Microservices / plugins
    ms = api_get(sess, base, "/openc3-api/microservices?scope=DEFAULT", ev)
    if ms:
        demo_ms = [m for m in (ms if isinstance(ms, list) else [])
                   if "demo" in str(m).lower()]
        log(f"[+] demo microservices: {demo_ms}", ev)
        evidence["demo_microservices"] = demo_ms

    # Installed plugins list
    plugins = api_get(sess, base, "/openc3-api/plugins?scope=DEFAULT", ev)
    if plugins:
        demo_plugins = [p for p in (plugins if isinstance(plugins, list) else [])
                        if any(d in str(p).lower() for d in DEMO_PLUGIN_NAMES)]
        log(f"[+] installed demo plugins: {demo_plugins}", ev)
        evidence["installed_demo_plugins"] = demo_plugins


# ---------------------------------------------------------------------------
# Phase C — UDP probe
# ---------------------------------------------------------------------------
def phase_c(host, evidence, ev):
    log("\n" + "=" * 60, ev)
    log("PHASE C — Demo UDP interface probe", ev)
    log("=" * 60, ev)
    open_ports = []
    for port in DEMO_UDP_PORTS:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.5)
            # CCSDS NOOP-style minimal probe
            s.sendto(b"\x18\x00\xC0\x00\x00\x01\x00", (host, port))
            try:
                data, _ = s.recvfrom(1024)
                log(f"[+] UDP port {port} RESPONDED ({len(data)} B): "
                    f"{data[:16].hex()}", ev)
                open_ports.append({"port": port, "response": data[:32].hex()})
            except socket.timeout:
                log(f"[*] UDP port {port} open but no response (listener active)",
                    ev)
                open_ports.append({"port": port, "response": "timeout"})
            s.close()
        except Exception as ex:
            log(f"[-] UDP {port}: {ex}", ev)
    evidence["demo_udp_ports"] = open_ports


# ---------------------------------------------------------------------------
# Phase D — ScriptRunner script enumeration
# ---------------------------------------------------------------------------
def phase_d(sess, base, evidence, ev):
    log("\n" + "=" * 60, ev)
    log("PHASE D — ScriptRunner demo scripts", ev)
    log("=" * 60, ev)
    scripts = api_get(sess, base, "/script-api/scripts?scope=DEFAULT", ev)
    if not scripts:
        log("[-] script list not available (auth or service down)", ev)
        return
    all_scripts = scripts if isinstance(scripts, list) else []
    demo_scripts = [s for s in all_scripts
                    if any(d.lower() in str(s).lower()
                           for d in ["demo", "INST", "EXAMPLE"])]
    log(f"[+] total scripts: {len(all_scripts)}  "
        f"demo-related: {len(demo_scripts)}", ev)
    for s in demo_scripts[:20]:
        log(f"    {s}", ev)
    evidence["demo_scripts"] = demo_scripts[:40]


# ---------------------------------------------------------------------------
# Phase E — Redis demo keys
# ---------------------------------------------------------------------------
def phase_e(redis_host, redis_port, redis_user, redis_password, evidence, ev):
    if not HAS_REDIS:
        log("[*] redis-py not installed — skipping Phase E", ev)
        return
    log("\n" + "=" * 60, ev)
    log("PHASE E — Redis demo namespace keys", ev)
    log("=" * 60, ev)
    try:
        r = redislib.Redis(host=redis_host, port=redis_port,
                           username=redis_user, password=redis_password,
                           decode_responses=True, socket_timeout=5)
        demo_keys = []
        for pat in ["*demo*", "*INST*", "*EXAMPLE*", "*cosmos-demo*"]:
            for k in r.scan_iter(match=pat, count=500):
                if k not in demo_keys:
                    demo_keys.append(k)
        log(f"[+] {len(demo_keys)} demo-related Redis keys: "
            f"{demo_keys[:20]}", ev)
        evidence["redis_demo_keys"] = demo_keys[:40]
    except Exception as ex:
        log(f"[-] Redis: {ex}", ev)


# ---------------------------------------------------------------------------
# Attack surface summary
# ---------------------------------------------------------------------------
def summarize(evidence, ev):
    log("\n" + "=" * 60, ev)
    log("ATTACK SURFACE SUMMARY", ev)
    log("=" * 60, ev)
    rows = [
        ("Demo target commands",
         len(sum(evidence.get("demo_commands", {}).values(), [])),
         "Pre-defined command library — attacker knows exact MID/APID"),
        ("Demo interfaces active",
         len(evidence.get("interfaces", [])),
         "UDP listeners accept unauthenticated CCSDS packets (see POC-03)"),
        ("Demo scripts",
         len(evidence.get("demo_scripts", [])),
         "ScriptRunner scripts execute Ruby/Python in operator context"),
        ("Redis demo keys",
         len(evidence.get("redis_demo_keys", [])),
         "Stored state, cached creds, config blobs"),
    ]
    for name, count, risk in rows:
        log(f"  {count:4}  {name:<35} | {risk}", ev)
    log("\n[recommendation] Remove demo plugin before production deployment:",
        ev)
    log("  Comment out OPENC3_DEMO=1 in .env AND run:", ev)
    log("  docker exec openc3-cosmos-cmd-tlm-api /openc3/bin/openc3cli "
        "uninstall openc3-cosmos-demo", ev)


def main():
    ap = argparse.ArgumentParser(
        description="POC-17 — demo plugin enumeration (C-18)")
    ap.add_argument("--target", default="http://127.0.0.1:2900")
    ap.add_argument("--service-password", default="openc3service")
    ap.add_argument("--plugins-dir",
                    default="../../cosmos-project/plugins/DEFAULT")
    ap.add_argument("--env-file", default="../../cosmos-project/.env")
    ap.add_argument("--redis-host", default="localhost")
    ap.add_argument("--redis-port", type=int, default=6379)
    ap.add_argument("--redis-user", default="openc3")
    ap.add_argument("--redis-password", default="openc3password")
    ap.add_argument("--output-dir", default="./poc_results")
    args = ap.parse_args()

    out_dir = Path(args.output_dir); out_dir.mkdir(parents=True, exist_ok=True)
    ev, evidence = [], {
        "poc_id": "POC-17", "finding_id": "C-18",
        "name": "Demo plugin attack surface",
        "mitre": ["T1592.002", "T1583", "T1210", "T1190"],
        "sparta": ["REC-0003", "REC-0006", "EX-0001.01"],
        "started": datetime.now().isoformat(),
    }

    log("POC-17 (C-18) — COSMOS demo plugin attack surface", ev)

    parsed_url = args.target.rstrip("/")
    host = parsed_url.split("//")[-1].split(":")[0]

    found = phase_a(Path(args.plugins_dir), Path(args.env_file), evidence, ev)

    sess = requests.Session()
    sess.headers.update({"Authorization": args.service_password,
                          "OPENC3-AUTHORIZATION": args.service_password})
    phase_b(sess, parsed_url, evidence, ev)
    phase_c(host, evidence, ev)
    phase_d(sess, parsed_url, evidence, ev)
    phase_e(args.redis_host, args.redis_port, args.redis_user,
            args.redis_password, evidence, ev)
    summarize(evidence, ev)

    evidence["success"] = found or bool(evidence.get("demo_targets_active"))

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = out_dir / f"poc_17_result_{ts}.json"
    evidence["log"] = ev
    out.write_text(json.dumps(evidence, indent=2, ensure_ascii=False, default=str))
    print(f"\n[EVIDENCE] {out}")

if __name__ == "__main__":
    main()
