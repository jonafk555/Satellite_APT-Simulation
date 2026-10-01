#!/usr/bin/env python3
"""
POC-15 (C-11): restart:unless-stopped → Malicious Container Auto-Revival
POC-15 (C-11): restart:unless-stopped → 惡意容器自動復活

Target: Docker Compose services with `restart: unless-stopped` policy

MITRE ATT&CK:
  T1543.003 (Create or Modify System Process — container auto-start)
  T1547.001 (Boot/Logon Autostart Execution — service restart)
  T1505.003 (Server Software Component — persistent web component)
SPARTA v3.1:
  PER-0002.03 (Ground System Persistence — Auto-Restart)
  IMP-0003    (Disruption Beyond Container Lifetime)

Background
----------
Every OpenC3 service in compose.yaml carries:

    restart: unless-stopped

This is standard production practice, but when combined with the plugin
volume persistence from POC-08/09, it becomes a trivially persistent
backdoor delivery mechanism:

  Attack consequence:
    1. Attacker drops malicious plugin (POC-08 filesystem path, no API needed)
    2. `docker compose restart` → openc3-operator restarts → plugin loads
    3. Operator subsequently crashes (or is manually stopped) → auto-revives
       within seconds → plugin re-loads automatically
    4. Even `docker compose down && docker compose up -d` reinstalls the
       plugin because volumes are NOT wiped by `down` (no `--volumes` flag)

This PoC demonstrates the mechanism without requiring admin API access:

  Phase A — Policy audit: parse compose.yaml and report which services
            have restart:unless-stopped, which have different policies
  Phase B — Live test: stop one low-impact container (openc3-tsdb or
            openc3-redis-ephemeral), wait, observe auto-restart
  Phase C — Persistence proof: verify that the plugins volume survives
            `docker compose down` (non-destructive — just checks volume
            existence, never calls --volumes)
  Phase D — SPARTA impact matrix

Usage
-----
  # Audit only (safe, no Docker calls)
  python3 poc_15_container_restart_revival.py --mode audit \\
      --compose-file ../../cosmos-project/compose.yaml

  # Full PoC (requires Docker access, stops/restarts one container)
  python3 poc_15_container_restart_revival.py --mode attack \\
      --compose-file ../../cosmos-project/compose.yaml \\
      --test-container openc3-tsdb
"""

import argparse, json, os, subprocess, time
from datetime import datetime
from pathlib import Path

try:
    import yaml
except ImportError:
    import sys; print("[!] pip install pyyaml", file=sys.stderr); sys.exit(1)


def log(msg, ev):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    line = f"[{ts}] {msg}"; print(line); ev.append(line)


def docker(*args, timeout=15) -> tuple[int, str, str]:
    try:
        r = subprocess.run(["docker"] + list(args), capture_output=True,
                           text=True, timeout=timeout)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except FileNotFoundError:
        return 127, "", "docker not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def phase_a_audit(compose_path: Path, evidence, ev) -> dict:
    log("=" * 60, ev)
    log("PHASE A — Restart policy audit", ev)
    log("=" * 60, ev)
    with open(compose_path) as f:
        compose = yaml.safe_load(f)
    services = compose.get("services", {})
    policies = {}
    for name, svc in services.items():
        policy = svc.get("restart", "<not set>")
        policies[name] = policy
        symbol = "⚠️ " if policy == "unless-stopped" else "   "
        log(f"  {symbol} {name:<40} restart={policy}", ev)
    evidence["restart_policies"] = policies
    at_risk = [n for n, p in policies.items() if p == "unless-stopped"]
    log(f"\n[+] {len(at_risk)}/{len(services)} services with "
        f"restart:unless-stopped: {at_risk}", ev)
    evidence["at_risk_services"] = at_risk

    # Volume analysis
    volumes = compose.get("volumes", {})
    log(f"\n[*] {len(volumes)} named volumes (persist across 'docker compose down'):",
        ev)
    for v in volumes:
        log(f"    {v}", ev)
    evidence["named_volumes"] = list(volumes.keys())
    return policies


def phase_b_live_test(container: str, evidence, ev):
    log("\n" + "=" * 60, ev)
    log(f"PHASE B — Live restart test: {container}", ev)
    log("=" * 60, ev)

    # Check initial state
    rc, out, err = docker("inspect", "--format={{.State.Status}}", container)
    if rc != 0:
        log(f"[!] container {container} not found or Docker not accessible: "
            f"{err}", ev)
        evidence["live_test"] = {"container": container, "skipped": True,
                                 "reason": err}
        return

    initial_status = out
    log(f"[*] initial state: {initial_status}", ev)
    if initial_status != "running":
        log(f"[!] container is {initial_status}, not running — skipping",
            ev)
        evidence["live_test"] = {"container": container,
                                  "initial": initial_status, "skipped": True}
        return

    # Capture start time before stop
    rc, started_before, _ = docker("inspect",
        "--format={{.State.StartedAt}}", container)
    log(f"[*] started_at before: {started_before}", ev)

    # STOP
    log(f"[*] stopping {container}...", ev)
    rc, _, err = docker("stop", container, timeout=30)
    if rc != 0:
        log(f"[!] stop failed: {err}", ev); return
    log(f"[+] stopped", ev)
    time.sleep(3)

    rc, status, _ = docker("inspect", "--format={{.State.Status}}", container)
    log(f"[*] state 3s after stop: {status}", ev)

    # Wait for auto-restart (up to 20s)
    log(f"[*] waiting for auto-restart (restart:unless-stopped)...", ev)
    for i in range(20):
        time.sleep(1)
        rc, status, _ = docker("inspect", "--format={{.State.Status}}",
                                container)
        rc2, started_after, _ = docker("inspect",
            "--format={{.State.StartedAt}}", container)
        if status == "running" and started_after != started_before:
            log(f"[+] auto-restarted after {i+1}s  "
                f"new StartedAt={started_after}", ev)
            evidence["live_test"] = {
                "container": container,
                "started_before": started_before,
                "started_after": started_after,
                "revived_in_seconds": i + 1,
                "success": True,
            }
            return
    log(f"[!] did not observe auto-restart within 20s "
        f"(current state={status})", ev)
    evidence["live_test"] = {
        "container": container, "final_state": status, "success": False
    }


def phase_c_volume_persistence(evidence, ev):
    log("\n" + "=" * 60, ev)
    log("PHASE C — Volume persistence across compose down", ev)
    log("=" * 60, ev)
    rc, out, err = docker("volume", "ls", "--format={{.Name}}")
    if rc != 0:
        log(f"[!] docker volume ls failed: {err}", ev); return
    openc3_vols = [v for v in out.splitlines() if "openc3" in v.lower()]
    log(f"[+] {len(openc3_vols)} openc3 volumes currently present:", ev)
    for v in openc3_vols:
        log(f"    {v}", ev)
    evidence["volumes_present"] = openc3_vols
    log("\n[*] Note: `docker compose down` (WITHOUT --volumes) will NOT",
        ev)
    log("    remove these volumes. Malicious plugin files placed via",
        ev)
    log("    POC-08/09 survive full stack teardown and re-up.", ev)


def phase_d_matrix(policies, evidence, ev):
    log("\n" + "=" * 60, ev)
    log("PHASE D — SPARTA persistence impact matrix", ev)
    log("=" * 60, ev)
    rows = [
        ("openc3-operator",   "Plugin microservice host",
         "Plugins re-load on restart → any POC-08/09 payload re-executes"),
        ("openc3-cosmos-init","Re-installs plugins from ./plugins/DEFAULT",
         "Drops malicious .gem on every cold start"),
        ("openc3-redis",      "Credential + token store",
         "POC-14 token tamper survives operator restart"),
        ("openc3-buckets",    "S3 gateway",
         "POC-11 poisoned tools/ file re-served after restart"),
        ("openc3-traefik",    "Ingress (no TLS)",
         "plaintext capture continues uninterrupted after restart"),
    ]
    for svc, role, impact in rows:
        policy = policies.get(svc, "?")
        log(f"  {'✓' if policy=='unless-stopped' else ' '} "
            f"{svc:<38} | {role}", ev)
        log(f"    Impact: {impact}", ev)
    evidence["impact_matrix"] = [
        {"service": s, "role": r, "impact": i} for s, r, i in rows
    ]


def main():
    ap = argparse.ArgumentParser(
        description="POC-15 — container restart revival (C-11)")
    ap.add_argument("--compose-file",
                    default="../../cosmos-project/compose.yaml")
    ap.add_argument("--mode", choices=["audit", "attack"], default="audit")
    ap.add_argument("--test-container", default="openc3-tsdb",
                    help="Container to stop/restart in live test")
    ap.add_argument("--output-dir", default="./poc_results")
    args = ap.parse_args()

    out_dir = Path(args.output_dir); out_dir.mkdir(parents=True, exist_ok=True)
    ev, evidence = [], {
        "poc_id": "POC-15", "finding_id": "C-11",
        "name": "restart:unless-stopped auto-revival",
        "mitre": ["T1543.003", "T1547.001", "T1505.003"],
        "sparta": ["PER-0002.03", "IMP-0003"],
        "started": datetime.now().isoformat(),
        "mode": args.mode,
    }

    log("POC-15 (C-11) — container restart persistence", ev)
    compose_path = Path(args.compose_file).resolve()
    if not compose_path.exists():
        log(f"[!] compose file not found: {compose_path}", ev)
        evidence["success"] = False
    else:
        policies = phase_a_audit(compose_path, evidence, ev)
        if args.mode == "attack":
            phase_b_live_test(args.test_container, evidence, ev)
        phase_c_volume_persistence(evidence, ev)
        phase_d_matrix(policies, evidence, ev)
        evidence["success"] = True

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = out_dir / f"poc_15_result_{ts}.json"
    evidence["log"] = ev
    out.write_text(json.dumps(evidence, indent=2, ensure_ascii=False))
    print(f"\n[EVIDENCE] {out}")

if __name__ == "__main__":
    main()
