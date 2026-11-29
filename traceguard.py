#!/usr/bin/env python3
"""TraceGuard v0.2 - offline C2 evasion detection from Zeek logs.

Usage:
    python traceguard.py config.yaml
    python traceguard.py --dns zeek/dns.log --ssl zeek/ssl.log --conn zeek/conn.log \
        --out alerts.json --format json --min-severity medium --fail-on high
"""
import argparse
import json
import sys
from collections import defaultdict

import yaml

from parsers.zeek_parser import iter_zeek_log
from utils.features import registered_domain, is_noise_domain
from detectors.dns_tunneling import detect_dns_tunneling
from detectors.fast_flux import detect_fast_flux
from detectors.dga import detect_dga, detect_nxdomain_burst
from detectors.beaconing import detect_beaconing
from detectors.tls_c2 import detect_tls_c2
from detectors.cloud_abuse import detect_cloud_abuse

SEVERITIES = ["low", "medium", "high", "critical"]


def severity_of(score: float) -> str:
    if score >= 0.85:
        return "critical"
    if score >= 0.7:
        return "high"
    if score >= 0.5:
        return "medium"
    return "low"


def emit(alerts, seen, atype, mitre, evidence, source_ip=None, asset=None, ts=None):
    key = (atype, source_ip, asset)
    if key in seen:
        return
    seen.add(key)
    alerts.append({"type": atype, "severity": severity_of(evidence["score"]),
                   "mitre_attack": mitre, "source_ip": source_ip, "asset": asset,
                   "first_seen": ts, "evidence": evidence})


def analyze(config, dns_path=None, ssl_path=None, conn_path=None):
    alerts, seen = [], set()
    allow = {d.lower().strip(".") for d in config.get("allowlist", [])}

    def allowed(host):
        host = (host or "").lower().strip(".")
        reg = registered_domain(host)
        return any(host == a or host.endswith("." + a) or reg == a for a in allow)

    inp = config.get("input", {})
    dns_path = dns_path or inp.get("dns")
    ssl_path = ssl_path or inp.get("ssl")
    conn_path = conn_path or inp.get("conn")

    # ---- DNS ----
    by_src_domain, by_domain, by_src = defaultdict(list), defaultdict(list), defaultdict(list)
    for rec in iter_zeek_log(dns_path, ["ts", "uid", "id.orig_h", "id.resp_h", "query",
                                        "qtype_name", "rcode_name", "ttl"]):
        q = (rec.get("query") or "").lower().strip(".")
        if not q or is_noise_domain(q) or allowed(q):
            continue
        rec["query"] = q
        src, reg = rec.get("id.orig_h"), registered_domain(q)
        by_src_domain[(src, reg)].append(rec)
        by_domain[reg].append(rec)
        by_src[src].append(rec)

    resolved_domains = set()
    for (src, domain), recs in by_src_domain.items():
        ts0 = min((r["ts"] for r in recs if r.get("ts") is not None), default=None)
        ev = detect_dns_tunneling(recs, config)
        if ev:
            emit(alerts, seen, "DNS_TUNNELING", ["T1071.004", "T1572"], ev, src, domain, ts0)
        ev = detect_cloud_abuse(recs, config)
        if ev:
            emit(alerts, seen, "CLOUD_C2_ABUSE", ["T1102.002"], ev, src, domain, ts0)
        ev = detect_beaconing([r.get("ts") for r in recs], config)
        if ev:
            emit(alerts, seen, "DNS_BEACONING", ["T1071.004"], ev, src, domain, ts0)
        if any(r.get("rcode_name") == "NOERROR" and r.get("answers") for r in recs):
            resolved_domains.add(domain)

    for domain, recs in by_domain.items():
        ev = detect_fast_flux(recs, config)
        if ev:
            emit(alerts, seen, "FAST_FLUX", ["T1568.001"], ev, None, domain)

    for domain in sorted(resolved_domains):
        ev = detect_dga(domain.split(".")[0], config)
        if ev:
            emit(alerts, seen, "SUSPECTED_DGA", ["T1568.002"], ev, None, domain)

    for src, recs in by_src.items():
        ev = detect_nxdomain_burst(recs, config)
        if ev:
            emit(alerts, seen, "NXDOMAIN_DGA_BURST", ["T1568.002"], ev, src, None)

    # ---- TLS ----
    tls_groups = defaultdict(list)
    for rec in iter_zeek_log(ssl_path, ["ts", "uid", "id.orig_h", "id.resp_h", "server_name", "issuer"]):
        sni = (rec.get("server_name") or "").lower().strip(".")
        if sni and (is_noise_domain(sni) or allowed(sni)):
            continue
        rec["server_name"] = sni or None
        ev = detect_tls_c2(rec, config)
        if ev:
            emit(alerts, seen, "TLS_C2_SUSPICIOUS", ["T1573", "T1071.001"], ev,
                 rec.get("id.orig_h"), sni or rec.get("id.resp_h"), rec.get("ts"))
        key = (rec.get("id.orig_h"), sni or rec.get("id.resp_h"))
        tls_groups[key].append(rec.get("ts"))
    for (src, asset), times in tls_groups.items():
        ev = detect_beaconing(times, config)
        if ev:
            emit(alerts, seen, "TLS_BEACONING", ["T1071", "T1573"], ev, src, asset)

    # ---- Conn (optional, beaconing only) ----
    conn_groups = defaultdict(list)
    for rec in iter_zeek_log(conn_path, None):
        if allowed(rec.get("id.resp_h", "")):
            continue
        conn_groups[(rec.get("id.orig_h"), rec.get("id.resp_h"), rec.get("id.resp_p"))].append(rec.get("ts"))
    for (src, dst, port), times in conn_groups.items():
        ev = detect_beaconing(times, config)
        if ev:
            emit(alerts, seen, "CONN_BEACONING", ["T1071", "T1571"], ev, src, f"{dst}:{port}")
    return alerts


def write_output(alerts, out_path, fmt):
    if fmt == "jsonl":
        with open(out_path, "w") as f:
            for a in alerts:
                f.write(json.dumps(a) + "\n")
    elif fmt == "md":
        with open(out_path, "w") as f:
            f.write("# TraceGuard Report\n\n| Severity | Type | Source | Asset | MITRE |\n")
            f.write("|---|---|---|---|---|\n")
            for a in alerts:
                f.write(f"| {a['severity']} | {a['type']} | {a['source_ip'] or '-'} | "
                        f"{a['asset'] or '-'} | {', '.join(a['mitre_attack'])} |\n")
    else:
        with open(out_path, "w") as f:
            json.dump(alerts, f, indent=2)


def main():
    ap = argparse.ArgumentParser(description="TraceGuard - detect C2 evasion in Zeek logs (offline).")
    ap.add_argument("config", nargs="?", default="config.yaml", help="YAML config (default: config.yaml)")
    ap.add_argument("--dns"); ap.add_argument("--ssl"); ap.add_argument("--conn")
    ap.add_argument("--out", default="alerts.json")
    ap.add_argument("--format", choices=["json", "jsonl", "md"], default="json")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="low")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="exit code 2 if any alert >= this severity (CI/pipeline gate)")
    args = ap.parse_args()

    with open(args.config) as f:
        config = yaml.safe_load(f) or {}
    config.setdefault("thresholds", {})
    alerts = analyze(config, args.dns, args.ssl, args.conn)
    floor = SEVERITIES.index(args.min_severity)
    alerts = [a for a in alerts if SEVERITIES.index(a["severity"]) >= floor]
    alerts.sort(key=lambda a: -SEVERITIES.index(a["severity"]))
    write_output(alerts, args.out, args.format)

    counts = defaultdict(int)
    for a in alerts:
        counts[a["type"]] += 1
    print(f"[TraceGuard] {len(alerts)} alerts -> {args.out}")
    for t, c in sorted(counts.items()):
        print(f"  {t:22s} {c}")
    if args.fail_on and any(SEVERITIES.index(a["severity"]) >= SEVERITIES.index(args.fail_on) for a in alerts):
        sys.exit(2)


if __name__ == "__main__":
    main()
