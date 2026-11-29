"""Fast flux detection from DNS *answers* (not the resolver IP!).

Single flux: many A/AAAA answers, low TTL, high network diversity.
Double flux hint: NS answers also rotate fast. MITRE: T1568.001.
"""
import re
from statistics import median

_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _prefix(ip: str) -> str:
    return ".".join(ip.split(".")[:2]) if _IPV4.match(ip) else ":".join(ip.split(":")[:2])


def detect_fast_flux(records: list, config: dict):
    t = config["thresholds"]["fast_flux"]
    ips, ttls, ns, ns_ttls = set(), [], set(), []
    for r in records:
        answers = r.get("answers") or []
        if isinstance(answers, str):
            answers = answers.split(",")
        rttls = r.get("TTLs") or ([r["ttl"]] if r.get("ttl") is not None else [])
        if isinstance(rttls, (int, float)):
            rttls = [rttls]
        qtype = r.get("qtype_name")
        if qtype in ("A", "AAAA"):
            ips.update(a for a in answers if a and (_IPV4.match(a) or ":" in a))
            ttls.extend(x for x in rttls if x is not None)
        elif qtype == "NS":
            ns.update(a for a in answers if a)
            ns_ttls.extend(x for x in rttls if x is not None)
    if len(ips) < t.get("min_ip_count", 6):
        return None
    ttl_med = median(ttls) if ttls else None
    low_ttl = ttl_med is not None and ttl_med <= t.get("max_ttl_seconds", 180)
    prefixes = {_prefix(i) for i in ips}
    diverse = len(prefixes) >= t.get("min_network_prefixes", 3)

    score = 0.4 + (0.3 if low_ttl else 0.0) + (0.3 if diverse else 0.0)
    if score < t.get("min_score", 0.7):
        return None
    evidence = {"score": round(score, 2), "unique_ips": len(ips),
                "median_ttl": ttl_med, "network_prefixes": len(prefixes),
                "sample_ips": sorted(ips)[:8]}
    if len(ns) >= t.get("min_ns_count", 4) and ns_ttls and median(ns_ttls) <= t.get("max_ttl_seconds", 180):
        evidence["double_flux_suspected"] = True
        evidence["unique_ns"] = len(ns)
    return evidence
