"""DGA detection: lexical scoring + NXDOMAIN hunting bursts. MITRE: T1568.002."""
from utils.features import lexical_score, registered_domain, is_noise_domain


def detect_dga(label: str, config: dict):
    t = config["thresholds"]["dga"]
    if len(label or "") < t.get("min_domain_length", 8):
        return None
    score, reasons = lexical_score(label)
    if score < t.get("min_lexical_score", 0.6):
        return None
    return {"score": round(score, 2), "reasons": reasons}


def detect_nxdomain_burst(records: list, config: dict):
    """Per source IP: many NXDOMAINs across many distinct domains = DGA hunting."""
    t = config["thresholds"]["dga"]
    records = [r for r in records if r.get("query") and not is_noise_domain(r["query"])]
    failed = [r for r in records if r.get("rcode_name") == "NXDOMAIN"]
    if len(failed) < t.get("min_nxdomain_count", 15):
        return None
    domains = {registered_domain(r["query"]) for r in failed}
    if len(domains) < t.get("min_unique_nx_domains", 10):
        return None
    ratio = len(failed) / len(records)
    hits = [d for d in domains if detect_dga(d.split(".")[0], config)]
    if ratio < t.get("min_nxdomain_ratio", 0.3) and len(hits) < 5:
        return None
    score = min(1.0, 0.5 + 0.1 * min(len(hits), 5))
    return {"score": round(score, 2), "nxdomain_count": len(failed),
            "unique_failed_domains": len(domains), "nxdomain_ratio": round(ratio, 2),
            "dga_like_domains": len(hits), "examples": sorted(hits or domains)[:5]}
