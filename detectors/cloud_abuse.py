"""Cloud/PaaS C2 abuse (GitHub Pages, Firebase, Azure, workers.dev, ...).

A query to github.io alone is NOT malicious. We score the *tenant* label
and the subdomain traffic pattern under it. MITRE: T1102.002.
"""
from utils.features import (PLATFORM_SUFFIXES, registered_domain, subdomain_part,
                            lexical_score, shannon_entropy)


def detect_cloud_abuse(records: list, config: dict):
    t = config["thresholds"]["cloud_abuse"]
    if not records:
        return None
    tenant = registered_domain(records[0].get("query", ""))
    suffixes = set(t.get("platform_suffixes", [])) | PLATFORM_SUFFIXES
    if not any(tenant.endswith("." + s) or tenant == s for s in suffixes):
        return None
    label = tenant.split(".")[0]
    lex, lex_reasons = lexical_score(label)
    subs = [subdomain_part(r.get("query", "")) for r in records]
    subs = [s for s in subs if s]
    uniq = len(set(subs))
    mean_len = sum(len(s) for s in subs) / len(subs) if subs else 0.0
    mean_ent = sum(shannon_entropy(s) for s in subs) / len(subs) if subs else 0.0

    score, signals = 0.0, {"tenant": tenant}
    if lex >= t.get("min_tenant_lexical_score", 0.5):
        score += 0.5; signals["dga_like_tenant"] = lex_reasons
    if uniq >= t.get("min_unique_subdomains", 8):
        score += 0.3; signals["unique_subdomains"] = uniq
    if mean_len >= 20 and mean_ent >= 3.5:
        score += 0.2; signals["mean_subdomain_length"] = round(mean_len, 1)
    if score < t.get("min_score", 0.5):
        return None
    signals.update(score=round(score, 2), queries=len(records))
    return signals
