"""Aggregate DNS tunneling detection per (source, registered domain).

Catches iodine / dnscat2 / DNSExfiltrator style channels: many unique,
long, high-entropy subdomains, often TXT/NULL, often base32/base64/hex.
MITRE: T1071.004 (DNS), T1572 (Protocol Tunneling), T1048 (exfil).
"""
from utils.features import shannon_entropy, subdomain_part, charset_of


def detect_dns_tunneling(records: list, config: dict):
    t = config["thresholds"]["dns_tunneling"]
    n = len(records)
    if n < t.get("min_queries", 15):
        return None
    subs = [subdomain_part(r.get("query", "")) for r in records]
    subs = [s for s in subs if s]
    if not subs:
        return None
    longest = [max(s.split("."), key=len) for s in subs]
    uniq_ratio = len(set(subs)) / n
    mean_len = sum(len(l) for l in longest) / len(longest)
    mean_ent = sum(shannon_entropy(l) for l in longest) / len(longest)
    susp = set(t.get("suspicious_record_types", ["TXT", "NULL"]))
    type_ratio = sum(r.get("qtype_name") in susp for r in records) / n
    enc_ratio = sum(charset_of(l.replace(".", "")) is not None for l in longest) / len(longest)

    score, signals = 0.0, {}
    if uniq_ratio >= t.get("min_unique_ratio", 0.6):
        score += 0.25; signals["unique_subdomain_ratio"] = round(uniq_ratio, 2)
    if mean_len >= t.get("min_label_length", 30):
        score += 0.25; signals["mean_label_length"] = round(mean_len, 1)
    if mean_ent >= t.get("min_entropy", 3.8):
        score += 0.20; signals["mean_label_entropy"] = round(mean_ent, 2)
    if type_ratio >= t.get("min_susp_type_ratio", 0.3):
        score += 0.15; signals["suspicious_qtype_ratio"] = round(type_ratio, 2)
    if enc_ratio >= t.get("min_encoded_ratio", 0.5):
        score += 0.15; signals["encoded_label_ratio"] = round(enc_ratio, 2)
    if score < t.get("min_score", 0.6):
        return None
    signals.update(score=round(score, 2), queries=n)
    return signals
