"""Periodic beaconing detection (C2 heartbeats) from event timestamps.

Works on any grouped timeline: ssl.log SNI sessions, conn.log flows,
or dns.log queries per domain. Uses median/MAD jitter so a few missed
check-ins or retransmits do not hide the beacon. MITRE: T1071, T1029.
"""
from statistics import median


def detect_beaconing(timestamps: list, config: dict):
    t = config["thresholds"]["beaconing"]
    ts = sorted(float(x) for x in timestamps if x is not None)
    if len(ts) < t.get("min_events", 12):
        return None
    deltas = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    if len(deltas) < t.get("min_events", 12) - 1:
        return None
    med = median(deltas)
    if not (t.get("min_interval_seconds", 5) <= med <= t.get("max_interval_seconds", 3600)):
        return None
    jitter = median(abs(d - med) for d in deltas) / med
    inliers = sum(abs(d - med) <= 0.1 * med for d in deltas) / len(deltas)
    span = ts[-1] - ts[0]
    if (jitter > t.get("max_jitter", 0.2)
            or inliers < t.get("min_inlier_ratio", 0.7)
            or span < t.get("min_span_seconds", 300)):
        return None
    return {"score": round(min(1.0, 0.6 + inliers * 0.4 - jitter), 2),
            "events": len(ts), "interval_median_s": round(med, 2),
            "jitter_mad": round(jitter, 3), "inlier_ratio": round(inliers, 2),
            "span_s": round(span, 1)}
