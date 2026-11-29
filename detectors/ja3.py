"""Match TLS JA3/JA3S fingerprints against configured threat intelligence."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Tuple

from ..context import AnalysisContext
from ..features import normalize_domain
from ..models import Alert
from .base import Detector


class JA3Detector(Detector):
    id = "ja3"
    config_key = "ja3"
    name = "JA3 Fingerprint"
    description = (
        "Matches JA3/JA3S TLS fingerprints against a configurable malware threat-intel list."
    )
    rule_prefix = "TG-JA3"
    mitre_ids = ("T1071.001",)

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        malicious = {str(value).lower() for value in self.cfg("known_malicious", []) if value}
        benign = {str(value).lower() for value in self.cfg("known_benign", []) if value}
        if not malicious and not self.cfg("alert_unknown", False):
            return []

        buckets: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
            lambda: {"count": 0, "sources": set(), "snis": set(), "first_ts": None, "last_ts": None}
        )
        for record in context.ssl:
            for kind, value in (("ja3", record.ja3), ("ja3s", record.ja3s)):
                if not value:
                    continue
                fingerprint = value.lower()
                if fingerprint in benign:
                    continue
                is_malicious = fingerprint in malicious
                if not is_malicious and not self.cfg("alert_unknown", False):
                    continue
                key = (kind, fingerprint)
                bucket = buckets[key]
                bucket["count"] += 1
                bucket["malicious"] = is_malicious
                if record.src_ip:
                    bucket["sources"].add(record.src_ip)
                if record.server_name:
                    bucket["snis"].add(normalize_domain(record.server_name))
                if record.ts is not None:
                    bucket["first_ts"] = (
                        record.ts
                        if bucket["first_ts"] is None
                        else min(bucket["first_ts"], record.ts)
                    )
                    bucket["last_ts"] = (
                        record.ts
                        if bucket["last_ts"] is None
                        else max(bucket["last_ts"], record.ts)
                    )

        alerts: List[Alert] = []
        for (kind, fingerprint), bucket in buckets.items():
            malicious_hit = bool(bucket.get("malicious"))
            severity = "critical" if malicious_hit else "low"
            alerts.append(
                self.make_alert(
                    rule_suffix="001" if kind == "ja3" else "002",
                    alert_type=f"{kind}_match",
                    title=f"Known malicious {kind.upper()} fingerprint: {fingerprint[:16]}…",
                    description=(
                        f"A TLS session used {kind.upper()} fingerprint {fingerprint}, which is "
                        "listed in the configured threat-intel set. "
                        + (f"It was observed {bucket['count']} time(s)." if bucket["count"] else "")
                    ),
                    severity=severity,
                    confidence=0.95 if malicious_hit else 0.30,
                    timestamp=bucket["first_ts"],
                    source_ip=next(iter(sorted(bucket["sources"])), None),
                    destination_ip=None,
                    domain=next(iter(sorted(bucket["snis"])), None),
                    server_name=next(iter(sorted(bucket["snis"])), None),
                    ja3=fingerprint,
                    evidence={
                        "fingerprint_type": kind,
                        "fingerprint": fingerprint,
                        "occurrences": bucket["count"],
                        "source_ips": sorted(bucket["sources"])[:20],
                        "server_names": sorted(bucket["snis"])[:20],
                        "first_seen": bucket["first_ts"],
                        "last_seen": bucket["last_ts"],
                    },
                    recommendations=[
                        "Block the fingerprint at the TLS inspection layer if possible.",
                        "Pivot on the destination IP and server names.",
                        "Validate the fingerprint against a current threat-intel feed before blocking.",
                    ],
                    references=["https://attack.mitre.org/techniques/T1071/001/"],
                    log_source="ssl.log",
                    tags=["tls", "ja3", "threat_intel"],
                )
            )
        return alerts
