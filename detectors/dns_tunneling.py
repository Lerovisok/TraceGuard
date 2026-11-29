"""Detect DNS tunneling and data exfiltration over DNS."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from ..context import AnalysisContext
from ..features import shannon_entropy
from ..models import Alert
from ..util import clamp, mean, truncate
from .base import Detector, score_to_severity


class DNSTunnelingDetector(Detector):
    id = "dns_tunneling"
    config_key = "dns_tunneling"
    name = "DNS Tunneling"
    description = "Detects high-entropy subdomains, oversized labels, and TXT/NULL abuse used to tunnel data over DNS."
    rule_prefix = "TG-DNS-TUNNEL"
    mitre_ids = ("T1071.004", "T1048.003")

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        alerts: List[Alert] = []
        suspicious_qtypes = {
            str(qtype).upper() for qtype in self.cfg("suspicious_qtypes", ["TXT", "NULL"])
        }
        weights: Dict[str, float] = self.cfg(
            "weights",
            {
                "label_length": 0.30,
                "entropy": 0.30,
                "unique_subdomains": 0.20,
                "suspicious_qtypes": 0.10,
                "nxdomain": 0.10,
            },
        )

        for domain, records in context.dns_by_registrable.items():
            queries = [record for record in records if record.query]
            subdomain_queries = [record for record in queries if record.query != domain]
            if not subdomain_queries:
                continue

            labels = [record.query.split(".", 1)[0] for record in subdomain_queries]
            unique_subdomains = {record.query for record in subdomain_queries}
            label_lengths = [len(label) for label in labels]
            entropies = [shannon_entropy(label) for label in labels]
            avg_length = mean(label_lengths)
            avg_entropy = mean(entropies)
            max_length = max(label_lengths)
            max_entropy = max(entropies)
            min_entropy = float(self.cfg("min_entropy", 4.2))
            high_entropy_ratio = sum(1 for value in entropies if value >= min_entropy) / len(
                entropies
            )
            qtype_counts = Counter((record.qtype or "").upper() for record in subdomain_queries)
            suspicious_ratio = sum(
                count for qtype, count in qtype_counts.items() if qtype in suspicious_qtypes
            ) / len(subdomain_queries)
            nxdomain_ratio = sum(1 for record in subdomain_queries if record.is_nxdomain) / len(
                subdomain_queries
            )
            ttls = [ttl for record in subdomain_queries for ttl in record.ttls]
            score = (
                weights.get("label_length", 0.0) * clamp((avg_length - 20.0) / 60.0)
                + weights.get("entropy", 0.0) * clamp((avg_entropy - 3.0) / 2.0)
                + weights.get("unique_subdomains", 0.0)
                * clamp(len(unique_subdomains) / float(self.cfg("unique_subdomains_target", 50)))
                + weights.get("suspicious_qtypes", 0.0) * clamp(suspicious_ratio / 0.5)
                + weights.get("nxdomain", 0.0) * clamp(nxdomain_ratio)
            )

            hard_trigger = any(
                len(label) >= int(self.cfg("hard_trigger_length", 100))
                and entropy >= float(self.cfg("hard_trigger_entropy", 4.5))
                and (record.qtype or "").upper() in {"TXT", "NULL"}
                for label, entropy, record in zip(labels, entropies, subdomain_queries)
            )

            meets_baseline = (
                len(subdomain_queries) >= int(self.cfg("min_queries", 20))
                and len(unique_subdomains) >= int(self.cfg("min_unique_subdomains", 15))
                and suspicious_ratio >= float(self.cfg("min_suspicious_qtype_ratio", 0.3))
                and avg_length >= int(self.cfg("min_label_length", 45)) / 2
            )
            if not hard_trigger and not (
                meets_baseline and score >= float(self.cfg("min_score", 0.55))
            ):
                continue

            severity = score_to_severity(max(score, 0.85 if hard_trigger else 0.0))
            if avg_length >= 80 or max_length >= 100:
                severity = "high"
            sample = sorted(unique_subdomains)[:5]
            evidence: Dict[str, Any] = {
                "query_count": len(subdomain_queries),
                "unique_subdomains": len(unique_subdomains),
                "avg_label_length": round(avg_length, 2),
                "max_label_length": max_length,
                "avg_label_entropy": round(avg_entropy, 3),
                "max_label_entropy": round(max_entropy, 3),
                "high_entropy_label_ratio": round(high_entropy_ratio, 3),
                "suspicious_qtype_ratio": round(suspicious_ratio, 3),
                "nxdomain_ratio": round(nxdomain_ratio, 3),
                "qtype_counts": dict(qtype_counts),
                "median_ttl": sorted(ttls)[len(ttls) // 2] if ttls else None,
                "score": round(score, 3),
                "sample_queries": [truncate(item, 100) for item in sample],
            }
            alerts.append(
                self.make_alert(
                    rule_suffix="001",
                    alert_type="dns_tunneling",
                    title=f"Possible DNS tunneling to {domain}",
                    description=(
                        f"{len(unique_subdomains)} unique high-entropy subdomains were queried "
                        f"under {domain}, with an average label length of {avg_length:.1f} "
                        f"characters. This pattern is consistent with data exfiltration or "
                        "command-and-control over DNS."
                    ),
                    severity=severity,
                    confidence=clamp(0.45 + score * 0.5 + (0.1 if hard_trigger else 0.0)),
                    timestamp=min(
                        (record.ts for record in subdomain_queries if record.ts), default=None
                    ),
                    source_ip=self._most_common_source(subdomain_queries),
                    destination_ip=self._most_common_destination(subdomain_queries),
                    destination_port=53,
                    domain=domain,
                    evidence=evidence,
                    recommendations=[
                        f"Block {domain} at the resolver and inspect the querying host.",
                        "Extract the DNS answers (TXT/NULL) and look for base32/base64 payloads.",
                        "Hunt for DNS tunneling tools such as iodine, dnscat2, or DNScat.",
                        "Review endpoint process and network telemetry for the source host.",
                    ],
                    references=[
                        "https://attack.mitre.org/techniques/T1071/004/",
                        "https://attack.mitre.org/techniques/T1048/003/",
                    ],
                    log_source="dns.log",
                    tags=["dns", "exfiltration", "tunneling"],
                )
            )
        return alerts

    @staticmethod
    def _most_common_source(records) -> str | None:
        counts = Counter(record.src_ip for record in records if record.src_ip)
        return counts.most_common(1)[0][0] if counts else None

    @staticmethod
    def _most_common_destination(records) -> str | None:
        counts = Counter(record.dst_ip for record in records if record.dst_ip)
        return counts.most_common(1)[0][0] if counts else None
