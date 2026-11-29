"""Detect NXDOMAIN floods and DGA discovery attempts."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List

from ..context import AnalysisContext
from ..features import normalized_entropy, registered_label, registrable_domain
from ..models import Alert
from ..util import clamp, truncate
from .base import Detector, score_to_severity


class NXDomainDetector(Detector):
    id = "nxdomain"
    config_key = "nxdomain"
    name = "NXDOMAIN Flood"
    description = "Detects sources generating high volumes of failed lookups across many unique domains, a common DGA discovery pattern."
    rule_prefix = "TG-NXDOMAIN"
    mitre_ids = ("T1568.002", "T1071.004")

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        alerts: List[Alert] = []
        min_count = int(self.cfg("min_count", 50))
        min_ratio = float(self.cfg("min_ratio", 0.50))
        min_unique = int(self.cfg("min_unique_domains", 20))
        min_score = float(self.cfg("min_score", 0.50))

        for source_ip, records in context.dns_by_source.items():
            if not source_ip:
                continue
            total = len(records)
            if total < min_count:
                continue
            failures = [record for record in records if record.is_nxdomain]
            ratio = len(failures) / total
            unique_domains = {record.query for record in failures if record.query}
            if ratio < min_ratio or len(unique_domains) < min_unique:
                continue
            entropies = [
                normalized_entropy(registered_label(record.query))
                for record in failures
                if record.query
            ]
            avg_entropy = sum(entropies) / len(entropies) if entropies else 0.0
            registrable_counts = Counter(
                registrable_domain(record.query) for record in failures if record.query
            )
            score = clamp(
                0.50 * ratio
                + 0.30 * min(len(unique_domains) / 100.0, 1.0)
                + 0.20 * min(avg_entropy / 0.95, 1.0)
            )
            if score < min_score:
                continue

            severity = score_to_severity(score)
            if ratio >= 0.80 and len(unique_domains) >= 50:
                severity = "high"
            evidence: Dict[str, Any] = {
                "total_queries": total,
                "nxdomain_count": len(failures),
                "nxdomain_ratio": round(ratio, 3),
                "unique_failed_domains": len(unique_domains),
                "unique_registrable_domains": len(registrable_counts),
                "avg_label_entropy": round(avg_entropy, 3),
                "score": round(score, 3),
                "top_registrable_domains": [
                    {"domain": domain, "count": count}
                    for domain, count in registrable_counts.most_common(10)
                ],
                "sample_domains": [truncate(domain, 100) for domain in sorted(unique_domains)[:10]],
            }
            alerts.append(
                self.make_alert(
                    rule_suffix="001",
                    alert_type="nxdomain_flood",
                    title=f"NXDOMAIN flood from {source_ip}",
                    description=(
                        f"{source_ip} generated {len(failures)} failed DNS lookups out of "
                        f"{total} ({ratio:.0%}) across {len(unique_domains)} unique domains. "
                        "High NXDOMAIN volume plus random-looking labels is a classic sign of "
                        "DGA discovery or a broken C2 channel."
                    ),
                    severity=severity,
                    confidence=clamp(0.45 + score * 0.5),
                    timestamp=min((record.ts for record in failures if record.ts), default=None),
                    source_ip=source_ip,
                    destination_ip=next(
                        (record.dst_ip for record in failures if record.dst_ip), None
                    ),
                    destination_port=53,
                    domain=None,
                    evidence=evidence,
                    recommendations=[
                        "Identify the process making the lookups on the source host.",
                        "Extract the sequence of failed domains and test them against DGA families.",
                        "Check whether the source is also querying a fixed C2 domain with a regular interval.",
                    ],
                    references=[
                        "https://attack.mitre.org/techniques/T1568/002/",
                        "https://attack.mitre.org/techniques/T1071/004/",
                    ],
                    log_source="dns.log",
                    tags=["dns", "nxdomain", "dga"],
                )
            )
        return alerts
