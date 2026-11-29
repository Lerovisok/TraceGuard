"""Detect single-flux and double-flux DNS hosting."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Tuple

from ..context import AnalysisContext
from ..features import median, registrable_domain
from ..models import Alert
from ..parsers import answer_ips
from ..util import clamp, ips_to_networks
from .base import Detector, score_to_severity


class FastFluxDetector(Detector):
    id = "fast_flux"
    config_key = "fast_flux"
    name = "Fast Flux DNS"
    description = "Detects domains returning many short-TTL IPs across networks (single flux) and rotating nameservers (double flux)."
    rule_prefix = "TG-FAST-FLUX"
    mitre_ids = ("T1568.001",)

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        best: Dict[Tuple[str, str], Alert] = {}
        for query, records in context.dns_by_query.items():
            domain = registrable_domain(query)
            if not domain:
                continue
            for alert in self._single_flux(query, domain, records):
                self._keep_best(best, alert)
            for alert in self._double_flux(query, domain, records):
                self._keep_best(best, alert)
        return list(best.values())

    def _keep_best(self, best: Dict[Tuple[str, str], Alert], alert: Alert) -> None:
        key = (alert.domain or "", alert.alert_type)
        current = best.get(key)
        if current is None or alert.confidence > current.confidence:
            best[key] = alert

    def _single_flux(self, query: str, domain: str, records) -> List[Alert]:
        min_ip_count = int(self.cfg("min_ip_count", 5))
        max_ttl = int(self.cfg("max_ttl", 300))
        min_networks = int(self.cfg("min_networks", 3))
        min_score = float(self.cfg("min_score", 0.50))

        a_records = [record for record in records if (record.qtype or "").upper() in {"A", "AAAA"}]
        if not a_records:
            return []

        ips = {ip for record in a_records for ip in answer_ips(record)}
        ttls = [ttl for record in a_records for ttl in record.ttls]
        if not ips or not ttls:
            return []
        networks = ips_to_networks(ips)
        median_ttl = median(ttls)
        if len(ips) < min_ip_count or len(networks) < min_networks or median_ttl > max_ttl:
            return []

        score = clamp(
            0.40 * len(ips) / 20.0
            + 0.30 * len(networks) / 8.0
            + 0.30 * (1.0 - median_ttl / max(max_ttl, 1))
        )
        if score < min_score:
            return []

        severity = score_to_severity(score)
        if len(ips) >= 10 or len(networks) >= 5:
            severity = "high"
        sample_ips = sorted(ips)[:10]
        evidence: Dict[str, Any] = {
            "query": query,
            "query_count": len(a_records),
            "unique_answer_ips": len(ips),
            "unique_networks": len(networks),
            "median_ttl": median_ttl,
            "min_ttl": min(ttls),
            "max_ttl": max(ttls),
            "score": round(score, 3),
            "sample_ips": sample_ips,
            "sample_networks": networks[:10],
        }
        return [
            self.make_alert(
                rule_suffix="001",
                alert_type="fast_flux_single",
                title=f"Fast-flux network behind {query}",
                description=(
                    f"{query} resolved to {len(ips)} addresses across {len(networks)} "
                    f"networks with a median TTL of {median_ttl:.0f}s. Rotating, short-lived "
                    "answers are a hallmark of fast-flux C2 hosting."
                ),
                severity=severity,
                confidence=clamp(0.50 + score * 0.45),
                timestamp=self._first_ts(a_records),
                source_ip=self._most_common(a_records, "src_ip"),
                destination_ip=self._most_common(a_records, "dst_ip"),
                destination_port=53,
                domain=domain,
                evidence=evidence,
                recommendations=[
                    f"Block or sinkhole {domain} and the resolved IP addresses.",
                    "Pivot on the answer IPs to find other domains sharing the same fast-flux network.",
                    "Check historical passive DNS for the domain and its nameservers.",
                ],
                references=["https://attack.mitre.org/techniques/T1568/001/"],
                log_source="dns.log",
                tags=["dns", "fast_flux", "availability"],
            )
        ]

    def _double_flux(self, query: str, domain: str, records) -> List[Alert]:
        min_ns_count = int(self.cfg("min_ns_count", 3))
        max_ttl = int(self.cfg("max_ttl", 300))
        min_score = float(self.cfg("min_score", 0.50))

        ns_records = [record for record in records if (record.qtype or "").upper() == "NS"]
        if not ns_records:
            return []
        nameservers = {name for record in ns_records for name in record.answers if name}
        ttls = [ttl for record in ns_records for ttl in record.ttls]
        if not nameservers or not ttls:
            return []
        median_ttl = median(ttls)
        if len(nameservers) < min_ns_count or median_ttl > max_ttl:
            return []

        score = clamp(0.60 * len(nameservers) / 10.0 + 0.40 * (1.0 - median_ttl / max(max_ttl, 1)))
        if score < min_score:
            return []

        severity = score_to_severity(score)
        if len(nameservers) >= 6:
            severity = "high"
        evidence: Dict[str, Any] = {
            "query": query,
            "query_count": len(ns_records),
            "unique_nameservers": len(nameservers),
            "nameservers": sorted(nameservers)[:20],
            "median_ttl": median_ttl,
            "score": round(score, 3),
        }
        return [
            self.make_alert(
                rule_suffix="002",
                alert_type="fast_flux_double",
                title=f"Double-flux nameserver rotation for {query}",
                description=(
                    f"{query} uses {len(nameservers)} distinct nameservers with a median TTL "
                    f"of {median_ttl:.0f}s. Rotating nameservers plus rotating A records is "
                    "consistent with double-flux hosting."
                ),
                severity=severity,
                confidence=clamp(0.50 + score * 0.45),
                timestamp=self._first_ts(ns_records),
                source_ip=self._most_common(ns_records, "src_ip"),
                destination_ip=self._most_common(ns_records, "dst_ip"),
                destination_port=53,
                domain=domain,
                evidence=evidence,
                recommendations=[
                    f"Block {domain} and its nameserver names at the resolver.",
                    "Pivot on nameserver names and their IP addresses.",
                    "Compare with passive DNS to measure how often the NS set changes.",
                ],
                references=["https://attack.mitre.org/techniques/T1568/001/"],
                log_source="dns.log",
                tags=["dns", "fast_flux", "double_flux"],
            )
        ]

    @staticmethod
    def _first_ts(records) -> float | None:
        values = [record.ts for record in records if record.ts is not None]
        return min(values) if values else None

    @staticmethod
    def _most_common(records, attribute: str) -> str | None:
        counts = Counter(
            getattr(record, attribute) for record in records if getattr(record, attribute)
        )
        return counts.most_common(1)[0][0] if counts else None
