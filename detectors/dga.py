"""Detect domain generation algorithms (DGA) using lexical scoring."""

from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

from ..context import AnalysisContext
from ..features import (
    bigram_ratio,
    digit_ratio,
    domain_matches,
    is_ip_address,
    max_consonant_run,
    normalized_entropy,
    registered_label,
    tld,
)
from ..models import Alert
from ..util import clamp, truncate
from .base import Detector, score_to_severity


class DGADetector(Detector):
    id = "dga"
    config_key = "dga"
    name = "Domain Generation Algorithm"
    description = "Scores registrable domains for entropy, digit density, consonant runs, and non-English bigrams."
    rule_prefix = "TG-DGA"
    mitre_ids = ("T1568.002",)

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        alerts: List[Alert] = []
        min_score = float(self.cfg("min_score", 0.60))
        skip_domains = self._provider_domains()
        ignored = {str(value).lower() for value in self.cfg("ignore_domains", [])}

        for domain, records in context.dns_by_registrable.items():
            if not domain or is_ip_address(domain):
                continue
            if domain.lower() in ignored:
                continue
            if any(domain_matches(domain, provider) for provider in skip_domains):
                continue
            score, features = self.score_domain(domain)
            if score < min_score:
                continue

            severity = score_to_severity(score, high=0.80)
            if features.get("tld") in set(self.cfg("suspicious_tlds", [])) and score >= 0.85:
                severity = "high"
            nxdomain_count = sum(1 for record in records if record.is_nxdomain)
            queried_names = sorted({record.query for record in records if record.query})
            evidence: Dict[str, Any] = {
                **features,
                "query_count": len(records),
                "nxdomain_count": nxdomain_count,
                "queried_names": [truncate(name, 100) for name in queried_names[:10]],
            }
            alerts.append(
                self.make_alert(
                    rule_suffix="001",
                    alert_type="dga",
                    title=f"Suspected DGA domain: {domain}",
                    description=(
                        f"The registrable domain {domain} scored {score:.2f} on TraceGuard's "
                        "lexical DGA model (high entropy and low English bigram likelihood). "
                        "DGA domains are commonly used to evade domain-based blocklists."
                    ),
                    severity=severity,
                    confidence=clamp(0.40 + score * 0.55),
                    timestamp=min((record.ts for record in records if record.ts), default=None),
                    source_ip=self._most_common(records, "src_ip"),
                    destination_ip=self._most_common(records, "dst_ip"),
                    destination_port=53,
                    domain=domain,
                    evidence=evidence,
                    recommendations=[
                        f"Block {domain} at the resolver and proxy.",
                        "Look for the same source resolving a sequence of similar random domains.",
                        "Extract the DGA seed from the endpoint (malware configuration or memory).",
                    ],
                    references=["https://attack.mitre.org/techniques/T1568/002/"],
                    log_source="dns.log",
                    tags=["dns", "dga", "evasion"],
                )
            )
        return alerts

    def score_domain(self, domain: str) -> Tuple[float, Dict[str, Any]]:
        """Return ``(score, features)`` for one registrable domain.

        The score is 0.0 when the domain is too short, too long, or an IP.
        """
        if not domain or is_ip_address(domain):
            return 0.0, {}
        min_length = int(self.cfg("min_length", 6))
        max_length = int(self.cfg("max_length", 63))
        label = registered_label(domain)
        if len(label) < min_length or len(label) > max_length:
            return 0.0, {}

        weights: Dict[str, float] = self.cfg(
            "weights",
            {
                "entropy": 0.35,
                "bigram": 0.25,
                "digits": 0.15,
                "length": 0.10,
                "tld": 0.05,
                "consonant_run": 0.10,
            },
        )
        entropy = normalized_entropy(label)
        bigram = bigram_ratio(label)
        digits = digit_ratio(label)
        consonants = max_consonant_run(label)
        extension = tld(domain)
        length_score = clamp((len(label) - min_length) / 20.0)
        tld_score = 1.0 if extension in set(self.cfg("suspicious_tlds", [])) else 0.0
        score = clamp(
            weights.get("entropy", 0.0) * entropy
            + weights.get("bigram", 0.0) * (1.0 - bigram)
            + weights.get("digits", 0.0) * clamp(digits / 0.4)
            + weights.get("length", 0.0) * length_score
            + weights.get("tld", 0.0) * tld_score
            + weights.get("consonant_run", 0.0) * clamp((consonants - 3) / 4.0)
        )
        features = {
            "score": round(score, 3),
            "entropy": round(entropy, 3),
            "bigram_ratio": round(bigram, 3),
            "digit_ratio": round(digits, 3),
            "max_consonant_run": consonants,
            "length": len(label),
            "tld": extension,
        }
        return score, features

    def _provider_domains(self) -> Set[str]:
        if not self.cfg("skip_provider_domains", True):
            return set()
        categories = (
            self.full_config.get("detectors", {}).get("cloud_abuse", {}).get("categories", {})
        )
        result: Set[str] = set()
        for spec in categories.values():
            for domain in spec.get("domains", []):
                result.add(str(domain).lower())
        return result

    @staticmethod
    def _most_common(records, attribute: str) -> str | None:
        counts: Dict[str, int] = {}
        for record in records:
            value = getattr(record, attribute)
            if value:
                counts[value] = counts.get(value, 0) + 1
        return max(counts, key=counts.get) if counts else None
