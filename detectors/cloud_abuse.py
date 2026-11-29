"""Detect abuse of public cloud, paste, messaging, and tunneling services."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from ..context import AnalysisContext
from ..features import domain_matches, normalize_domain, shannon_entropy
from ..models import Alert
from .base import Detector

_RULE_SUFFIX = {
    "hosting": "001",
    "paste": "002",
    "messaging": "003",
    "tunnel": "004",
    "storage": "005",
}


class CloudAbuseDetector(Detector):
    id = "cloud_abuse"
    config_key = "cloud_abuse"
    name = "Cloud Service Abuse"
    description = "Flags DNS/TLS traffic to hosting, paste, messaging, storage, and tunneling services used for C2."
    rule_prefix = "TG-CLOUD"
    mitre_ids = ("T1102", "T1568.001")

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        providers = self._provider_map()
        if not providers:
            return []
        buckets: Dict[Tuple[str, str], Dict[str, Any]] = defaultdict(
            lambda: {
                "sources": set(),
                "destinations": set(),
                "dns_count": 0,
                "tls_count": 0,
                "sample_names": set(),
                "first_ts": None,
            }
        )

        for record in context.dns:
            domain = normalize_domain(record.query)
            match = self._match(domain, providers)
            if not match:
                continue
            provider, spec = match
            key = (domain, spec["category"])
            bucket = buckets[key]
            bucket["dns_count"] += 1
            if record.src_ip:
                bucket["sources"].add(record.src_ip)
            if record.dst_ip:
                bucket["destinations"].add(record.dst_ip)
            if record.ts is not None:
                bucket["first_ts"] = (
                    record.ts if bucket["first_ts"] is None else min(bucket["first_ts"], record.ts)
                )
            bucket["sample_names"].add(domain)

        for record in context.ssl:
            domain = normalize_domain(record.server_name)
            match = self._match(domain, providers)
            if not match:
                continue
            provider, spec = match
            key = (domain, spec["category"])
            bucket = buckets[key]
            bucket["tls_count"] += 1
            if record.src_ip:
                bucket["sources"].add(record.src_ip)
            if record.dst_ip:
                bucket["destinations"].add(record.dst_ip)
            if record.ts is not None:
                bucket["first_ts"] = (
                    record.ts if bucket["first_ts"] is None else min(bucket["first_ts"], record.ts)
                )
            bucket["sample_names"].add(domain)

        alerts: List[Alert] = []
        for (domain, category), bucket in buckets.items():
            match = self._match(domain, providers)
            if not match:
                continue
            _, spec = match
            if self.cfg("require_suspicious_subdomain", False):
                entropy = self._subdomain_entropy(domain, str(spec["provider"]))
                if entropy < float(self.cfg("min_subdomain_entropy", 3.8)):
                    continue
            alerts.append(self._build_alert(domain, category, spec, bucket))
        return alerts

    def _provider_map(self) -> Dict[str, Dict[str, Any]]:
        result: Dict[str, Dict[str, Any]] = {}
        categories = self.cfg("categories", {}) or {}
        for category, spec in categories.items():
            for domain in spec.get("domains", []):
                result[str(domain).lower()] = {
                    "category": category,
                    "provider": str(domain).lower(),
                    "severity": spec.get("severity", "low"),
                    "mitre": spec.get("mitre", ["T1102"]),
                }
        return result

    @staticmethod
    def _match(
        domain: str, providers: Dict[str, Dict[str, Any]]
    ) -> Optional[Tuple[str, Dict[str, Any]]]:
        matches = [
            (provider, spec)
            for provider, spec in providers.items()
            if domain_matches(domain, provider)
        ]
        if not matches:
            return None
        matches.sort(key=lambda item: len(item[0]), reverse=True)
        return matches[0]

    @staticmethod
    def _subdomain_entropy(domain: str, provider: str) -> float:
        if not domain or not provider:
            return 0.0
        prefix = domain[: -len(provider)].rstrip(".")
        if not prefix:
            return 0.0
        label = prefix.split(".", 1)[0]
        return shannon_entropy(label)

    def _build_alert(
        self,
        domain: str,
        category: str,
        spec: Dict[str, Any],
        bucket: Dict[str, Any],
    ) -> Alert:
        severity = str(spec.get("severity", "low"))
        entropy = self._subdomain_entropy(domain, str(spec["provider"]))
        if entropy >= 4.0 and severity == "low":
            severity = "medium"
        if category == "tunnel":
            severity = "high"
        sources = sorted(bucket["sources"])
        destinations = sorted(bucket["destinations"])
        evidence = {
            "provider": spec["provider"],
            "category": category,
            "dns_query_count": bucket["dns_count"],
            "tls_session_count": bucket["tls_count"],
            "subdomain_entropy": round(entropy, 3),
            "source_ips": sources[:20],
            "destination_ips": destinations[:20],
            "sample_names": sorted(bucket["sample_names"])[:10],
        }
        descriptions = {
            "hosting": "Public hosting platforms are frequently abused to serve malware, C2 payloads, and phishing kits.",
            "paste": "Paste sites are used as dead-drop resolvers and payload staging.",
            "messaging": "Messaging and webhook services can be abused for bidirectional C2.",
            "tunnel": "Tunneling services expose local C2 services through public domains and are a strong evasion signal.",
            "storage": "Cloud storage is commonly abused for payload hosting and exfiltration.",
        }
        return self.make_alert(
            rule_suffix=_RULE_SUFFIX.get(category, "000"),
            alert_type=f"cloud_abuse_{category}",
            title=f"Traffic to {category} service {domain}",
            description=(
                f"{descriptions.get(category, 'Public cloud service abuse detected.')} "
                f"Observed {bucket['dns_count']} DNS queries and {bucket['tls_count']} TLS "
                f"sessions to {domain} ({spec['provider']})."
            ),
            severity=severity,
            confidence=min(0.95, 0.50 + entropy * 0.08),
            timestamp=bucket["first_ts"],
            source_ip=sources[0] if sources else None,
            destination_ip=destinations[0] if destinations else None,
            destination_port=443 if bucket["tls_count"] else 53,
            domain=domain,
            server_name=domain,
            evidence=evidence,
            mitre=spec.get("mitre", list(self.mitre_ids)),
            recommendations=[
                f"Review the {category} resource at {domain} and request takedown if malicious.",
                "Identify the source host and process that contacted the service.",
                "Check for related alerts (beaconing, DNS tunneling) from the same source.",
            ],
            references=[
                "https://attack.mitre.org/techniques/T1102/",
                "https://attack.mitre.org/techniques/T1572/",
            ],
            log_source="dns.log, ssl.log",
            tags=["cloud", category, spec["provider"]],
        )
