"""Detect suspicious X.509 certificates (self-signed, expired, weak signatures)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..context import AnalysisContext
from ..features import normalize_domain
from ..models import Alert, SSLRecord
from .base import Detector


class CertificateDetector(Detector):
    id = "certificate"
    config_key = "certificate"
    name = "Certificate Abuse"
    description = "Finds self-signed, expired, not-yet-valid, and weakly signed TLS certificates."
    rule_prefix = "TG-CERT"
    mitre_ids = ("T1071.001",)

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        buckets: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for record in context.ssl:
            subject = (record.subject or "").strip()
            issuer = (record.issuer or "").strip()
            if not subject and not issuer:
                continue
            cert_key = (subject.lower(), issuer.lower())
            bucket = buckets.setdefault(
                cert_key,
                {
                    "record": record,
                    "occurrences": 0,
                    "snis": set(),
                    "sources": set(),
                    "destinations": set(),
                },
            )
            bucket["occurrences"] += 1
            if record.server_name:
                bucket["snis"].add(normalize_domain(record.server_name))
            if record.src_ip:
                bucket["sources"].add(record.src_ip)
            if record.dst_ip:
                bucket["destinations"].add(record.dst_ip)

        alerts: List[Alert] = []
        for bucket in buckets.values():
            alerts.extend(self._evaluate(bucket))
        return alerts

    def _evaluate(self, bucket: Dict[str, Any]) -> List[Alert]:
        record: SSLRecord = bucket["record"]
        subject = (record.subject or "").strip()
        issuer = (record.issuer or "").strip()
        snis = sorted(bucket["snis"])
        evidence_base: Dict[str, Any] = {
            "subject": subject,
            "issuer": issuer,
            "server_names": snis[:20],
            "occurrences": bucket["occurrences"],
            "source_ips": sorted(bucket["sources"])[:20],
            "destination_ips": sorted(bucket["destinations"])[:20],
            "validation_status": record.validation_status,
            "not_valid_before": record.not_valid_before,
            "not_valid_after": record.not_valid_after,
        }
        alerts: List[Alert] = []
        common = dict(
            timestamp=record.ts,
            source_ip=next(iter(sorted(bucket["sources"])), None),
            source_port=record.src_port,
            destination_ip=next(iter(sorted(bucket["destinations"])), None),
            destination_port=record.dst_port,
            domain=snis[0] if snis else None,
            server_name=snis[0] if snis else None,
            log_source="ssl.log",
            tags=["tls", "certificate"],
        )

        if self.cfg("alert_self_signed", True) and self._is_self_signed(record):
            alerts.append(
                self.make_alert(
                    rule_suffix="001",
                    alert_type="certificate_self_signed",
                    title="Self-signed TLS certificate in use",
                    description=(
                        f"The certificate for {subject or 'an unknown subject'} is self-signed "
                        f"(issuer: {issuer or 'unknown'}). Self-signed certificates are common in "
                        "malware C2 and lateral-movement tooling because they require no "
                        "certificate authority."
                    ),
                    severity="medium",
                    confidence=0.65,
                    evidence={**evidence_base, "self_signed": True},
                    recommendations=[
                        "Confirm whether the destination is expected to use a private CA.",
                        "Inspect the destination host and the source process.",
                        "Pivot on the certificate serial and fingerprint if available.",
                    ],
                    references=["https://attack.mitre.org/techniques/T1071/001/"],
                    **common,
                )
            )

        if self.cfg("alert_expired", True) and self._is_expired(record):
            alerts.append(
                self.make_alert(
                    rule_suffix="002",
                    alert_type="certificate_expired",
                    title="Expired TLS certificate in use",
                    description=(
                        f"The certificate for {subject or 'an unknown subject'} expired before "
                        f"this session (not_valid_after={record.not_valid_after}). Expired "
                        "certificates are often seen on abandoned or hijacked C2 infrastructure."
                    ),
                    severity="medium",
                    confidence=0.60,
                    evidence={**evidence_base, "expired": True},
                    recommendations=[
                        "Check whether the destination is still actively used.",
                        "Compare the certificate with passive DNS and historical TLS data.",
                    ],
                    references=["https://attack.mitre.org/techniques/T1071/001/"],
                    **common,
                )
            )

        if self.cfg("alert_not_yet_valid", True) and self._is_not_yet_valid(record):
            alerts.append(
                self.make_alert(
                    rule_suffix="003",
                    alert_type="certificate_not_yet_valid",
                    title="TLS certificate used before its validity window",
                    description=(
                        f"The certificate for {subject or 'an unknown subject'} was not yet valid "
                        f"at session time (not_valid_before={record.not_valid_before}). This can "
                        "indicate a replayed certificate or a misconfigured C2 endpoint."
                    ),
                    severity="high",
                    confidence=0.70,
                    evidence={**evidence_base, "not_yet_valid": True},
                    recommendations=[
                        "Inspect the endpoint clock and the certificate serial.",
                        "Block the destination if it is not a known internal service.",
                    ],
                    references=["https://attack.mitre.org/techniques/T1071/001/"],
                    **common,
                )
            )

        if self.cfg("alert_weak_signature", True):
            weak = self._weak_signature(record)
            if weak:
                alerts.append(
                    self.make_alert(
                        rule_suffix="004",
                        alert_type="certificate_weak_signature",
                        title=f"Weak certificate signature: {weak}",
                        description=(
                            f"The certificate for {subject or 'an unknown subject'} uses the "
                            f"deprecated signature algorithm {weak}. Weak signatures are "
                            "sometimes seen on commodity malware and old C2 frameworks."
                        ),
                        severity="medium",
                        confidence=0.55,
                        evidence={**evidence_base, "weak_signature": weak},
                        recommendations=[
                            "Confirm the destination's ownership and patching status.",
                            "Retain the certificate for retro-hunting.",
                        ],
                        references=["https://attack.mitre.org/techniques/T1071/001/"],
                        **common,
                    )
                )
        return alerts

    @staticmethod
    def _is_self_signed(record: SSLRecord) -> bool:
        status = (record.validation_status or "").lower()
        if "self" in status and "signed" in status:
            return True
        subject = (record.subject or "").strip().lower()
        issuer = (record.issuer or "").strip().lower()
        return bool(subject and issuer and subject == issuer)

    @staticmethod
    def _is_expired(record: SSLRecord) -> bool:
        return bool(
            record.ts is not None
            and record.not_valid_after is not None
            and record.ts > record.not_valid_after
        )

    @staticmethod
    def _is_not_yet_valid(record: SSLRecord) -> bool:
        return bool(
            record.ts is not None
            and record.not_valid_before is not None
            and record.ts < record.not_valid_before
        )

    @staticmethod
    def _weak_signature(record: SSLRecord) -> Optional[str]:
        for key, value in record.raw.items():
            key_lower = str(key).lower()
            if "signature" in key_lower or "sig_alg" in key_lower or "hash" in key_lower:
                text = str(value).lower()
                for algorithm in ("md5", "md2", "sha1"):
                    if algorithm in text:
                        return algorithm
        return None
