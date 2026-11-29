"""Detect TLS C2 indicators: SNI/certificate mismatch and DGA certificates."""

from __future__ import annotations

import re
from typing import List, Optional

from ..context import AnalysisContext
from ..features import is_ip_address, normalize_domain, registrable_domain
from ..models import Alert
from .base import Detector
from .dga import DGADetector

_CN_RE = re.compile(r"(?:^|[,/])\s*CN\s*=\s*([^,/]+)", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_*-]+\.)+[a-z]{2,}$", re.IGNORECASE)


def extract_cn(subject: str) -> Optional[str]:
    """Extract the common name from an X.509 subject string."""
    if not subject:
        return None
    match = _CN_RE.search(subject)
    if match:
        return match.group(1).strip().strip('"')
    if _DOMAIN_RE.match(subject.strip()):
        return subject.strip()
    return None


def _cert_name_from_san(entry: str) -> Optional[str]:
    text = str(entry).strip()
    if ":" in text:
        prefix, _, value = text.partition(":")
        if prefix.strip().upper() in {"DNS", "HOSTNAME", "IP"}:
            text = value.strip()
    text = text.strip().strip('"')
    return normalize_domain(text) or None


def certificate_names(record) -> List[str]:
    """Return the domain names asserted by a certificate record."""
    names: List[str] = []
    for entry in record.san or []:
        name = _cert_name_from_san(entry)
        if name and name not in names:
            names.append(name)
    cn = extract_cn(record.subject)
    if cn:
        normalized = normalize_domain(cn)
        if normalized and normalized not in names:
            names.append(normalized)
    return [name for name in names if name and ("." in name or is_ip_address(name))]


def cert_name_matches(server_name: str, cert_name: str) -> bool:
    """Return True when an SNI is covered by a certificate name (including wildcards)."""
    sni = normalize_domain(server_name)
    name = normalize_domain(cert_name)
    if not sni or not name:
        return False
    if name.startswith("*."):
        suffix = name[2:]
        return sni.endswith("." + suffix) and sni != suffix
    return sni == name or sni.endswith("." + name)


class TLSC2Detector(Detector):
    id = "tls_c2"
    config_key = "tls_c2"
    name = "TLS C2"
    description = "Finds TLS sessions where the SNI does not match the certificate, plus DGA domains using trusted CAs."
    rule_prefix = "TG-TLS-C2"
    mitre_ids = ("T1071.001", "T1090.004")

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        alerts: List[Alert] = []
        dga_detector = DGADetector(self.full_config)
        dga_threshold = float(self.cfg("dga_score_threshold", 0.62))

        for record in context.ssl:
            sni = normalize_domain(record.server_name)
            subject = record.subject or ""
            issuer = record.issuer or ""
            cert_names = certificate_names(record)
            issuer_lower = issuer.lower()

            if self.cfg("alert_sni_mismatch", True) and sni and not is_ip_address(sni):
                if cert_names and not any(cert_name_matches(sni, name) for name in cert_names):
                    alerts.append(
                        self.make_alert(
                            rule_suffix="001",
                            alert_type="tls_sni_mismatch",
                            title=f"TLS SNI does not match certificate for {sni}",
                            description=(
                                f"The client requested {sni} but the server presented a "
                                f"certificate for {', '.join(cert_names[:3])}. SNI/certificate "
                                "mismatch can indicate domain fronting, a hijacked CDN, or C2 "
                                "traffic hidden behind a legitimate-looking hostname."
                            ),
                            severity="high" if "let's encrypt" in issuer_lower else "medium",
                            confidence=0.80,
                            timestamp=record.ts,
                            source_ip=record.src_ip,
                            source_port=record.src_port,
                            destination_ip=record.dst_ip,
                            destination_port=record.dst_port,
                            domain=sni,
                            server_name=sni,
                            evidence={
                                "sni": sni,
                                "subject": subject,
                                "issuer": issuer,
                                "cert_names": cert_names[:10],
                                "ja3": record.ja3,
                                "cipher": record.cipher,
                            },
                            recommendations=[
                                "Inspect the destination IP and its hosting provider.",
                                "Compare the certificate's SANs with the requested SNI.",
                                "Hunt for other sessions presenting the same certificate or JA3.",
                            ],
                            references=["https://attack.mitre.org/techniques/T1090/004/"],
                            log_source="ssl.log",
                            tags=["tls", "sni", "domain_fronting"],
                        )
                    )

            if self.cfg("alert_letsencrypt_dga", True) and sni:
                registrable = registrable_domain(sni)
                score, features = dga_detector.score_domain(registrable)
                if score >= dga_threshold and (
                    "let's encrypt" in issuer_lower or "letsencrypt" in issuer_lower
                ):
                    alerts.append(
                        self.make_alert(
                            rule_suffix="002",
                            alert_type="tls_letsencrypt_dga",
                            title=f"Let's Encrypt certificate on suspected DGA domain {sni}",
                            description=(
                                f"{sni} scored {score:.2f} on the DGA model and uses a Let's "
                                "Encrypt certificate. Free, automated certificates are routinely "
                                "abused to make C2 endpoints look trustworthy."
                            ),
                            severity="high" if score >= 0.75 else "medium",
                            confidence=min(0.95, 0.55 + score * 0.4),
                            timestamp=record.ts,
                            source_ip=record.src_ip,
                            source_port=record.src_port,
                            destination_ip=record.dst_ip,
                            destination_port=record.dst_port,
                            domain=sni,
                            server_name=sni,
                            evidence={
                                "sni": sni,
                                "registrable_domain": registrable,
                                "issuer": issuer,
                                "dga_score": round(score, 3),
                                "dga_features": features,
                            },
                            recommendations=[
                                f"Block {registrable} and inspect the TLS session metadata.",
                                "Check passive DNS for other domains resolving to the same IP.",
                                "Look for beaconing from the source to this destination.",
                            ],
                            references=["https://attack.mitre.org/techniques/T1071/001/"],
                            log_source="ssl.log",
                            tags=["tls", "letsencrypt", "dga"],
                        )
                    )

            if self.cfg("alert_missing_sni", False) and not sni and subject:
                alerts.append(
                    self.make_alert(
                        rule_suffix="003",
                        alert_type="tls_missing_sni",
                        title="TLS session without Server Name Indication",
                        description=(
                            "A TLS handshake carried no SNI. Some malware and tunneling tools "
                            "omit SNI to avoid domain-based logging, though this also occurs in "
                            "legitimate software."
                        ),
                        severity="low",
                        confidence=0.35,
                        timestamp=record.ts,
                        source_ip=record.src_ip,
                        source_port=record.src_port,
                        destination_ip=record.dst_ip,
                        destination_port=record.dst_port,
                        domain=extract_cn(subject),
                        server_name=None,
                        evidence={"subject": subject, "issuer": issuer, "ja3": record.ja3},
                        recommendations=[
                            "Confirm whether the source is expected to use SNI-less TLS.",
                            "Pivot on the destination IP and JA3.",
                        ],
                        references=["https://attack.mitre.org/techniques/T1071/001/"],
                        log_source="ssl.log",
                        tags=["tls", "sni"],
                    )
                )

            allowed_ports = {int(port) for port in self.cfg("allowed_ports", [443, 8443])}
            if (
                self.cfg("alert_non_standard_port", False)
                and record.dst_port
                and record.dst_port not in allowed_ports
                and sni
            ):
                alerts.append(
                    self.make_alert(
                        rule_suffix="004",
                        alert_type="tls_non_standard_port",
                        title=f"TLS to non-standard port {record.dst_port} for {sni}",
                        description=(
                            f"The client negotiated TLS with {sni} on port {record.dst_port}. "
                            "C2 frameworks often use non-standard ports to bypass egress controls."
                        ),
                        severity="low",
                        confidence=0.45,
                        timestamp=record.ts,
                        source_ip=record.src_ip,
                        source_port=record.src_port,
                        destination_ip=record.dst_ip,
                        destination_port=record.dst_port,
                        domain=sni,
                        server_name=sni,
                        evidence={"sni": sni, "issuer": issuer, "ja3": record.ja3},
                        recommendations=[
                            "Verify whether the port is expected for this application.",
                            "Inspect the destination IP and certificate details.",
                        ],
                        references=["https://attack.mitre.org/techniques/T1071/001/"],
                        log_source="ssl.log",
                        tags=["tls", "port"],
                    )
                )
        return alerts
