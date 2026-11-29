"""Detect periodic beaconing in conn, DNS, and TLS logs."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..context import AnalysisContext
from ..features import beacon_metrics, normalize_domain
from ..models import Alert
from ..util import mean
from .base import Detector


class BeaconingDetector(Detector):
    id = "beaconing"
    config_key = "beaconing"
    name = "Beaconing"
    description = "Finds low-jitter periodic connections, DNS queries, and TLS sessions consistent with C2 heartbeats."
    rule_prefix = "TG-BEACON"
    mitre_ids = ("T1071.001", "T1071.004")

    def analyze(self, context: AnalysisContext) -> List[Alert]:
        alerts: List[Alert] = []
        alerts.extend(self._conn_beacons(context))
        if self.cfg("dns_beaconing", True):
            alerts.extend(self._dns_beacons(context))
        if self.cfg("tls_beaconing", True):
            alerts.extend(self._tls_beacons(context))
        return self._dedupe(alerts)

    def _criteria(self, metrics: Dict[str, Any]) -> bool:
        return (
            metrics["count"] >= int(self.cfg("min_count", 10))
            and metrics["duration"] >= float(self.cfg("min_window", 300))
            and float(self.cfg("min_interval", 30)) <= metrics["median_interval"]
            and metrics["median_interval"] <= float(self.cfg("max_interval", 3600))
            and metrics["jitter"] <= float(self.cfg("max_jitter", 0.15))
            and metrics["periodicity_score"] >= float(self.cfg("min_periodicity_score", 0.50))
        )

    def _conn_beacons(self, context: AnalysisContext) -> List[Alert]:
        alerts: List[Alert] = []
        for (src_ip, dst_ip, dst_port), records in context.conn_by_pair.items():
            metrics = beacon_metrics([record.ts for record in records])
            if not self._criteria(metrics):
                continue
            alerts.append(
                self._build(
                    rule_suffix="001",
                    alert_type="beaconing_conn",
                    title=f"Periodic connections from {src_ip} to {dst_ip}:{dst_port}",
                    description=(
                        f"{src_ip} contacted {dst_ip}:{dst_port} {metrics['count']} times "
                        f"with a median interval of {metrics['median_interval']:.1f}s and "
                        f"{metrics['jitter'] * 100:.1f}% jitter. Low-jitter periodicity is "
                        "consistent with C2 beaconing."
                    ),
                    metrics=metrics,
                    records=records,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    domain=None,
                    protocol="tcp",
                    mitre=("T1071.001",),
                    log_source="conn.log",
                )
            )
        return alerts

    def _dns_beacons(self, context: AnalysisContext) -> List[Alert]:
        alerts: List[Alert] = []
        grouped: Dict[Tuple[str, str], List[Any]] = defaultdict(list)
        for record in context.dns:
            if record.src_ip and record.query:
                grouped[(record.src_ip, record.query)].append(record)
        for (src_ip, query), records in grouped.items():
            metrics = beacon_metrics([record.ts for record in records])
            if not self._criteria(metrics):
                continue
            alerts.append(
                self._build(
                    rule_suffix="002",
                    alert_type="beaconing_dns",
                    title=f"Periodic DNS queries from {src_ip} to {query}",
                    description=(
                        f"{src_ip} queried {query} {metrics['count']} times with a median "
                        f"interval of {metrics['median_interval']:.1f}s and "
                        f"{metrics['jitter'] * 100:.1f}% jitter. Regular DNS lookups are a "
                        "common C2 heartbeat channel."
                    ),
                    metrics=metrics,
                    records=records,
                    src_ip=src_ip,
                    dst_ip=next((record.dst_ip for record in records if record.dst_ip), None),
                    dst_port=53,
                    domain=query,
                    protocol="udp",
                    mitre=("T1071.004",),
                    log_source="dns.log",
                )
            )
        return alerts

    def _tls_beacons(self, context: AnalysisContext) -> List[Alert]:
        alerts: List[Alert] = []
        grouped: Dict[Tuple[str, str], List[Any]] = defaultdict(list)
        for record in context.ssl:
            if record.src_ip and record.server_name:
                grouped[(record.src_ip, normalize_domain(record.server_name))].append(record)
        for (src_ip, server_name), records in grouped.items():
            metrics = beacon_metrics([record.ts for record in records])
            if not self._criteria(metrics):
                continue
            alerts.append(
                self._build(
                    rule_suffix="003",
                    alert_type="beaconing_tls",
                    title=f"Periodic TLS sessions from {src_ip} to {server_name}",
                    description=(
                        f"{src_ip} established {metrics['count']} TLS sessions to "
                        f"{server_name} with a median interval of "
                        f"{metrics['median_interval']:.1f}s and "
                        f"{metrics['jitter'] * 100:.1f}% jitter. This is consistent with a "
                        "C2 heartbeat over HTTPS."
                    ),
                    metrics=metrics,
                    records=records,
                    src_ip=src_ip,
                    dst_ip=next((record.dst_ip for record in records if record.dst_ip), None),
                    dst_port=next((record.dst_port for record in records if record.dst_port), 443),
                    domain=server_name,
                    protocol="tcp",
                    mitre=("T1071.001",),
                    log_source="ssl.log",
                )
            )
        return alerts

    def _build(
        self,
        *,
        rule_suffix: str,
        alert_type: str,
        title: str,
        description: str,
        metrics: Dict[str, Any],
        records: Iterable[Any],
        src_ip: str,
        dst_ip: Optional[str],
        dst_port: int,
        domain: Optional[str],
        protocol: str,
        mitre: Tuple[str, ...],
        log_source: str,
    ) -> Alert:
        record_list = list(records)
        durations = [
            value
            for value in (getattr(record, "duration", None) for record in record_list)
            if value is not None
        ]
        orig_bytes = [
            value
            for value in (getattr(record, "orig_bytes", None) for record in record_list)
            if value is not None
        ]
        resp_bytes = [
            value
            for value in (getattr(record, "resp_bytes", None) for record in record_list)
            if value is not None
        ]
        severity = "medium"
        if metrics["count"] >= 50 and metrics["jitter"] <= 0.05:
            severity = "high"
        evidence = {
            **metrics,
            "mean_duration": round(mean(durations), 3) if durations else None,
            "total_orig_bytes": sum(orig_bytes) if orig_bytes else None,
            "total_resp_bytes": sum(resp_bytes) if resp_bytes else None,
            "protocol": protocol,
            "unique_sources": 1,
        }
        return self.make_alert(
            rule_suffix=rule_suffix,
            alert_type=alert_type,
            title=title,
            description=description,
            severity=severity,
            confidence=min(0.97, 0.45 + metrics["periodicity_score"] * 0.5),
            timestamp=min((record.ts for record in record_list if record.ts), default=None),
            source_ip=src_ip,
            source_port=record_list[0].src_port if record_list else None,
            destination_ip=dst_ip,
            destination_port=dst_port,
            domain=domain,
            server_name=domain,
            evidence=evidence,
            mitre=list(mitre),
            recommendations=[
                "Inspect the source process and command line that generated the traffic.",
                "Check whether the destination is a known benign service for this host.",
                "Look for matching jitter and interval patterns from other hosts to find a campaign.",
            ],
            references=[
                "https://attack.mitre.org/techniques/T1071/001/",
                "https://attack.mitre.org/techniques/T1071/004/",
            ],
            log_source=log_source,
            tags=["beaconing", protocol],
        )

    @staticmethod
    def _dedupe(alerts: List[Alert]) -> List[Alert]:
        """Prefer conn.log evidence over ssl.log evidence for the same 5-tuple."""
        best: Dict[Tuple[Any, ...], Alert] = {}
        priority = {"beaconing_conn": 3, "beaconing_tls": 2, "beaconing_dns": 1}
        for alert in alerts:
            if alert.alert_type == "beaconing_dns":
                key = (alert.source_ip or "", "dns", alert.domain or "")
            else:
                key = (
                    alert.source_ip or "",
                    alert.destination_ip or "",
                    int(alert.destination_port or 0),
                )
            current = best.get(key)
            if current is None:
                best[key] = alert
                continue
            new_priority = priority.get(alert.alert_type, 0)
            current_priority = priority.get(current.alert_type, 0)
            if new_priority > current_priority or (
                new_priority == current_priority and alert.confidence > current.confidence
            ):
                best[key] = alert
        return list(best.values())
