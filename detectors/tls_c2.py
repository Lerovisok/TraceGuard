"""Suspicious TLS sessions: self-signed certs, missing SNI, DGA-like SNI,
known-bad JA3, SNI/cert mismatch, legacy TLS. MITRE: T1573, T1071.001.

Let's Encrypt alone is NOT a signal (it is everywhere); it only adds
weight when combined with a DGA-like hostname.
"""
import re
from utils.features import registered_domain, lexical_score


def _cn(subject: str) -> str:
    m = re.search(r"CN=([^,/]+)", subject or "")
    return m.group(1).strip().lower() if m else ""


def _cn_matches(cn: str, sni: str) -> bool:
    if not cn or not sni:
        return True
    if cn.startswith("*."):
        return sni.endswith(cn[1:]) and sni[: -(len(cn) - 1)].count(".") == 0
    return cn == sni


def detect_tls_c2(record: dict, config: dict):
    t = config["thresholds"]["tls_c2"]
    sni = (record.get("server_name") or "").lower().strip(".")
    issuer = record.get("issuer") or ""
    subject = record.get("subject") or ""
    score, reasons = 0.0, []
    if subject and issuer and subject == issuer:
        score += 0.45; reasons.append("self_signed_certificate")
    if not sni and record.get("established") in (True, "T", None):
        score += 0.15; reasons.append("missing_sni")
    if sni:
        reg = registered_domain(sni)
        lex, _ = lexical_score(reg.split(".")[0])
        if lex >= t.get("min_sni_lexical_score", 0.6):
            score += 0.35; reasons.append("dga_like_sni")
            if "let's encrypt" in issuer.lower():
                score += 0.15; reasons.append("free_cert_on_dga_like_domain")
        cn = _cn(subject)
        if cn and not _cn_matches(cn, sni) and registered_domain(cn) != registered_domain(sni):
            score += 0.25; reasons.append("sni_certificate_mismatch")
    ja3 = record.get("ja3")
    if ja3 and ja3 in t.get("bad_ja3", []):
        score += 0.70; reasons.append("known_c2_ja3")
    if record.get("version") in ("TLSv10", "SSLv30", "SSLv3"):
        score += 0.10; reasons.append("legacy_tls_version")
    if score < t.get("min_score", 0.5):
        return None
    return {"score": round(min(score, 1.0), 2), "reasons": reasons}
