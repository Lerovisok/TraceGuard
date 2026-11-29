"""Offline feature extraction shared by TraceGuard detectors (stdlib only)."""
import math
import re
from collections import Counter

VOWELS = set("aeiou")
# Common English bigrams - real words/domains hit many, random strings almost none.
COMMON_BIGRAMS = set(
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng "
    "se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur".split()
)
# Multi-part public suffixes (offline mini-PSL; extend as needed).
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "co.nz",
    "com.br", "com.cn", "com.mx", "co.in", "co.za", "com.sg", "com.tr", "com.hk", "com.tw",
}
# Shared-hosting platforms: the tenant label is the "registered domain" boundary.
PLATFORM_SUFFIXES = {
    "github.io", "pages.dev", "workers.dev", "firebaseio.com", "web.app",
    "azurewebsites.net", "cloudapp.net", "herokuapp.com", "netlify.app",
    "vercel.app", "blogspot.com", "cloudfront.net", "s3.amazonaws.com",
}
NOISE_SUFFIXES = ("in-addr.arpa", "ip6.arpa", ".local", ".lan", ".home", ".internal",
                  ".localhost", ".corp", ".arpa")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def vowel_ratio(s: str) -> float:
    clean = [c for c in s.lower() if c.isalpha()]
    if not clean:
        return 0.0
    return sum(c in VOWELS for c in clean) / len(clean)


def digit_ratio(s: str) -> float:
    clean = [c for c in s if c.isalnum()]
    if not clean:
        return 0.0
    return sum(c.isdigit() for c in clean) / len(clean)


def max_consonant_run(s: str) -> int:
    best = run = 0
    for c in s.lower():
        if c.isalpha() and c not in VOWELS:
            run += 1
            best = max(best, run)
        elif c.isalpha():
            run = 0
    return best


def bigram_score(s: str) -> float:
    clean = re.sub(r"[^a-z]", "", s.lower())
    grams = [clean[i:i + 2] for i in range(len(clean) - 1)]
    if not grams:
        return 1.0
    return sum(g in COMMON_BIGRAMS for g in grams) / len(grams)


def charset_of(label: str):
    """Detect encoded payloads: hex / base32 / base64url. Returns name or None."""
    l = label.rstrip("=")
    if len(l) >= 12 and re.fullmatch(r"[0-9a-fA-F]+", l):
        return "hex"
    if len(l) >= 16 and re.fullmatch(r"[a-z2-7]+", l.lower()) and any(c.isdigit() for c in l):
        return "base32"
    if (len(l) >= 16 and re.fullmatch(r"[A-Za-z0-9_-]+", l)
            and any(c.isupper() for c in l) and any(c.islower() for c in l)
            and any(c.isdigit() for c in l)):
        return "base64url"
    return None


def registered_domain(host: str) -> str:
    """Offline eTLD+1 approximation, platform-aware (evil.github.io -> evil.github.io)."""
    host = (host or "").strip(".").lower()
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last2 = ".".join(labels[-2:])
    if last2 in MULTI_SUFFIXES or last2 in PLATFORM_SUFFIXES:
        return ".".join(labels[-3:])
    return last2


def subdomain_part(host: str) -> str:
    host = (host or "").strip(".").lower()
    reg = registered_domain(host)
    return host[: -(len(reg) + 1)] if host.endswith("." + reg) else ""


def is_noise_domain(host: str) -> bool:
    h = (host or "").lower().strip(".")
    if not h or "." not in h:
        return True
    if any(h.endswith(s) for s in NOISE_SUFFIXES):
        return True
    return any(lbl.startswith("_") for lbl in h.split("."))  # SRV/DKIM/DMARC etc.


def lexical_score(label: str):
    """DGA-likeness of a single label. Returns (score 0..1, reasons)."""
    l = (label or "").lower()
    if len(l) < 8:
        return 0.0, []
    score, reasons = 0.0, []
    ent = shannon_entropy(l)
    if ent >= 3.4:
        score += 0.25; reasons.append(f"high_entropy({ent:.2f})")
    vr = vowel_ratio(l)
    if vr <= 0.22:
        score += 0.25; reasons.append(f"low_vowel_ratio({vr:.2f})")
    bg = bigram_score(l)
    if bg <= 0.30:
        score += 0.25; reasons.append(f"low_bigram_score({bg:.2f})")
    dr = digit_ratio(l)
    if dr >= 0.25:
        score += 0.10; reasons.append(f"high_digit_ratio({dr:.2f})")
    if max_consonant_run(l) >= 5:
        score += 0.15; reasons.append("long_consonant_run")
    cs = charset_of(l)
    if cs:
        score += 0.30; reasons.append(f"encoded_charset({cs})")
    return min(score, 1.0), reasons
