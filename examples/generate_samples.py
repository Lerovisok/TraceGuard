#!/usr/bin/env python3
"""Generate realistic Zeek dns.log / ssl.log samples (real #fields/#types headers).

Scenarios: benign background, DNS tunneling (TXT/base32), single+double fast flux,
DGA NXDOMAIN burst, DNS beaconing, TLS beaconing with self-signed cert,
DGA-like SNI with Let's Encrypt, and PaaS (pages.dev) C2 abuse.
Run:  python examples/generate_samples.py [outdir]
"""
import os
import random
import string
import sys

random.seed(42)
T0 = 1764400000.0

DNS_FIELDS = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto trans_id rtt query qclass qclass_name qtype qtype_name rcode rcode_name AA TC RD RA Z answers TTLs rejected".split()
DNS_TYPES = "time string addr port addr port enum count interval string count string count string count string bool bool bool bool count vector[string] vector[interval] bool".split()
SSL_FIELDS = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p version cipher curve server_name resumed last_alert next_protocol established ssl_history cert_chain_fuids client_cert_chain_fuids subject issuer client_subject client_issuer validation_status".split()
SSL_TYPES = "time string addr port addr port string string string string bool string string bool string vector[string] vector[string] string string string string string".split()


def fmt(v):
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "T" if v else "F"
    if isinstance(v, list):
        return ",".join(str(x) for x in v) if v else "(empty)"
    return str(v)


def write_log(path, name, fields, types, rows):
    with open(path, "w") as f:
        f.write("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n")
        f.write(f"#path\t{name}\n#open\t2026-11-29-10-00-00\n")
        f.write("#fields\t" + "\t".join(fields) + "\n")
        f.write("#types\t" + "\t".join(types) + "\n")
        for r in sorted(rows, key=lambda r: r[0]):
            f.write("\t".join(fmt(v) for v in r) + "\n")
        f.write("#close\t2026-11-29-11-00-00\n")


def dns(ts, src, query, qtype="A", rcode="NOERROR", answers=None, ttls=None, resp="8.8.8.8"):
    return [round(ts, 3), f"C{random.randint(1000, 9999)}", src, random.randint(40000, 60000),
            resp, 53, "udp", random.randint(1, 65000), 0.02, query, 1, "C_INTERNET",
            {"A": 1, "TXT": 16, "NULL": 10, "NS": 2, "AAAA": 28}[qtype], qtype,
            0 if rcode == "NOERROR" else 3, rcode, False, False, True, True, 0,
            answers, ttls, False]


def ssl(ts, src, dst, sni, subject, issuer, version="TLSv13"):
    return [round(ts, 3), f"C{random.randint(1000, 9999)}", src, random.randint(40000, 60000),
            dst, 443, version, "TLS_AES_256_GCM_SHA384", "x25519", sni, False, None,
            "h2", True, "Ccs", ["Fabc"], None, subject, issuer, None, None, "ok"]


def rand_label(n, alphabet):
    return "".join(random.choice(alphabet) for _ in range(n))


dns_rows, ssl_rows = [], []
b32 = "abcdefghijklmnopqrstuvwxyz234567"

# Benign background
for i in range(80):
    src = random.choice(["10.0.0.5", "10.0.0.6", "10.0.0.7"])
    q = random.choice(["www.google.com", "mail.google.com", "docs.github.com",
                       "www.microsoft.com", "update.windowsupdate.com",
                       "e12345.dsca.akamaiedge.net", "opensource.github.io"])
    dns_rows.append(dns(T0 + random.uniform(0, 3000), src, q,
                        answers=["142.250.1.10"], ttls=[300]))
for i in range(25):
    src = random.choice(["10.0.0.5", "10.0.0.6", "10.0.0.7"])
    sni = random.choice(["www.google.com", "www.microsoft.com", "github.com"])
    ssl_rows.append(ssl(T0 + random.uniform(0, 3000), src, "142.250.1.10", sni,
                        f"CN={sni}", "CN=GTS CA 1C3,O=Google Trust Services,C=US"))

# 1) DNS tunneling: 60 unique base32 TXT labels
for i in range(60):
    dns_rows.append(dns(T0 + 100 + i, "10.0.0.66",
                        f"{rand_label(40, b32)}.tunnel.evil-c2.net", qtype="TXT",
                        answers=["b32replydata"], ttls=[60]))
# 2) Fast flux (single + double): 12 IPs across 6 /16s, TTL 30, rotating NS
flux_ips = [f"{p}.{random.randint(1, 254)}.{random.randint(1, 254)}"
            for p in ["45.13", "91.24", "185.220", "23.94", "103.75", "196.44"] for _ in range(2)]
for i in range(14):
    dns_rows.append(dns(T0 + 200 + i * 40, random.choice(["10.0.0.5", "10.0.0.6"]),
                        "flux.bad-domain.com", answers=random.sample(flux_ips, 2), ttls=[30, 30]))
for i in range(4):
    dns_rows.append(dns(T0 + 210 + i * 90, "10.0.0.5", "flux.bad-domain.com", qtype="NS",
                        answers=[f"ns{j}.flux.bad-domain.com" for j in range(1 + i * 2, 3 + i * 2)],
                        ttls=[30, 30]))
# 3) DGA: 40 NXDOMAIN random .com, 2 resolve
dga_domains = [rand_label(14, string.ascii_lowercase) + ".com" for _ in range(42)]
for i, d in enumerate(dga_domains):
    ok = i >= 40
    dns_rows.append(dns(T0 + 500 + i * 8, "10.0.0.77", d,
                        rcode="NOERROR" if ok else "NXDOMAIN",
                        answers=["193.42.33.10"] if ok else None, ttls=[60] if ok else None))
    if ok:
        ssl_rows.append(ssl(T0 + 505 + i * 8, "10.0.0.77", "193.42.33.10", d,
                            f"CN={d}", "CN=R3,O=Let's Encrypt,C=US"))
# 4) DNS beaconing: A query every 30s +/- 1s
for i in range(25):
    dns_rows.append(dns(T0 + 800 + i * 30 + random.uniform(-1, 1), "10.0.0.88",
                        "poll.evil-dns.net", answers=["185.220.101.7"], ttls=[30]))
# 5) TLS beaconing: 60s +/- 2s, self-signed cert with unrelated CN
for i in range(30):
    ssl_rows.append(ssl(T0 + 900 + i * 60 + random.uniform(-2, 2), "10.0.0.88",
                        "185.220.101.9", "cdn-sync.evil.net", "CN=localhost", "CN=localhost"))
# 6) PaaS abuse: random-looking tenant on pages.dev, 30 encoded subdomains
for i in range(30):
    dns_rows.append(dns(T0 + 1500 + i * 3, "10.0.0.99",
                        f"{rand_label(22, b32)}.x7q9z2k4m8.pages.dev",
                        answers=["172.67.1.10"], ttls=[300]))

outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
write_log(os.path.join(outdir, "dns.log"), "dns", DNS_FIELDS, DNS_TYPES, dns_rows)
write_log(os.path.join(outdir, "ssl.log"), "ssl", SSL_FIELDS, SSL_TYPES, ssl_rows)
print(f"[samples] {len(dns_rows)} DNS rows, {len(ssl_rows)} SSL rows -> {outdir}")
