"""Header-aware Zeek log parser: real TSV (#fields/#types), legacy TSV, and JSON.

Stdlib only. Handles #separator, unset (-) and (empty) fields, \\xNN escapes,
vector/set columns (answers, TTLs, ...), and mid-file log rotation headers.
"""
import json
import os
import re

# Fallback schemas for simplified logs without a #fields header (old examples/).
LEGACY_DNS_FIELDS = ["ts", "uid", "id.orig_h", "id.resp_h", "query", "qtype_name", "rcode_name", "ttl"]
LEGACY_SSL_FIELDS = ["ts", "uid", "id.orig_h", "id.resp_h", "server_name", "issuer"]
_LEGACY_TYPES = {"ts": "time", "ttl": "interval", "TTLs": "vector[interval]",
                 "answers": "vector[string]", "id.orig_p": "port", "id.resp_p": "port",
                 "trans_id": "count", "rcode": "count", "qclass": "count", "qtype": "count"}
_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _convert(val, ztype, set_sep):
    if val is None:
        return None
    if ztype in ("time", "interval", "double"):
        try:
            return float(val)
        except ValueError:
            return None 
    if ztype in ("count", "int", "port"):
        try:
            return int(val)
        except ValueError:
            return None
    if ztype == "bool":
        return val == "T"
    if ztype and (ztype.startswith("vector[") or ztype.startswith("set[")):
        if val == "":
            return []
        items = val.split(set_sep)
        inner = ztype[ztype.index("[") + 1: -1]
        return [_convert(v, inner, set_sep) for v in items]
    val = _ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), val)
    return val.replace("[.]", ".")  # refang defanged IOC-style logs


def iter_zeek_log(path: str, default_fields=None):
    if not path or not os.path.exists(path):
        return
    fields, types = default_fields, None
    sep, set_sep, unset, empty = "\t", ",", "-", "(empty)"
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#"):
                parts = line.split("\t")
                if parts[0] == "#fields":
                    fields, types = parts[1:], None
                elif parts[0] == "#types":
                    types = parts[1:]
                elif parts[0] == "#separator" and len(parts) > 1:
                    sep = parts[1].encode().decode("unicode_escape")
                elif parts[0] == "#set_separator" and len(parts) > 1:
                    set_sep = parts[1]
                elif parts[0] == "#unset_field" and len(parts) > 1:
                    unset = parts[1]
                elif parts[0] == "#empty_field" and len(parts) > 1:
                    empty = parts[1]
                continue
            if line.startswith("{"):  # Zeek JSON output
                yield json.loads(line)
                continue
            if not fields:
                continue
            values = line.split(sep)
            rec = {}
            for i, name in enumerate(fields):
                raw = values[i] if i < len(values) else None
                if raw == unset:
                    rec[name] = None
                    continue
                ztype = types[i] if types and i < len(types) else _LEGACY_TYPES.get(name)
                if raw == empty:
                    rec[name] = [] if ztype and ztype.startswith(("vector[", "set[")) else ""
                    continue
                rec[name] = _convert(raw, ztype, set_sep)
            yield rec


def parse_zeek_dns(log_path: str):
    return list(iter_zeek_log(log_path, LEGACY_DNS_FIELDS))


def parse_zeek_ssl(log_path: str):
    return list(iter_zeek_log(log_path, LEGACY_SSL_FIELDS))
