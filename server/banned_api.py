#!/usr/bin/env python3
"""Merged fail2ban banned-IP API for the 1.50 portal node.

Data flow:
  1.50 local fail2ban SQLite
  + 1.40 banned API (http://192.168.1.40:8099/banned)
  -> deduplicate by IP
  -> enrich local-only IPs with GeoLite2
  -> JSON on 127.0.0.1:8099 for nginx /api/banned
"""
import json
import sqlite3
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import maxminddb

DB = "/var/lib/fail2ban/fail2ban.sqlite3"
CITY = "/var/lib/crowdsec/data/GeoLite2-City.mmdb"
ASN = "/var/lib/crowdsec/data/GeoLite2-ASN.mmdb"
REMOTE = "http://192.168.1.40:8099/banned"
BIND = ("127.0.0.1", 8099)
CACHE_TTL = 15
REMOTE_TIMEOUT = 5

_cache = {"ts": 0, "body": b""}
_remote_cache = {"ts": 0, "ips": [], "ok": False}
_lock = threading.Lock()

city_db = maxminddb.open_database(CITY)
asn_db = maxminddb.open_database(ASN)


def local_ips():
    con = sqlite3.connect("file:%s?mode=ro" % DB, uri=True, timeout=3)
    try:
        rows = con.execute("select ip, bantime from bips").fetchall()
    finally:
        con.close()
    seen = {}
    for ip, bantime in rows:
        seen.setdefault(ip, bantime)
    return sorted(seen)


def enrich(ip):
    city = city_db.get(ip) or {}
    asn = asn_db.get(ip) or {}
    location = city.get("location") or {}
    city_names = (city.get("city") or {}).get("names") or {}
    name = city_names.get("zh-CN") or city_names.get("en") or ""
    lat = location.get("latitude")
    lon = location.get("longitude")
    return [
        ip,
        (city.get("country") or {}).get("iso_code") or "??",
        str(asn.get("autonomous_system_number") or ""),
        asn.get("autonomous_system_organization") or "",
        round(lat, 3) if lat is not None else None,
        round(lon, 3) if lon is not None else None,
        name,
    ]


def remote_ips():
    try:
        req = urllib.request.Request(REMOTE, headers={"User-Agent": "family-portal-ban-merge/1.0"})
        with urllib.request.urlopen(req, timeout=REMOTE_TIMEOUT) as response:
            payload = json.load(response)
        items = [item for item in payload.get("ips", []) if isinstance(item, list) and item and item[0]]
        _remote_cache["ips"] = items
        _remote_cache["ts"] = time.time()
        _remote_cache["ok"] = True
    except Exception:
        # Keep the last good 1.40 snapshot during a brief internal-network failure.
        pass
    return list(_remote_cache["ips"]), bool(_remote_cache["ok"])


def build():
    merged = {}
    source_nodes = 0
    sources = {}

    try:
        remote, remote_ok = remote_ips()
        for item in remote:
            merged[item[0]] = item
        if remote_ok:
            source_nodes += 1
            sources["1.40"] = len(remote)
    except Exception:
        pass

    try:
        local = local_ips()
        source_nodes += 1
        sources["1.50"] = len(local)
        for ip in local:
            if ip not in merged:
                merged[ip] = enrich(ip)
    except Exception:
        local = []

    ips = [merged[ip] for ip in sorted(merged)]
    body = {
        "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total": len(ips),
        "v4": sum(1 for item in ips if ":" not in item[0]),
        "v6": sum(1 for item in ips if ":" in item[0]),
        "source_nodes": source_nodes,
        "sources": sources,
        "ips": ips,
    }
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()


class Handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.end_headers()

    def do_GET(self):
        if self.path.split("?")[0] not in ("/", "/banned", "/api/banned"):
            self.send_response(404)
            self.end_headers()
            return
        with _lock:
            if time.time() - _cache["ts"] > CACHE_TTL:
                _cache["body"] = build()
                _cache["ts"] = time.time()
            body = _cache["body"]
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(BIND, Handler).serve_forever()
