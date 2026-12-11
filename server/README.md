# Banned IP data flow

The browser requests `/api/banned` from the 1.50 nginx portal. Nginx proxies that
request to `127.0.0.1:8099`, where `banned_api.py` merges:

1. the local 1.50 fail2ban SQLite database;
2. the 1.40 JSON API at `http://192.168.1.40:8099/banned`.

Records are deduplicated by IP. Existing 1.40 records retain their GeoLite2
metadata; 1.50-only records are enriched locally with the same GeoLite2
City/ASN databases.

The merge service caches its response for 15 seconds. The browser polls every
15 seconds, so this is near-real-time polling rather than a push/WebSocket feed.
