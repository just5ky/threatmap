"""Security regression tests for the threatmap public API.

Run ONLY against the isolated stack in tests/docker-compose.test.yml —
never against production. The injection-probe and rate-limit tests are
designed to trip exactly the defenses this app implements; against the
real public site they'd instead risk tripping CrowdSec's own bouncer and
getting the tester's IP banned. This is also the suite CI runs (see step
7) before every image push to ghcr.io.

    docker compose -f tests/docker-compose.test.yml up -d --build --wait
    pip install -r tests/requirements.txt
    THREATMAP_BASE_URL=http://localhost:8090 pytest tests/ -v
    docker compose -f tests/docker-compose.test.yml down -v
"""
import os

import pytest
import requests

BASE_URL = os.environ.get("THREATMAP_BASE_URL", "http://localhost:8090")

ALLOWED_RECENT_FIELDS = {
    "id", "createdAt", "scenario", "sourceIp", "sourceCountry",
    "sourceAsName", "lat", "lon", "eventsCount", "kind",
    "threatActor", "threatIntelSource",
}
FORBIDDEN_SUBSTRINGS = ("target_fqdn", "justsky.in", "172.19.", "\"message\"", "\"meta\"")


def test_healthz_ok():
    r = requests.get(f"{BASE_URL}/healthz", timeout=5)
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_summary_shape():
    r = requests.get(f"{BASE_URL}/api/summary", timeout=5)
    assert r.status_code == 200
    body = r.json()
    for key in ("alertsLast24h", "alertsLast7d", "alertsTotal", "activeBans", "uniqueAttackersLast24h"):
        assert isinstance(body[key], int) and body[key] >= 0
    assert body["alertsLast24h"] >= 2  # 2 seed rows are within the last 24h


def test_recent_field_allowlist():
    r = requests.get(f"{BASE_URL}/api/recent?limit=5", timeout=5)
    assert r.status_code == 200
    items = r.json()["items"]
    assert 1 <= len(items) <= 5
    for item in items:
        leaked = set(item.keys()) - ALLOWED_RECENT_FIELDS
        assert not leaked, f"leaked field(s): {leaked}"
    body_text = r.text
    for forbidden in FORBIDDEN_SUBSTRINGS:
        assert forbidden not in body_text


def test_recent_limit_is_clamped():
    r = requests.get(f"{BASE_URL}/api/recent?limit=999999", timeout=5)
    assert r.status_code == 200
    assert len(r.json()["items"]) <= 200


@pytest.mark.parametrize("dimension,window", [
    ("scenario; DROP TABLE alerts;--", "24h"),
    ("scenario", "24h; SELECT pg_sleep(5)"),
    ("../../etc/passwd", "24h"),
    ("scenario", "1000y"),
    ("source_country", "24h"),  # real column name, but not an allowed dimension key
])
def test_top_rejects_invalid_params(dimension, window):
    r = requests.get(f"{BASE_URL}/api/top", params={"dimension": dimension, "window": window}, timeout=5)
    assert r.status_code == 400
    assert "error" in r.json()


def test_top_still_works_after_injection_attempts():
    # the table must still be intact and queryable after the probes above
    r = requests.get(f"{BASE_URL}/api/top?dimension=scenario&window=24h", timeout=5)
    assert r.status_code == 200
    assert isinstance(r.json()["items"], list)


def test_security_headers_present():
    r = requests.get(f"{BASE_URL}/", timeout=5)
    headers = r.headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert "'unsafe-inline'" not in headers["Content-Security-Policy"]
    assert headers["Strict-Transport-Security"].startswith("max-age=")


def test_directory_listing_is_blocked():
    r = requests.get(f"{BASE_URL}/vendor/", timeout=5)
    assert r.status_code == 404


def test_error_responses_do_not_leak_internals():
    r = requests.get(f"{BASE_URL}/api/top?dimension=bogus&window=24h", timeout=5)
    assert r.status_code == 400
    assert "postgres" not in r.text.lower()
    assert "pgx" not in r.text.lower()


def test_rate_limiter_engages():
    statuses = [requests.get(f"{BASE_URL}/api/summary", timeout=5).status_code for _ in range(150)]
    assert 429 in statuses, "expected at least one 429 once the per-IP burst is exceeded"
