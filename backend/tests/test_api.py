"""Exercise the public trust boundaries using a real transactional database.

Tests deliberately use separate account/device credentials, simulated clock
expiry and repeated requests. PostgreSQL-only row locking is covered by the
optional CI database job rather than inferred from SQLite passing locally.
"""

from datetime import timedelta
import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from focus.app import create_app
from focus.auth import digest
from focus.config import Settings
from focus.models import Account, Base, DevicePolicy, FocusSession, PairingToken
from focus.service import now

TOKEN = "test-owner-token-that-is-at-least-32-characters"


@pytest.fixture
def client(tmp_path):
    """Each test receives fresh persistence, including optional PostgreSQL CI."""
    url = os.getenv("TEST_DATABASE_URL", f"sqlite:///{tmp_path}/test.db")
    app = create_app(Settings(database_url=url, environment="test", dev_token=TOKEN))
    if os.getenv("TEST_DATABASE_URL"):
        Base.metadata.drop_all(app.state.engine)
        Base.metadata.create_all(app.state.engine)
    with TestClient(app) as client:
        client.headers["Authorization"] = "Bearer " + TOKEN
        yield client


def paired(client, platform="windows"):
    token = client.post("/v1/devices/pairing").json()["token"]
    response = client.post("/v1/devices/enroll", json={"token": token, "platform": platform, "name": platform})
    assert response.status_code == 201, response.text
    return response.json()


def start(client, devices, key="start-key-1", rules=None):
    return client.post("/v1/sessions", headers={"Idempotency-Key": key}, json={
        "device_ids": [d["device_id"] for d in devices], "duration_seconds": 120,
        "rules": rules or [{"type": "domain", "value": "YouTube.COM."}]})


def device_headers(device):
    return {"Authorization": "Bearer " + device["device_token"]}


def test_single_use_pairing_and_device_auth_boundary(client):
    token = client.post("/v1/devices/pairing").json()["token"]
    body = {"token": token, "name": "Laptop", "platform": "windows"}
    first = client.post("/v1/devices/enroll", json=body)
    assert first.status_code == 201
    assert client.post("/v1/devices/enroll", json=body).status_code == 400
    assert client.get("/v1/devices", headers=device_headers(first.json())).status_code == 401
    assert client.get("/v1/devices/me/policy").status_code == 401
    with client.app.state.session_factory() as db:
        assert db.get(PairingToken, digest(token)).consumed_at


def test_expired_pairing_and_rate_limit_invalid_attempts(client):
    token = client.post("/v1/devices/pairing").json()["token"]
    with client.app.state.session_factory.begin() as db:
        db.get(PairingToken, digest(token)).expires_at = now() - timedelta(seconds=1)
    body = {"token": token, "name": "Laptop", "platform": "windows"}
    assert client.post("/v1/devices/enroll", json=body).status_code == 400
    for _ in range(29):
        assert client.post("/v1/devices/enroll", json=body).status_code == 400
    assert client.post("/v1/devices/enroll", json=body).status_code == 429


def test_idempotency_conflict_and_monotonic_cancellation(client):
    device = paired(client)
    response = start(client, [device])
    assert response.status_code == 201, response.text
    assert start(client, [device]).json() == response.json()
    assert start(client, [device], "second-key").status_code == 409
    policy = client.get("/v1/devices/me/policy", headers=device_headers(device)).json()
    assert policy["policy_version"] == 1 and policy["ttl_seconds"] <= 120
    assert policy["rules"][0]["value"] == "youtube.com"
    end = client.post(f"/v1/sessions/{response.json()['id']}/end")
    assert end.status_code == 200
    assert client.post(f"/v1/sessions/{response.json()['id']}/end").json() == end.json()
    newer = client.get("/v1/devices/me/policy", headers=device_headers(device)).json()
    assert (newer["policy_version"], newer["state"], newer["rules"], newer["ttl_seconds"]) == (2, "ENDED", [], 0)
    assert start(client, [device], "third-key").status_code == 201
    assert client.get("/v1/devices/me/policy", headers=device_headers(device)).json()["policy_version"] == 3


def test_expiry_without_worker_and_reduced_ttl(client):
    device = paired(client)
    session = start(client, [device]).json()
    with client.app.state.session_factory.begin() as db:
        db.get(FocusSession, session["id"]).expires_at = now() - timedelta(seconds=1)
    policy = client.get("/v1/devices/me/policy", headers=device_headers(device)).json()
    assert policy["state"] == "ENDED" and policy["ttl_seconds"] == 0
    assert client.get("/v1/sessions/current").json() is None


def test_ownership_revocation_and_unpaired_devices(client):
    own = paired(client)
    foreign = paired(client)
    with client.app.state.session_factory.begin() as db:
        from focus.models import Device
        other = Account(auth_subject="other-owner")
        db.add(other)
        db.flush()
        db.get(Device, foreign["device_id"]).account_id = other.id
    assert start(client, [own, foreign]).status_code == 403
    assert client.delete(f"/v1/devices/{foreign['device_id']}").status_code == 404
    assert len(client.get("/v1/devices").json()) == 1
    assert client.delete(f"/v1/devices/{own['device_id']}").status_code == 204
    assert client.get("/v1/devices/me/policy", headers=device_headers(own)).status_code == 401


def test_ack_is_separate_from_health_and_platform_rules(client):
    windows, android = paired(client), paired(client, "android")
    rules = [{"type": "domain", "value": "bücher.example"},
             {"type": "android_package", "value": "com.google.android.youtube", "matching_mode": "exact"}]
    assert start(client, [windows, android], rules=rules).status_code == 201
    for device, count in [(windows, 1), (android, 2)]:
        headers = device_headers(device)
        response = client.get("/v1/devices/me/policy", headers=headers)
        assert response.headers["cache-control"] == "no-store"
        assert len(response.json()["rules"]) == count
        assert response.json()["rules"][0]["value"] == "xn--bcher-kva.example"
        assert client.post("/v1/devices/me/ack", headers=headers, json={"policy_version": 99, "status": "applied"}).status_code == 409
        assert client.post("/v1/devices/me/ack", headers=headers, json={"policy_version": 1, "status": "partial", "error": "Permission denied"}).status_code == 200
        assert client.post("/v1/devices/me/heartbeat", headers=headers, json={"applied_version": 1, "app_status": "denied", "network_status": "degraded"}).status_code == 200
    assert all(d["status"] == "partial" for d in client.get("/v1/sessions/current").json()["deliveries"])
    assert all(d["fresh"] for d in client.get("/v1/devices").json())


@pytest.mark.parametrize("domain", ["https://youtube.com", "*.youtube.com", "127.0.0.1", "example.com/path", "localhost", "foo..com"])
def test_domain_validation(client, domain):
    device = paired(client)
    assert start(client, [device], rules=[{"type": "domain", "value": domain}]).status_code == 422


def test_concurrent_start_postgres(client):
    """Verify the production row-lock path with independent HTTP transactions."""
    if not os.getenv("TEST_DATABASE_URL"):
        pytest.skip("Requires PostgreSQL: CI runs this with a database service")
    device = paired(client)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda key: start(client, [device], key).status_code, ["race-key-1", "race-key-2"]))
    assert sorted(results) == [201, 409]


def test_key_reuse_changed_inputs_and_historical_end(client):
    device = paired(client)
    original = start(client, [device]).json()
    assert start(client, [device], rules=[{"type": "domain", "value": "example.com"}]).status_code == 409
    ended = client.post(f"/v1/sessions/{original['id']}/end").json()
    assert start(client, [device], "new-session-key").status_code == 201
    assert client.post(f"/v1/sessions/{original['id']}/end").json() == ended


def test_atomic_concurrent_redemption_postgres(client):
    if not os.getenv("TEST_DATABASE_URL"):
        pytest.skip("Requires PostgreSQL transaction concurrency")
    token = client.post("/v1/devices/pairing").json()["token"]
    body = {"token": token, "name": "Contending device", "platform": "windows"}
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: client.post("/v1/devices/enroll", json=body).status_code, range(2)))
    assert sorted(results) == [201, 400]
