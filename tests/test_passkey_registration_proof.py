"""Enrolling a second factor on the hub must itself be proven.

A software authenticator produces real WebAuthn registration responses, so these
run the same checks a browser and Touch ID would.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

from ecosystem_policy.step_up import compute_totp

ORIGIN = "http://localhost:8500"
BASE = "/auth/step-up"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


class Device:
    """The part of Touch ID / a security key that matters to the server."""

    def __init__(self, credential_id: str = "Y3JlZC0x"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = credential_id

    def registration(self, challenge, *, origin=ORIGIN, rp_id="localhost", flags=0x45, kind="webauthn.create"):
        point = self.key.public_key().public_numbers()
        cred = base64.urlsafe_b64decode(self.credential_id + "==")
        cose = (
            b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" + point.x.to_bytes(32, "big")
            + b"\x22\x58\x20" + point.y.to_bytes(32, "big")
        )
        auth = (
            hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + bytes(4) + bytes(16)
            + struct.pack(">H", len(cred)) + cred + cose
        )
        spki = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        client = {"type": kind, "challenge": challenge, "origin": origin}
        return {
            "operator_id": "admin",
            "credential_id": self.credential_id,
            "public_key_spki_b64": _b64(spki),
            "challenge": challenge,
            "authenticator_data": _b64(auth),
            "client_data_json": _b64(json.dumps(client).encode()),
        }

    def assertion(self, challenge):
        client = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": ORIGIN}).encode()
        auth = hashlib.sha256(b"localhost").digest() + b"\x05" + struct.pack(">I", 0)
        signature = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {
            "operator_id": "admin",
            "credential_id": self.credential_id,
            "challenge": challenge,
            "signature": _b64(signature),
            "authenticator_data": _b64(auth),
            "client_data_json": _b64(client),
        }


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", "e" * 64)
    for name in (
        "ECOSYSTEM_REGISTRY_FILE", "ECOSYSTEM_CAPABILITIES_FILE", "ECOSYSTEM_NOTIFICATIONS_DB",
        "ECOSYSTEM_AI_PROFILE_FILE", "ECOSYSTEM_POLICY_KEY_DIR", "ECOSYSTEM_POLICY_STATE_FILE",
        "ECOSYSTEM_STEP_UP_FILE", "ECOSYSTEM_APPROVALS_DB",
    ):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    from registry.app import app

    with TestClient(app, headers={"Origin": ORIGIN}) as c:
        yield c


def _post(client, path, **body):
    return client.post(f"{BASE}/{path}", json=body)


def _challenge(client, **body):
    response = _post(client, "passkey/register/options", **{"operator_id": "admin", **body})
    assert response.status_code == 200, response.text
    return response.json()["challenge"]


def _enrol(client, device, **proof):
    return client.post(f"{BASE}/passkey/register", json=device.registration(_challenge(client, **proof)))


def _token(client, device):
    challenge = _post(client, "passkey/authenticate/options", operator_id="admin").json()["challenge"]
    response = client.post(f"{BASE}/passkey/verify", json=device.assertion(challenge))
    assert response.status_code == 200, response.text
    return response.json()["step_up_token"]


def _device_key():
    raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return {"credential_id": "shortcut-1", "public_key": _b64(raw), "algorithm": "ED25519", "label": "iOS Shortcut Key"}


def test_first_passkey_enrols_and_works(client):
    device = Device()
    assert _enrol(client, device).status_code == 200
    assert _token(client, device)


@pytest.mark.parametrize("challenge", ["", "made-up", None])
def test_a_challenge_from_the_hub_is_required(client, challenge):
    body = Device().registration(_challenge(client))
    body["challenge"] = challenge
    assert client.post(f"{BASE}/passkey/register", json=body).status_code == 400


def test_a_challenge_works_once(client):
    device = Device()
    body = device.registration(_challenge(client))
    assert client.post(f"{BASE}/passkey/register", json=body).status_code == 200
    assert client.post(f"{BASE}/passkey/register", json=body).status_code == 400


@pytest.mark.parametrize("missing", ["client_data_json", "authenticator_data"])
def test_the_browser_response_is_required(client, missing):
    body = Device().registration(_challenge(client))
    del body[missing]
    assert client.post(f"{BASE}/passkey/register", json=body).status_code == 400


@pytest.mark.parametrize(
    "wrong",
    [
        {"origin": "https://evil.example"},
        {"rp_id": "evil.example"},
        {"flags": 0x41},  # present, but no Touch ID / PIN check
        {"flags": 0x05},  # no credential included
        {"kind": "webauthn.get"},
    ],
)
def test_a_response_made_elsewhere_is_refused(client, wrong):
    body = Device().registration(_challenge(client), **wrong)
    assert client.post(f"{BASE}/passkey/register", json=body).status_code == 400


def test_a_swapped_key_or_id_is_refused(client):
    for field in ("public_key_spki_b64", "credential_id"):
        challenge = _challenge(client)
        body = Device().registration(challenge)
        body[field] = Device("b3RoZXI").registration(challenge)[field]
        assert client.post(f"{BASE}/passkey/register", json=body).status_code == 400


def test_garbage_is_refused_cleanly(client):
    for bad in ("!!!", "W10", _b64(b"\xff\xfe"), 7, ["x"]):
        for field in ("client_data_json", "authenticator_data", "public_key_spki_b64", "credential_id"):
            body = Device().registration(_challenge(client))
            body[field] = bad
            assert client.post(f"{BASE}/passkey/register", json=body).status_code == 400, (field, bad)


def test_an_enrolled_hub_wants_proof_for_every_new_passkey(client):
    device = Device()
    assert _enrol(client, device).status_code == 200
    assert _post(client, "passkey/register/options", operator_id="admin").status_code == 401
    token = _token(client, device)
    assert _enrol(client, Device("c2Vjb25k"), step_up_token=token).status_code == 200


def test_a_made_up_operator_cannot_enrol_their_way_in(client):
    """Naming an operator with no factors must not skip step-up."""
    assert _enrol(client, Device()).status_code == 200
    assert _post(client, "passkey/register/options", operator_id="mallory").status_code == 401
    assert _post(client, "totp/enroll", operator_id="mallory").status_code == 401
    assert _post(client, "passkey/register", operator_id="mallory", **_device_key()).status_code in (400, 401)


def test_a_totp_cannot_be_added_beside_a_passkey_without_proof(client):
    device = Device()
    assert _enrol(client, device).status_code == 200
    assert _post(client, "totp/enroll", operator_id="admin").status_code == 401
    assert _post(client, "totp/enroll", operator_id="admin", step_up_token=_token(client, device)).status_code == 200


def test_one_operator_cannot_replace_the_factors_of_another(client):
    device = Device()
    assert _enrol(client, device).status_code == 200
    token = _token(client, device)
    # An enrolled operator may add a colleague...
    secret = _post(client, "totp/enroll", operator_id="sam", step_up_token=token).json()["secret"]
    # ...but not take over an account that already has a factor.
    sam = _post(client, "totp/verify", operator_id="sam", code=compute_totp(secret)).json()["step_up_token"]
    assert _post(client, "totp/enroll", operator_id="admin", step_up_token=sam).status_code == 401
    assert _post(client, "passkey/register/options", operator_id="admin", step_up_token=sam).status_code == 401


def test_a_challenge_from_before_the_first_factor_stays_refused(client):
    early = [_challenge(client) for _ in range(2)]
    assert _enrol(client, Device()).status_code == 200
    for challenge in early:
        late = Device("bGF0ZQ").registration(challenge)
        assert client.post(f"{BASE}/passkey/register", json=late).status_code == 401
        assert client.post(f"{BASE}/passkey/register", json=late).status_code in (400, 401)


def test_a_colleagues_proof_expires_once_the_account_has_a_factor(client):
    device = Device()
    assert _enrol(client, device).status_code == 200
    token = _token(client, device)
    pending = Device("cGVuZGluZw").registration(_challenge(client, operator_id="sam", step_up_token=token))
    assert _post(client, "totp/enroll", operator_id="sam", step_up_token=token).status_code == 200
    # Sam now has a factor, so only Sam may add another.
    response = client.post(f"{BASE}/passkey/register", json={**pending, "operator_id": "sam"})
    assert response.status_code == 401


def test_a_typed_totp_code_is_enough_to_add_a_passkey(client):
    """The code is single use, so only the options request may ask for it."""
    secret = _post(client, "totp/enroll", operator_id="admin").json()["secret"]
    assert _enrol(client, Device(), totp_code=compute_totp(secret)).status_code == 200


def test_a_device_key_still_enrols_with_a_challenge(client):
    secret = _post(client, "totp/enroll", operator_id="admin").json()["secret"]
    key = {"operator_id": "admin", **_device_key()}
    token = _post(client, "totp/verify", operator_id="admin", code=compute_totp(secret)).json()["step_up_token"]
    assert _post(client, "passkey/register", **key, step_up_token=token).status_code == 400
    challenge = _challenge(client, step_up_token=token)
    assert _post(client, "passkey/register", **key, challenge=challenge).status_code == 200


def test_the_hub_page_sends_the_whole_response(client):
    page = client.get("/ui").text
    start = page.index('fetch("/auth/step-up/passkey/register", {')
    call = page[start:start + 900]
    for field in ("challenge: opts.challenge", "client_data_json:", "authenticator_data:"):
        assert field in call
    assert "activeStepUpPayload" not in call
