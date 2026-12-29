import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from oracles_service import fleet

URL = "/api/v1/oracles/fleet"


@pytest.fixture
def setup(monkeypatch):
    keys = {"Ed25519": ed25519.Ed25519PrivateKey.generate(), "ES384": ec.generate_private_key(ec.SECP384R1())}
    for tag, key in keys.items():
        prefix = "ORACLES_FLEET_" + tag.upper()
        private = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        public = key.public_key()
        pin = public.public_bytes_raw() if tag == "Ed25519" else public.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        monkeypatch.setenv(prefix + "_PRIVATE_KEY", "test:" + base64.b64encode(private).decode())
        monkeypatch.setenv(prefix + "_PUBLIC_KEY", pin.hex())
    tenant, device = str(uuid4()), str(uuid4())
    monkeypatch.setenv("PLANE_ORACLES_ASSIGNMENT_ENVIRONMENT", "test")
    monkeypatch.setenv("PLANE_ORACLES_ASSIGNMENT_TENANT", tenant)
    token = "hm_msi_" + device + "." + secrets.token_urlsafe()
    headers = {"Authorization": "Bearer " + token, "X-Tenant-ID": tenant}
    measurement = dict(revision_id=str(uuid4()), file_hash="sha256:"+"b"*64, runner_version="bench",
                       runtime_sha256="a"*64, backend="cuda-jetson", metric="tokens_per_second",
                       rate=12, samples=3, passed=True, stub=False, artifact=None, collector_commit=None)
    report = dict(purpose=fleet.PURPOSE, tenant_id=tenant, device_id=device, job_id=str(uuid4()),
                  environment_hash="sha256:"+"e"*64, catalog_id="fixture", suite_id="thin-v1",
                  runtime="nvidia", image_ref="ghcr.io/hyperme-sh/llama-runtime:latest",
                  sample_ms=60000, sustained=True, measurement=measurement, algorithm="ES384")
    bound = {**fleet.scope(), **{k: v for k, v in report.items() if k not in
             ("sample_ms", "sustained", "measurement", "algorithm")},
             "class_id": "agx-large", "machine_verified": True,
             "expires_at": (datetime.now(UTC)+timedelta(minutes=1)).isoformat(),
             **{k: measurement[k] for k in ("revision_id", "file_hash", "artifact", "backend")},
             "approval": dict(algorithm="ES384", verifier_public_key=fleet.key_pair("ES384")[1],
                              runtime_sha256="a"*64, task="chat", runner_version="bench",
                              min_rate=10, min_sample_ms=60000)}

    async def lookup(submitted, digest):
        assert digest == hashlib.sha256(token.encode()).hexdigest()
        return bound

    monkeypatch.setattr(fleet, "assignment", lookup)
    return report, headers, bound


@pytest.mark.parametrize("tag", ["ES384", "Ed25519"])
async def test_signed_plane_bytes(http_client, setup, tag):
    report, headers, bound = setup
    refs = (await http_client.get(URL + "/keys")).json()
    assert refs["default"] == "ES384"
    public = next(row for row in refs["keys"] if row["algorithm"] == tag)
    assert set(public) == {"algorithm", "verifier_public_key"}
    report["algorithm"] = tag
    bound["approval"].update(public)
    response = await http_client.post(URL + "/verify", headers=headers, json=report)
    assert response.status_code == 200
    answer = response.json()
    assert set(answer) == {"signature", "job_id", "revision_id", "algorithm"}
    assert answer["job_id"] == report["job_id"]
    raw = bytes.fromhex(answer["signature"])
    document = {**report, "class_id": bound["class_id"]}
    document.pop("algorithm")
    document["measurement"]["rate"] = 12.0  # Plane normalizes the JSON number.
    message = json.dumps(document, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    pin = bytes.fromhex(public["verifier_public_key"])
    if tag == "Ed25519":
        ed25519.Ed25519PublicKey.from_public_bytes(pin).verify(raw, message)
    else:
        assert len(raw) == 96
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pin)
        der = utils.encode_dss_signature(int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big"))
        key.verify(der, message, ec.ECDSA(hashes.SHA384()))


@pytest.mark.parametrize("field,value", [
    ("purpose", "other"), ("job_id", str(uuid4())), ("class_id", "thor"), ("environment_hash", "sha256:"+"1"*64),
    ("sample_ms", 59999), ("sustained", False), ("algorithm", "Ed25519"), ("image_ref", "other"),
    ("measurement.runtime_sha256", "b"*64), ("measurement.file_hash", "sha256:"+"0"*64),
    ("measurement.revision_id", str(uuid4())), ("measurement.artifact", {}),
    ("measurement.stub", True), ("measurement.passed", False), ("measurement.runner_version", "wrong"),
    ("measurement.samples", 0), ("measurement.rate", 1), ("measurement.backend", "cpu"),
    ("measurement.metric", "frames_per_second"), ("measurement.signature", "old"),
])
async def test_refusal(http_client, setup, field, value):
    report, headers, _ = setup
    if "." in field:
        report["measurement"][field.split(".")[1]] = value
    else:
        report[field] = value
    response = await http_client.post(URL + "/verify", headers=headers, json=report)
    assert response.status_code in (403, 422)
    assert "signature" not in response.json()


async def test_no_authority(http_client, setup, monkeypatch):
    report, headers, bound = setup
    assert (await http_client.post(URL+"/verify", json=report)).status_code == 401
    bound["machine_verified"] = False
    assert (await http_client.post(URL+"/verify", json=report, headers=headers)).status_code == 403
    bound["machine_verified"] = True
    bound["expires_at"] = datetime.now(UTC).isoformat()
    assert (await http_client.post(URL+"/verify", json=report, headers=headers)).status_code == 403
    monkeypatch.setenv("PLANE_ORACLES_ASSIGNMENT_ENVIRONMENT", "production")
    assert (await http_client.get(URL+"/keys")).status_code == 503


@pytest.mark.parametrize("runtime", ["nvidia", "metal", "vulkan"])
async def test_channel_signs_each_measured_build(http_client, setup, runtime):
    report, headers, bound = setup
    report["runtime"] = bound["runtime"] = runtime
    if runtime == "metal":
        report["image_ref"] = bound["image_ref"] = None
        report["measurement"]["runner_version"] = bound["approval"]["runner_version"] = "host-fleet-metal-decode-v1"
        report["measurement"]["collector_commit"] = "a" * 40
        bound["collector_commit"] = "b" * 40
        assert (await http_client.post(URL + "/verify", headers=headers, json=report)).status_code == 403
    if runtime == "vulkan":
        report["image_ref"] = bound["image_ref"] = "ghcr.io/hyperme-sh/llama-runtime:latest-vulkan"
    del bound["approval"]["runtime_sha256"]
    for build in ("a", "b"):
        report["measurement"]["runtime_sha256"] = build * 64
        if runtime == "metal":
            report["measurement"]["collector_commit"] = build * 40
        response = await http_client.post(URL + "/verify", headers=headers, json=report)
        assert response.status_code == 200
    del report["measurement"]["runtime_sha256"]
    assert (await http_client.post(URL + "/verify", headers=headers, json=report)).is_error
