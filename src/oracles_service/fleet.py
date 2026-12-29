"""Independent verifier for the Plane fleet v1 assignment contract."""
import base64
import hashlib
import json
import os
import re
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

import httpx
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from oracles_service.tenant import require_tenant_id

router = APIRouter(prefix="/oracles/fleet", tags=["fleet"])
PURPOSE = "plane-fleet-benchmark-v1"
METRICS = {"chat": "tokens_per_second", "vision": "frames_per_second",
           "speech": "audio_seconds_per_second", "embedding": "embeddings_per_second"}
UNAVAILABLE = "Fleet verifier unavailable"
DENIED = "Measurement differs from active assignment"
Algorithm = Literal["Ed25519", "ES384"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class Artifact(Strict):
    target: str
    backend: str
    compiler_version: str
    runtime_version: str
    soc_id: int | None = None
    files: dict[str, str] = Field(min_length=1, max_length=64)


class Measurement(Strict):
    revision_id: str = Field(max_length=36)
    file_hash: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    runtime_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    runner_version: str = Field(min_length=1, max_length=64)
    backend: str = Field(min_length=1, max_length=64)
    metric: str
    rate: float = Field(gt=0)
    samples: int = Field(gt=0)
    passed: bool
    stub: bool
    artifact: Artifact | None = None
    collector_commit: str | None = Field(default=None, pattern=r"^[a-f0-9]{40}$")


class Report(Strict):
    purpose: Literal["plane-fleet-benchmark-v1"]
    algorithm: Algorithm
    tenant_id: str
    device_id: str
    job_id: str
    environment_hash: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    class_id: str | None = None
    catalog_id: str
    suite_id: str
    runtime: str
    image_ref: str | None
    sample_ms: int = Field(gt=0)
    sustained: bool
    measurement: Measurement


def scope():
    environment = os.getenv("PLANE_ORACLES_ASSIGNMENT_ENVIRONMENT")
    tenant = os.getenv("PLANE_ORACLES_ASSIGNMENT_TENANT")
    if environment not in ("test", "production") or not tenant:
        raise HTTPException(503, UNAVAILABLE)
    return dict(environment=environment, tenant_id=tenant,
                network=os.getenv("HYPERMESH_NETWORK_ID", "hyperme.sh"))


def key_pair(algorithm):
    prefix = "ORACLES_FLEET_" + algorithm.upper()
    try:
        tier, encoded = os.environ[prefix + "_PRIVATE_KEY"].split(":", 1)
        if tier != scope()["environment"]:
            raise ValueError
        key = serialization.load_der_private_key(base64.b64decode(encoded, validate=True), password=None)
        if algorithm == "Ed25519" and isinstance(key, ed25519.Ed25519PrivateKey):
            public = key.public_key().public_bytes_raw()
        elif (algorithm == "ES384" and isinstance(key, ec.EllipticCurvePrivateKey)
              and isinstance(key.curve, ec.SECP384R1)):
            public = key.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        else:
            raise ValueError
        if public.hex() != os.environ[prefix + "_PUBLIC_KEY"]:
            raise ValueError
        return key, public.hex()
    except (KeyError, ValueError, TypeError, UnsupportedAlgorithm):
        raise HTTPException(503, UNAVAILABLE) from None


@router.get("/keys")
def public_keys(response: Response):
    response.headers["Cache-Control"] = "no-store"
    default = os.getenv("ORACLES_FLEET_DEFAULT_ALGORITHM", "ES384")
    if default not in ("ES384", "Ed25519"):
        raise HTTPException(503, UNAVAILABLE)
    return {**scope(), "default": default, "keys": [
        {"algorithm": tag, "verifier_public_key": key_pair(tag)[1]}
        for tag in ("ES384", "Ed25519")
    ]}


def machine_digest(request, report):
    headers = request.headers.getlist("authorization")
    if len(headers) != 1 or len(request.headers.getlist("x-tenant-id")) != 1:
        raise HTTPException(401, "Machine authorization required")
    scheme, _, token = headers[0].partition(" ")
    if scheme.lower() != "bearer" or not token.startswith(f"hm_msi_{report.device_id}."):
        raise HTTPException(401, "Machine authorization required")
    if str(require_tenant_id(request)) != report.tenant_id or report.tenant_id != scope()["tenant_id"]:
        raise HTTPException(403, DENIED)
    return hashlib.sha256(token.encode()).hexdigest()


async def assignment(report, digest):
    origin = os.getenv("ORACLES_FLEET_PLANE_URL", "")
    credential = os.getenv("PLANE_ORACLES_ASSIGNMENT_TOKEN", "")
    context = scope()
    if not (origin.startswith("https://") or (
            context["environment"] == "test" and origin == "http://plane:8000")):
        raise HTTPException(503, UNAVAILABLE)
    if not re.fullmatch("[a-f0-9]{64}", credential):
        raise HTTPException(503, UNAVAILABLE)
    query = dict(context, device_id=report.device_id, job_id=report.job_id, machine_digest=digest)
    try:
        async with httpx.AsyncClient(timeout=8, trust_env=False, follow_redirects=False) as client:
            async with client.stream(
                "POST", origin + "/api/v1/hypermesh/fleet/verifier/assignment",
                headers={"Authorization": "Bearer " + credential, "X-Tenant-ID": report.tenant_id,
                         "Accept-Encoding": "identity"}, json=query,
            ) as result:
                if result.status_code in (401, 403, 404):
                    raise HTTPException(403, DENIED)
                if result.status_code != 200 or result.headers.get("content-encoding", "identity") != "identity":
                    raise HTTPException(503, UNAVAILABLE)
                payload = bytearray()
                async for chunk in result.aiter_bytes():
                    if len(payload) + len(chunk) > 65536:
                        raise HTTPException(503, UNAVAILABLE)
                    payload.extend(chunk)
                return json.loads(payload)
    except (httpx.HTTPError, ValueError, RecursionError):
        raise HTTPException(503, UNAVAILABLE) from None


def runtime_matches(report, policy, observed, bound):
    if "runtime_sha256" in policy:
        if policy["runtime_sha256"] != observed["runtime_sha256"]:
            return False
        return report.runtime != "metal" or (
            observed["collector_commit"] and observed["collector_commit"] == bound["collector_commit"])
    if report.runtime == "metal":
        return (report.image_ref is None and observed["collector_commit"] is not None
                and policy["runner_version"] == "host-fleet-metal-decode-v1")
    if report.runtime == "vulkan":
        return report.image_ref == "ghcr.io/hyperme-sh/llama-runtime:latest-vulkan"
    return report.runtime == "nvidia"


def canonical(report, bound, public):
    if not isinstance(bound, dict) or bound.get("machine_verified") is not True:
        raise HTTPException(403, DENIED)
    document = report.model_dump(exclude={"algorithm"})
    observed = document["measurement"]
    if report.class_id is None:
        document["class_id"] = bound.get("class_id")
    if not document["class_id"] or not report.sustained or not observed["passed"] or observed["stub"]:
        raise HTTPException(403, DENIED)
    for field, value in (document | scope()).items():
        if field not in ("sample_ms", "measurement", "sustained") and (
                field not in bound or bound[field] != value):
            raise HTTPException(403, DENIED)
    for field in ("revision_id", "file_hash", "backend", "artifact"):
        if field not in bound or observed[field] != bound[field]:
            raise HTTPException(403, DENIED)
    try:
        policy = bound["approval"]
        valid = (
            datetime.fromisoformat(bound["expires_at"]) > datetime.now(UTC)
            and policy.get("algorithm", "Ed25519") == report.algorithm
            and policy["verifier_public_key"] == public
            and runtime_matches(report, policy, observed, bound)
            and policy["runner_version"] == observed["runner_version"]
            and METRICS[policy["task"]] == observed["metric"]
            and report.sample_ms >= policy["min_sample_ms"]
            and observed["rate"] >= policy["min_rate"]
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        valid = False
    if not valid:
        raise HTTPException(403, DENIED)
    return json.dumps(document, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("ascii")


@router.post("/verify", openapi_extra={"security": [{"BearerAuth": []}]})
async def verify(request: Request, report: Report, response: Response):
    digest = machine_digest(request, report)
    try:
        if any(str(UUID(value)) != value for value in (report.job_id, report.device_id, report.measurement.revision_id)):
            raise ValueError
    except ValueError:
        raise HTTPException(422, DENIED) from None
    bound = await assignment(report, digest)
    key, public = key_pair(report.algorithm)
    message = canonical(report, bound, public)
    if report.algorithm == "ES384":
        r, s = utils.decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA384())))
        signature = r.to_bytes(48, "big") + s.to_bytes(48, "big")
    else:
        signature = key.sign(message)
    response.headers["Cache-Control"] = "no-store"
    return {"algorithm": report.algorithm, "job_id": report.job_id,
            "revision_id": report.measurement.revision_id, "signature": signature.hex()}
