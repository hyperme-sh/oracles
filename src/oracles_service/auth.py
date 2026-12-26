"""Separate service and s3r.ch browser credentials for attestation."""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import Any, Literal

from controlplane_identity.security.keycloak_jwt import get_keycloak_jwt_validator
from jwt import PyJWTError
from fastapi import HTTPException, Request

from oracles_service.tenant import require_tenant_id

ATTEST_AUTH_REQUIRED = "product API key required"
ATTEST_PURPOSE_REQUIRED = "purpose service API key required"
ATTEST_PURPOSE_SERVICE = "service"
TENANT_CLAIM = "https://spanopticon.dev/tenant_id"

DEVICE_SECRET_HEAD = "hm_dev_"
GATEWAY_SECRET_HEAD = "hm_gw_"
SITE_TOKEN_HEAD = "hm_site_"
TICKET_PREFIX = "hm1."


class AttestUnauthorized(HTTPException):
    def __init__(self, detail: str = ATTEST_AUTH_REQUIRED) -> None:
        super().__init__(status_code=401, detail=detail)


@dataclass(frozen=True)
class ServiceGrant:
    kind: Literal["api_key", "exchange_jwt"]
    subject: str
    purpose: str


def looks_like_jwt(token: str) -> bool:
    if token.startswith((GATEWAY_SECRET_HEAD, DEVICE_SECRET_HEAD, SITE_TOKEN_HEAD, TICKET_PREFIX)):
        return False
    parts = token.split(".")
    return len(parts) == 3 and all(parts)


def looks_like_api_key(token: str) -> bool:
    if token.startswith((GATEWAY_SECRET_HEAD, DEVICE_SECRET_HEAD, SITE_TOKEN_HEAD, TICKET_PREFIX)):
        return False
    if looks_like_jwt(token):
        return False
    if "." not in token:
        return False
    prefix, secret = token.split(".", 1)
    return bool(prefix) and bool(secret)


def _bearer(request: Request) -> str | None:
    raw = request.headers.get("Authorization")
    if not raw:
        return None
    scheme, _, token = raw.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _api_key_header(request: Request) -> str | None:
    raw = request.headers.get("X-Api-Key") or request.headers.get("x-api-key")
    if not raw or not raw.strip():
        return None
    return raw.strip()


def _forbidden_identity(token: str) -> bool:
    return token.startswith((GATEWAY_SECRET_HEAD, DEVICE_SECRET_HEAD, SITE_TOKEN_HEAD, TICKET_PREFIX))


def _subject_from_api_key(token: str) -> str:
    return token.split(".", 1)[0]


def _subject_from_jwt(claims: dict[str, Any]) -> str:
    raw = claims.get("sub")
    if raw:
        return str(raw)
    return "service"


def _tenant_matches(claims: dict[str, Any], tenant_id: str) -> bool:
    raw = claims.get(TENANT_CLAIM) or claims.get("tenant_id")
    if raw is None:
        return True
    return str(raw) == tenant_id


def _exchange_jwt_claims(token: str) -> dict[str, Any] | None:
    """Local decode of the gateway-minted API-key session JWT. Not Keycloak."""

    try:
        from controlplane_identity.security.api_key_exchange_jwt import (
            try_decode_api_key_session_jwt,
        )
    except Exception:
        return None
    return try_decode_api_key_session_jwt(token)


def require_service_grant(request: Request) -> ServiceGrant:
    """Machine/service product credential. Tenant header is required separately."""

    tenant_id = require_tenant_id(request)
    bearer = _bearer(request)
    header_key = _api_key_header(request)

    exchange_mode = os.environ.get("ORACLES_AUTH_MODE", "compatible")
    if exchange_mode not in ("compatible", "scoped-exchange"):
        raise AttestUnauthorized()
    strict = exchange_mode == "scoped-exchange"
    if strict and (not bearer or not looks_like_jwt(bearer)):
        raise AttestUnauthorized()

    if bearer:
        if _forbidden_identity(bearer):
            raise AttestUnauthorized()
        if looks_like_jwt(bearer):
            claims = _exchange_jwt_claims(bearer)
            if claims is None or not _tenant_matches(claims, str(tenant_id)):
                raise AttestUnauthorized()
            purpose = str(claims.get("purpose") or "").strip().lower()
            if purpose != ATTEST_PURPOSE_SERVICE:
                raise AttestUnauthorized(ATTEST_PURPOSE_REQUIRED)
            if strict:
                tenant = claims.get(TENANT_CLAIM) or claims.get("tenant_id")
                scopes = claims.get("scope")
                if str(tenant) != str(tenant_id) or not isinstance(scopes, str) or "oracles:attest" not in scopes.split():
                    raise AttestUnauthorized()
            return ServiceGrant(
                kind="exchange_jwt",
                subject=_subject_from_jwt(claims),
                purpose=ATTEST_PURPOSE_SERVICE,
            )
        if looks_like_api_key(bearer):
            return ServiceGrant(
                kind="api_key",
                subject=_subject_from_api_key(bearer),
                purpose=ATTEST_PURPOSE_SERVICE,
            )
        raise AttestUnauthorized()

    if header_key:
        if _forbidden_identity(header_key) or not looks_like_api_key(header_key):
            raise AttestUnauthorized()
        return ServiceGrant(
            kind="api_key",
            subject=_subject_from_api_key(header_key),
            purpose=ATTEST_PURPOSE_SERVICE,
        )

    raise AttestUnauthorized()


def _browser_claims(claims: dict, tenant: str) -> bool:
    audience = claims.get("aud")
    if isinstance(audience, str):
        audience = [audience]
    scope = claims.get("scope")
    subject = claims.get("sub")
    return (
        claims.get("azp") == "s3rch-web" and claims.get("typ") == "Bearer"
        and isinstance(audience, list) and "s3rch-web" in audience
        and type(claims.get("exp")) is int and claims["exp"] > time.time()
        and isinstance(subject, str) and bool(subject.strip())
        and "purpose" not in claims and "spanopticon_auth" not in claims
        and isinstance(scope, str) and "oracles:attest" in scope.split()
        and all(claims.get(key, tenant) == tenant for key in (TENANT_CLAIM, "tenant_id"))
        and all(isinstance(claims.get(key), str)
                and re.fullmatch(r"[A-Za-z0-9_-]{64}[.][A-Za-z0-9_-]{64}", claims[key])
                for key in ("principal", "currentKey"))
    )


async def require_attestation(request: Request) -> None:
    """Accept service credentials first. Browser authority is independently verified."""
    try:
        require_service_grant(request)
        return
    except AttestUnauthorized:
        tenant = str(require_tenant_id(request))
        token = _bearer(request)
        if (not token or not looks_like_jwt(token)
                or os.getenv("S3RCH_SPANOPTICON_TENANT_ID") != tenant
                or os.getenv("ORACLES_AUTH_MODE", "compatible") not in ("compatible", "scoped-exchange")
                or len(request.headers.getlist("authorization")) != 1
                or request.headers.getlist("x-tenant-id") != [tenant]
                or "x-api-key" in request.headers or "cookie" in request.headers):
            raise
    try:
        claims = await get_keycloak_jwt_validator().validate(token)
    except (PyJWTError, ValueError, TypeError, OverflowError):
        raise AttestUnauthorized() from None
    if not _browser_claims(claims, tenant):
        raise AttestUnauthorized()
