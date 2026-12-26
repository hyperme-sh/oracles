"""Per-process signing key snapshot for the s3r.ch validator."""
from functools import lru_cache
from threading import Lock
from time import monotonic

from controlplane_identity.configuration import settings
from controlplane_identity.security.keycloak_jwt import KeycloakJWTValidator
from jwt import InvalidTokenError, PyJWKClient, get_unverified_header


class BrowserKeys(PyJWKClient):
    """Refresh on a fixed clock. A missing key never triggers a second fetch."""

    def __init__(self, url, headers):
        super().__init__(url, headers=headers, timeout=3, cache_jwk_set=False)
        self._gate = Lock()
        self._snapshot = {}
        self._refresh_after = 0.0

    def get_signing_key_from_jwt(self, token):
        if len(token) > 16384:
            raise InvalidTokenError("Invalid browser credential")
        kid = get_unverified_header(token).get("kid")
        if not isinstance(kid, str) or not 1 <= len(kid) <= 256:
            raise InvalidTokenError("Invalid signing key selector")
        if not self._gate.acquire(blocking=False):
            raise InvalidTokenError("Signing keys refreshing")
        try:
            if monotonic() >= self._refresh_after:
                self._snapshot = {}
                self._refresh_after = monotonic() + 10
                keys = self.get_signing_keys()
                snapshot = {key.key_id: key for key in keys}
                if len(snapshot) != len(keys):
                    raise InvalidTokenError("Ambiguous signing keys")
                self._snapshot = snapshot
                self._refresh_after = monotonic() + 60
            if kid not in self._snapshot:
                raise InvalidTokenError("Unrecognized signing key")
            return self._snapshot[kid]
        finally:
            self._gate.release()


@lru_cache(maxsize=1)
def browser_validator():
    url = settings.keycloak_jwks_url
    issuer = settings.keycloak_issuer
    if not url or not issuer or not url.startswith("https://") or not issuer.startswith("https://"):
        raise InvalidTokenError("Browser issuer unavailable")
    host = settings.keycloak_jwks_request_host
    validator = KeycloakJWTValidator(url, issuer, "s3rch-web", host)
    # The locked shared validator exposes the key source only on the instance.
    # Never replace the global service validator or its verification policy.
    validator._jwks_client = BrowserKeys(url, {"Host": host.strip()} if host else {})
    return validator
