# Browser attestation

Use the [Spanopticon Edge](https://github.com/hyperme-sh/controlplane-edge/pull/152)
under the [shared service model](https://github.com/hyperme-sh/docs/blob/main/architecture/delivery-shapes.md).
Send a Bearer access token and the public observation request to
`POST /api/v1/oracles/v0/attest`. The browser sends neither an API key nor a
tenant selector. Edge owns CORS and sets the deployment tenant upstream.

Set `S3RCH_SPANOPTICON_TENANT_ID` to the same tenant UUID at Edge and Oracles.
Configure the trusted Keycloak issuer and JWKS and include `s3rch-web` as an
allowed audience and authorized party. Oracles validates the signature and
account state through the shared validator. It requires a nonexpired Bearer
token with `oracles:attest`, a user subject, principal and current key.
Conflicting tenant claims fail closed. Missing configuration disables browser
authority. Product API keys and service exchange credentials retain their
existing policy.

The handler returns an observation and digest. It stores no records and
requires no consumer database session. Any future durable state belongs in
Plane. CI injects the verifier and mock observation source. No live provider
or signing operation is required.

The browser verifier uses one signing-key snapshot per process for 60 seconds.
Unknown key IDs are refused until the next refresh. Only one lookup can run
at a time with a three-second socket timeout. During refresh, or for ten
seconds after a failed attempt, unavailable keys fail closed. Allow for this
cache interval when rotating issuer keys.

## Static TEST browser

The TEST VM sets `ORACLES_TEST_SAMPLE=true` with the mock upstream and the
TEST Keycloak issuer. Other issuers and HTTP mode reject this combination.
After normal authorization, the mock reports an observation for the public
attestation subject `s3rch-test-sample`. Its payload is the UTF-8 subject
itself. Only the digest and observation metadata return to the caller.
The sample is disabled by default and has no external provider or storage.
