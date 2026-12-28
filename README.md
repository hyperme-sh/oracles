# Oracles

Oracles provides scoped attestation and relay observations. The service version
remains `0.1.0`, under the existing Apache-2.0 license.

`POST /api/v1/oracles/v0/attest` accepts a tenant and a product API key or a
`purpose=service` exchange token. [Scoped browser access](docs/features/browser-attestation.md) is also supported. `GET /api/v1/health/` is unauthenticated.
The default upstream is a mock. This version has no persistent state and publishes
no domain events. `edge-routes.json` defines the edge route contract.

## Development checks

Use Python 3.13 and uv 0.11.26:

```sh
bash scripts/check-package.sh --fixtures
```

The unit and mocked HTTP contracts run against source, a fresh installed wheel,
and a wheel rebuilt from the source archive. Wheels are temporary build inputs,
not service distributions. Fixtures are verified against the exact locked public
Git revisions. No shared service or live chain is contacted. Full integration/e2e
belongs to Infra's scheduled `oracles-installed` lane and is never started by hand.

## Runtime and preparation

The Dockerfile installs the qualified wheel and its locked dependencies into an
unprivileged runtime. It does not retain the package archive inside the image.
The existing main workflow validates and publishes the qualified runtime image
(`vX.Y.Z` and `:latest` on the main tip) independently of other services.
Production publication remains separately authorized.

Read-only preparation CI builds without dependency credentials, scans committed
source and every final-image layer, checks for private content and hosted payment
modules, and verifies copied installed licenses/notices. CI verifies that installed
Oracles runtime bytes match the committed source. Temporary scan outputs are
removed; no package or scan artifact is uploaded.

All seven locked Git dependency owners are public. The image build verifies that
the exact revisions can be fetched anonymously. The existing dependency-token
configuration is retired only after this anonymous path passes CI.

The image includes [LGPL/MPL sources and replacement instructions](licenses/SOURCES.md).

See [preparation status](docs/public-preparation.md). Repository/image visibility
and remaining third-party notice follow-ups remain with [Infra #993](https://github.com/FyberLabs/infra/issues/993).

## Relay safety contract

HTTP relay fetching rejects non-public DNS answers and pins the connection to a
validated address while preserving TLS hostname verification. It bypasses environment
proxies, does not follow redirects, and accepts only identity-encoded responses up
to 1 MiB. The timeout bounds DNS and streaming together. Failures return an
unreachable observation without a digest. Tenant/purpose authorization, subject
validation and attestation expiry remain mandatory.

## Runtime distribution

Runtime builds do not download or bundle third-party source archives. Owner
LICENSE/NOTICE and dependency legal texts remain in the image. Source-bundle
records describe earlier builds only; no separate source container is introduced.

## Automatic image publication

Each push to `main` builds the runtime and allocates the next Git patch tag
on the major.minor line declared in `pyproject.toml`. CI publishes that version
to `ghcr.io/hyperme-sh/oracles/runtime` and `acrfybereus2cg47.azurecr.io/oracles`. Only the current main revision advances `latest`.
Retries reuse the Git tag and preserve published versions. Only the current
job's checked local build supplies missing versions and both latest aliases.
Registry labels cannot establish image identity. CI warns when preserving an
earlier build because a rebuild of the same commit can produce different bytes.
Registry write failures fail the run. Publication never depends on matching
image digests. Infra polls for TEST updates and manages production separately.

## Container image selection

CI qualifies the current build. Historical registry image reviews have been retired.

Container builds and CI select images by version tag or `:latest`. CI checks
Dockerfiles, Compose files, and workflow image declarations for digest selectors.
A resolved digest may be recorded as provenance.

## Independent fleet verifier

See [the fleet contract](docs/features/fleet-verifier.md). GET
/api/v1/oracles/fleet/keys returns public references for ES384 and Ed25519.
POST /api/v1/oracles/fleet/verify accepts the authenticated Host assignment
and sustained measurement, returning job_id, revision_id, algorithm and
signature after independent Plane authorization. No signing through v0/attest.
