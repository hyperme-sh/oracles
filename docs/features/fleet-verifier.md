# Fleet verification

POST /api/v1/oracles/fleet/verify accepts the Host machine bearer and
X-Tenant-ID. The JSON includes purpose plane-fleet-benchmark-v1, algorithm,
tenant_id, device_id, job_id, environment_hash, catalog_id, suite_id, runtime,
image_ref, sample_ms, sustained and the unsigned measurement. Plane supplies
class_id when omitted. The observed runtime_sha256 is the actual container
image ID or native executable hash. Native results also require collector_commit.
The measurement includes revision_id, file_hash, runner_version, backend,
metric, rate, samples, passed, stub and optional compiled artifact pins.

Oracles sends the machine token digest with the job, tenant, device, network and
environment to Plane's private assignment lookup. It uses a separate Bearer
PLANE_ORACLES_ASSIGNMENT_TOKEN at ORACLES_FLEET_PLANE_URL. No Host secret
is forwarded. Both owners use PLANE_ORACLES_ASSIGNMENT_ENVIRONMENT and
PLANE_ORACLES_ASSIGNMENT_TENANT. A missing machine decision, expired assignment,
wrong environment, mismatched pins or failed sample cannot produce a signature.

GET /api/v1/oracles/fleet/keys supplies environment-specific public pins.
Infra supplies ORACLES_FLEET_DEFAULT_ALGORITHM (ES384), plus
ORACLES_FLEET_{ES384,ED25519}_{PRIVATE_KEY,PUBLIC_KEY}. Private slots contain
the environment name, a colon and base64 PKCS8 DER. Public keys use lowercase
hex (uncompressed SEC1 P-384 or raw Ed25519). The response contains job_id,
revision_id, algorithm and signature in lowercase hex. Host relays the signature
to Plane. ES384 uses raw 48-byte R and S components. Legacy Ed25519 approvals
remain valid. Keep private material exclusively in the Oracles runtime.


## Jetson benchmark channel

For NVIDIA benchmarks on `ghcr.io/hyperme-sh/llama-runtime:latest`, Plane can omit
`approval.runtime_sha256`. Host verifies the channel and measures the running image.
Oracles signs the observed `measurement.runtime_sha256` and Plane retains it with
the scorecard. Two builds can qualify under the same revision. An explicit approval
hash still requires an exact match.

The TEST startup fixture can replace an active pinned Jetson revision once when
all other terms match. Cancelled plans and revisions remain cancelled.

## Native fleet channels

A fleet approval can select the signed Metal runner `host-fleet-metal-decode-v1`
without an image or the Vulkan channel `ghcr.io/hyperme-sh/llama-runtime:latest-vulkan`.
The signed measurement retains the observed runtime identity and, on Metal,
the collector commit. These can change between builds under one approval.
Explicitly pinned jobs retain their comparisons. Standalone native certification
policies are separate. See the [runner contract](https://github.com/hyperme-sh/docs/blob/main/design/catalog-runners.md).
