# Oracles

Standing operating rules live in [FyberLabs/infra/AGENTS.md](https://github.com/FyberLabs/infra/blob/main/AGENTS.md). Current design, architecture, and the public roadmap are in [hyperme-sh/docs](https://github.com/hyperme-sh/docs).

## Development

Read [README.md](README.md). Preserve tenant/purpose authorization, subject validation, upstream response limits, and failure behavior. Run `bash scripts/check-package.sh`. Use mock upstreams during validation; no live relay/provider or deployment work.

## Azure runtime publication

Publish the version tag and latest automatically with the repository-scoped Writer. Digest comparisons are advisory.
