# Releasing oracles

Releases for this service are container images tagged with immutable `sha-<revision>` digests and a moving `:latest` pointer on the current main-branch tip. Authorized production promotion uses existing `vX.Y.Z` tags. Environment-channel aliases such as `:test`, `:prod`, `:staging`, or `:dev` are not published.

There is no Python package, wheel, or prepared-snapshot distribution.

Public container publication and the remaining Apache repositories are tracked in [FyberLabs/infra#993](https://github.com/FyberLabs/infra/issues/993).

Pull-request and `main` checks still build and test the source, including any clean-source or secret scan already in those jobs, and then discard temporary distribution files. They do not retain or publish package artifacts.

The owner version policy runs on tag pushes. Historical prerelease manifests may still record `channel: "test"`; current manifests record `channel: "latest"`.