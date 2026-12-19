"""Publish a qualified local runtime image to GHCR with immutable sha-* and optional :latest."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from typing import Sequence

SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
REVISION = re.compile(r"^[0-9a-f]{40}$")
QUALIFIED_CHANNELS = frozenset({"latest", "test"})
MANIFEST_NOT_FOUND = frozenset({
    "ERROR: {ref}: not found",
    "{ref}: not found",
    "no such manifest: {ref}",
    "manifest unknown",
})


class PublishError(RuntimeError):
    """Registry publication failed."""


def run(cmd: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def manifest_digest(ref: str) -> str:
    result = run([
        "docker", "buildx", "imagetools", "inspect", ref,
        "--format", "{{printf \"%s\" .Manifest.Digest}}",
    ])
    digest = result.stdout.strip()
    if not SHA256.fullmatch(digest):
        raise PublishError(f"unexpected manifest digest for {ref}")
    return digest


def image_config_id(ref: str) -> str:
    result = run(["docker", "image", "inspect", ref, "--format", "{{.Id}}"])
    image_id = result.stdout.strip()
    if not image_id:
        raise PublishError(f"missing image id for {ref}")
    return image_id


def manifest_lookup_error(ref: str) -> str | None:
    result = run([
        "docker", "buildx", "imagetools", "inspect", ref,
        "--format", "{{printf \"%s\" .Manifest.Digest}}",
    ], check=False)
    if result.returncode == 0:
        return None
    error = (result.stderr or result.stdout or "").strip()
    return error or f"lookup failed for {ref}"


def manifest_missing(ref: str, error: str) -> bool:
    normalized = error.strip()
    return any(normalized == pattern.format(ref=ref) for pattern in MANIFEST_NOT_FOUND)


def ensure_local_matches_remote(local_source: str, remote_ref: str) -> None:
    remote_id = image_config_id(remote_ref)
    local_id = image_config_id(local_source)
    if local_id != remote_id:
        raise PublishError(
            f"refusing to overwrite {remote_ref}: existing image id differs from the qualified build",
        )


def publish_sha_tag(local_source: str, repository: str, revision: str) -> str:
    if not REVISION.fullmatch(revision):
        raise PublishError("revision must be a 40-character git commit sha")
    tag_ref = f"{repository}:sha-{revision}"
    lookup_error = manifest_lookup_error(tag_ref)
    if lookup_error is None:
        digest = manifest_digest(tag_ref)
        run(["docker", "pull", f"{repository}@{digest}"])
        ensure_local_matches_remote(local_source, f"{repository}@{digest}")
        return digest
    if not manifest_missing(tag_ref, lookup_error):
        raise PublishError(f"unable to inspect {tag_ref}: {lookup_error}")
    run(["docker", "tag", local_source, tag_ref])
    run(["docker", "push", tag_ref])
    digest = manifest_digest(tag_ref)
    run(["docker", "pull", f"{repository}@{digest}"])
    ensure_local_matches_remote(local_source, f"{repository}@{digest}")
    return digest


def tag_latest(repository: str, digest: str) -> None:
    if not SHA256.fullmatch(digest):
        raise PublishError("digest must be a sha256 manifest digest")
    latest = f"{repository}:latest"
    run([
        "docker", "buildx", "imagetools", "create",
        "--prefer-index=false", "--tag", latest, f"{repository}@{digest}",
    ])
    if manifest_digest(latest) != digest:
        raise PublishError(f"{latest} does not reference {digest}")


def release_manifest_matches(
    manifest: dict,
    *,
    repository: str,
    revision: str,
    image: str,
    digest: str,
) -> bool:
    channel = manifest.get("channel")
    return (
        manifest.get("schema") == 1
        and channel in QUALIFIED_CHANNELS
        and manifest.get("repository") == repository
        and manifest.get("revision") == revision
        and manifest.get("image") == image
        and manifest.get("digest") == digest
        and SHA256.fullmatch(digest or "") is not None
    )


def ghcr_source_candidates(repository: str, revision: str, version_tag: str | None = None) -> list[str]:
    candidates = []
    if version_tag:
        candidates.append(f"{repository}:{version_tag}")
    candidates.extend([
        f"{repository}:sha-{revision}",
        f"{repository}:latest",
        f"{repository}:test",
    ])
    seen = set()
    ordered = []
    for ref in candidates:
        if ref not in seen:
            seen.add(ref)
            ordered.append(ref)
    return ordered


def pick_ghcr_source(repository: str, revision: str, version_tag: str | None = None) -> str:
    errors: list[str] = []
    for ref in ghcr_source_candidates(repository, revision, version_tag):
        if manifest_lookup_error(ref) is None:
            return ref
        errors.append(ref)
    raise PublishError("no qualified GHCR source found for " + ", ".join(errors))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local-source", help="Local docker image reference to publish")
    parser.add_argument("--repository", required=True, help="GHCR repository, e.g. ghcr.io/org/runtime")
    parser.add_argument("--revision", required=True, help="Git commit sha for the qualified build")
    parser.add_argument("--version-tag", help="Authorized vX.Y.Z tag to prefer when resolving an existing image")
    parser.add_argument(
        "--pick-source",
        action="store_true",
        help="Print the first existing GHCR reference for the revision and exit",
    )
    parser.add_argument(
        "--tag-latest",
        action="store_true",
        help="Move :latest to the published digest when this build is still the main branch tip",
    )
    parser.add_argument(
        "--github-output",
        help="Path to append digest= for GitHub Actions outputs",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.pick_source:
        print(pick_ghcr_source(args.repository, args.revision, args.version_tag))
        return 0
    if not args.local_source:
        raise PublishError("--local-source is required unless --pick-source is set")
    digest = publish_sha_tag(args.local_source, args.repository, args.revision)
    if args.tag_latest:
        tag_latest(args.repository, digest)
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as handle:
            handle.write(f"digest={digest}\n")
    else:
        json.dump({"digest": digest}, sys.stdout)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except PublishError as error:
        print(error, file=sys.stderr)
        raise SystemExit(1) from error