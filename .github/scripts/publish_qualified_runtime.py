"""Publish a qualified local runtime image to GHCR with immutable sha-* and optional :latest."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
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
DOCKER = "docker"
DOCKER_LITERALS = frozenset({
    "buildx", "imagetools", "inspect", "image", "tag", "push", "pull", "create",
    "--prefer-index=false", "--tag", "--format",
    '{{printf "%s" .Manifest.Digest}}',
    "{{.Id}}",
})
LOCAL_SOURCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9][A-Za-z0-9._-]*$")
GHCR_REPOSITORY = re.compile(r"^ghcr\.io(?:/[a-z0-9._-]+)+$")
VERSION_TAG = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
CONTAINER_OPERAND = re.compile(
    r"^ghcr\.io(?:/[a-z0-9._-]+)+"
    r"(?::(?:latest|test|sha-[0-9a-f]{40}|v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)))?"
    r"(?:@sha256:[0-9a-f]{64})?$",
)


class PublishError(RuntimeError):
    """Registry publication failed."""


def validate_local_source(value: str) -> str:
    if not LOCAL_SOURCE.fullmatch(value):
        raise PublishError("local source must be a simple local image tag")
    return value


def validate_repository(value: str) -> str:
    if not GHCR_REPOSITORY.fullmatch(value):
        raise PublishError("repository must be a lowercase ghcr.io runtime repository")
    return value


def validate_version_tag(value: str | None) -> str | None:
    if value is None:
        return None
    if not VERSION_TAG.fullmatch(value):
        raise PublishError("version tag must be vX.Y.Z")
    return value


def validate_revision(value: str) -> str:
    if not REVISION.fullmatch(value):
        raise PublishError("revision must be a 40-character git commit sha")
    return value


def repository_ref(repository: str, suffix: str) -> str:
    repository = validate_repository(repository)
    ref = f"{repository}{suffix}"
    if not CONTAINER_OPERAND.fullmatch(ref):
        raise PublishError(f"unsupported registry reference: {ref}")
    return ref


def validate_operand(value: str) -> str:
    if value in DOCKER_LITERALS:
        return value
    if LOCAL_SOURCE.fullmatch(value) or CONTAINER_OPERAND.fullmatch(value):
        return value
    if value.startswith("ghcr.io/") and "@" not in value and ":" not in value:
        validate_repository(value)
        return value
    raise PublishError(f"unsupported docker operand: {value!r}")


def validate_command(cmd: Sequence[str]) -> list[str]:
    if tuple(cmd[:1]) != (DOCKER,):
        raise PublishError("only docker commands are supported")
    validated = [DOCKER]
    for part in cmd[1:]:
        validated.append(validate_operand(part))
    return validated


def validated_github_output(path: str) -> Path:
    expected = os.environ.get("GITHUB_OUTPUT")
    if not expected:
        raise PublishError("GITHUB_OUTPUT must be set when writing workflow outputs")
    resolved = Path(path).resolve()
    if resolved != Path(expected).resolve():
        raise PublishError("github output path must match GITHUB_OUTPUT")
    return resolved


def run(cmd: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(validate_command(cmd), check=check, text=True, capture_output=True)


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
    local_source = validate_local_source(local_source)
    repository = validate_repository(repository)
    revision = validate_revision(revision)
    tag_ref = repository_ref(repository, f":sha-{revision}")
    lookup_error = manifest_lookup_error(tag_ref)
    if lookup_error is None:
        digest = manifest_digest(tag_ref)
        digest_ref = repository_ref(repository, f"@{digest}")
        run(["docker", "pull", digest_ref])
        ensure_local_matches_remote(local_source, digest_ref)
        return digest
    if not manifest_missing(tag_ref, lookup_error):
        raise PublishError(f"unable to inspect {tag_ref}: {lookup_error}")
    run(["docker", "tag", local_source, tag_ref])
    run(["docker", "push", tag_ref])
    digest = manifest_digest(tag_ref)
    digest_ref = repository_ref(repository, f"@{digest}")
    run(["docker", "pull", digest_ref])
    ensure_local_matches_remote(local_source, digest_ref)
    return digest


def tag_latest(repository: str, digest: str) -> None:
    repository = validate_repository(repository)
    if not SHA256.fullmatch(digest):
        raise PublishError("digest must be a sha256 manifest digest")
    latest = repository_ref(repository, ":latest")
    digest_ref = repository_ref(repository, f"@{digest}")
    run([
        "docker", "buildx", "imagetools", "create",
        "--prefer-index=false", "--tag", latest, digest_ref,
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
    repository = validate_repository(repository)
    revision = validate_revision(revision)
    version_tag = validate_version_tag(version_tag)
    candidates = []
    if version_tag:
        candidates.append(repository_ref(repository, f":{version_tag}"))
    candidates.extend([
        repository_ref(repository, f":sha-{revision}"),
        repository_ref(repository, ":latest"),
        repository_ref(repository, ":test"),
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
    validate_repository(args.repository)
    validate_revision(args.revision)
    validate_version_tag(args.version_tag)
    if args.pick_source:
        print(pick_ghcr_source(args.repository, args.revision, args.version_tag))
        return 0
    if not args.local_source:
        raise PublishError("--local-source is required unless --pick-source is set")
    digest = publish_sha_tag(args.local_source, args.repository, args.revision)
    if args.tag_latest:
        tag_latest(args.repository, digest)
    if args.github_output:
        output = validated_github_output(args.github_output)
        with output.open("a", encoding="utf-8") as handle:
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