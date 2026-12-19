"""Contract tests for GHCR runtime publication helpers."""

import sys
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from publish_qualified_runtime import (
    MANIFEST_NOT_FOUND,
    PublishError,
    ghcr_source_candidates,
    manifest_missing,
    pick_ghcr_source,
    publish_sha_tag,
    release_manifest_matches,
    tag_latest,
)


class ManifestHelpers(unittest.TestCase):
    def test_release_manifest_accepts_historical_test_and_latest_channels(self):
        base = {
            "schema": 1,
            "repository": "hyperme-sh/oracles",
            "revision": "a" * 40,
            "image": "ghcr.io/hyperme-sh/oracles/runtime",
            "digest": "sha256:" + "b" * 64,
        }
        for channel in ("test", "latest"):
            with self.subTest(channel=channel):
                self.assertTrue(
                    release_manifest_matches({**base, "channel": channel}, **{
                        "repository": base["repository"],
                        "revision": base["revision"],
                        "image": base["image"],
                        "digest": base["digest"],
                    }),
                )

    def test_ghcr_source_candidates_prefers_version_sha_latest_then_historical_test(self):
        repo = "ghcr.io/hyperme-sh/oracles/runtime"
        revision = "c" * 40
        self.assertEqual(
            ghcr_source_candidates(repo, revision, "v1.2.3"),
            [
                f"{repo}:v1.2.3",
                f"{repo}:sha-{revision}",
                f"{repo}:latest",
                f"{repo}:test",
            ],
        )

    def test_manifest_missing_recognizes_registry_lookup_errors(self):
        ref = "ghcr.io/example/runtime:missing"
        for pattern in MANIFEST_NOT_FOUND:
            self.assertTrue(manifest_missing(ref, pattern.format(ref=ref)))


class PublishShaTag(unittest.TestCase):
    def test_reuses_existing_sha_tag_when_config_ids_match(self):
        digest = "sha256:" + "a" * 64
        with unittest.mock.patch("publish_qualified_runtime.run") as run:
            with unittest.mock.patch("publish_qualified_runtime.manifest_lookup_error", return_value=None):
                with unittest.mock.patch("publish_qualified_runtime.manifest_digest", return_value=digest):
                    with unittest.mock.patch("publish_qualified_runtime.ensure_local_matches_remote"):
                        result = publish_sha_tag("local:1", "ghcr.io/hyperme-sh/oracles/runtime", "f" * 40)
        self.assertEqual(result, digest)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][:2], ["docker", "pull"])

    def test_refuses_to_overwrite_different_sha_tag(self):
        digest = "sha256:" + "c" * 64
        with unittest.mock.patch("publish_qualified_runtime.run"):
            with unittest.mock.patch("publish_qualified_runtime.manifest_lookup_error", return_value=None):
                with unittest.mock.patch("publish_qualified_runtime.manifest_digest", return_value=digest):
                    with unittest.mock.patch(
                        "publish_qualified_runtime.ensure_local_matches_remote",
                        side_effect=PublishError("refusing to overwrite"),
                    ):
                        with self.assertRaises(PublishError):
                            publish_sha_tag("local:1", "ghcr.io/hyperme-sh/oracles/runtime", "f" * 40)

    def test_pushes_when_sha_tag_is_missing(self):
        digest = "sha256:" + "d" * 64
        calls: list[list[str]] = []

        def fake_run(cmd, *, check=True):
            calls.append(list(cmd))
            return unittest.mock.Mock(returncode=0, stdout="", stderr="")

        with unittest.mock.patch("publish_qualified_runtime.run", side_effect=fake_run):
            with unittest.mock.patch(
                "publish_qualified_runtime.manifest_lookup_error",
                return_value=(
                    "ERROR: ghcr.io/hyperme-sh/oracles/runtime:sha-" + "e" * 40 + ": not found"
                ),
            ):
                with unittest.mock.patch("publish_qualified_runtime.manifest_digest", return_value=digest):
                    with unittest.mock.patch("publish_qualified_runtime.ensure_local_matches_remote"):
                        result = publish_sha_tag("local:1", "ghcr.io/hyperme-sh/oracles/runtime", "e" * 40)
        self.assertEqual(result, digest)
        self.assertEqual(calls[0][:3], ["docker", "tag", "local:1"])
        self.assertEqual(calls[1][:2], ["docker", "push"])

    def test_latest_tag_points_at_published_digest(self):
        digest = "sha256:" + "f" * 64
        with unittest.mock.patch("publish_qualified_runtime.run") as run:
            with unittest.mock.patch("publish_qualified_runtime.manifest_digest", return_value=digest) as inspect:
                tag_latest("ghcr.io/hyperme-sh/oracles/runtime", digest)
        run.assert_called_once()
        self.assertIn("imagetools", run.call_args.args[0])
        inspect.assert_called_once_with("ghcr.io/hyperme-sh/oracles/runtime:latest")


class PickGhcrSource(unittest.TestCase):
    def test_pick_first_existing_candidate(self):
        repo = "ghcr.io/hyperme-sh/oracles/runtime"
        revision = "1" * 40

        def lookup(ref):
            return None if ref.endswith(":latest") else f"missing {ref}"

        with unittest.mock.patch("publish_qualified_runtime.manifest_lookup_error", side_effect=lookup):
            self.assertEqual(pick_ghcr_source(repo, revision, "v0.1.0"), f"{repo}:latest")

    def test_pick_reports_failure_when_no_candidate_exists(self):
        with unittest.mock.patch("publish_qualified_runtime.manifest_lookup_error", return_value="missing"):
            with self.assertRaises(PublishError):
                pick_ghcr_source("ghcr.io/example/runtime", "2" * 40)


if __name__ == "__main__":
    unittest.main()