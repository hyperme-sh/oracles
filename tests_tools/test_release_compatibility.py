from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


spec = importlib.util.spec_from_file_location(
    "release_compatibility", Path(__file__).resolve().parents[1] / "scripts/check-release-compatibility.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


def fixture(stable, changed):
    repository = "hyperme-sh/component"
    tag = "v0.1.2"
    revision = "a" * 40
    old_revision = "b" * 40

    def fetch(path, *options):
        if "/commits/" in path:
            return json.dumps({"sha": revision if path.endswith(tag) else old_revision}).encode()
        if "/releases?" in path:
            return json.dumps([stable]).encode()
        previous = path.endswith(old_revision)
        contract = json.dumps({"schema_version": 1, "contract": changed and not previous}).encode()
        if "/contract.json?" in path:
            return contract
        artifact_hash = "c" * 64
        return json.dumps({
            "schema_version": 1,
            "line": "0.1",
            "components": {"component": {
                "version": "0.1.1" if previous else "0.1.2",
                "contract": "contract.json",
                "contract_sha256": hashlib.sha256(contract).hexdigest(),
                "artifact": {"kind": "package", "uri": f"urn:sha256:{artifact_hash}", "sha256": artifact_hash},
            }},
        }).encode()

    return repository, tag, revision, fetch


def test_first_release_uses_qualified_candidate():
    policy.verify(*fixture([], True))


def test_patch_preserves_immutable_contract():
    stable = [{"tag_name": "v0.1.1", "immutable": True, "prerelease": False, "draft": False}]
    policy.verify(*fixture(stable, False))
    with pytest.raises(ValueError, match="Patch changed"):
        policy.verify(*fixture(stable, True))


def test_mutable_release_cannot_be_the_baseline():
    stable = [{"tag_name": "v0.1.1", "immutable": False, "prerelease": False, "draft": False}]
    with pytest.raises(ValueError, match="immutable"):
        policy.verify(*fixture(stable, False))


def test_minor_module_addition_preserves_exported_installer_metadata():
    contract_path = Path(__file__).resolve().parents[1] / "releases/candidate/contract.json"
    previous = json.loads(contract_path.read_text())
    package = next(path.rsplit("/", 1)[0] for path in previous["packaged_file_sha256"]
                   if path.endswith("/__init__.py"))
    candidate = deepcopy(previous)
    candidate["packaged_file_sha256"][f"{package}/example_additive_module.py"] = "f" * 64
    assert policy.additive_python_modules(previous, candidate)

    candidate["requires_python"] = ">=99"
    assert not policy.additive_python_modules(previous, candidate)
