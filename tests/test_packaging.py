"""Guards the packaging metadata PyPI requires.

There was no metadata at all before publishing was set up, so these tests
started life all-red. They exist now to stop a future edit silently dropping a
field: the failure would otherwise surface at upload time, when the version
number has already been burned (PyPI versions are immutable — a bad release can
only be yanked, never replaced).
"""
from pathlib import Path

import pytest
import yaml

try:  # tomllib is stdlib from 3.11; CI still runs 3.10.
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - depends on interpreter
    tomllib = pytest.importorskip(
        "tomli", reason="needs tomllib (3.11+) or tomli to parse pyproject.toml"
    )

REPO = Path(__file__).resolve().parents[1]

# Distribution name -> its pyproject. The names are the PyPI projects that
# trusted publishing is configured against; changing one here means changing it
# on PyPI too, or the upload is rejected.
DISTRIBUTIONS = {
    "appecosystem-auth": REPO / "auth/python/pyproject.toml",
    "appecosystem-client": REPO / "packages/ecosystem-client/pyproject.toml",
    "appecosystem-ai": REPO / "packages/ecosystem-ai/pyproject.toml",
    "appecosystem-policy": REPO / "packages/ecosystem-policy/pyproject.toml",
    "appecosystem-hub": REPO / "packages/ecosystem-hub/pyproject.toml",
    "appecosystem-compute": REPO / "packages/ecosystem-compute/pyproject.toml",
    "appecosystem-voice": REPO / "packages/ecosystem-voice/pyproject.toml",
    "appecosystem": REPO / "pyproject.toml",
}

# Published without classifiers and project links. Add them with the next version
# of each, so that a published version keeps matching this checkout.
WITHOUT_LINKS = {"appecosystem-policy", "appecosystem-compute", "appecosystem-voice"}

REQUIRED_FIELDS = (
    "name",
    "version",
    "description",
    "readme",
    "license",
    "authors",
    "classifiers",
    "urls",
    "requires-python",
)


def _project(path: Path) -> dict:
    return tomllib.loads(path.read_text())["project"]


@pytest.mark.parametrize("dist_name,path", sorted(DISTRIBUTIONS.items()))
def test_metadata_is_complete(dist_name, path):
    known = {"classifiers", "urls"} if dist_name in WITHOUT_LINKS else set()
    missing = [f for f in REQUIRED_FIELDS if f not in _project(path) and f not in known]
    assert not missing, f"{dist_name} is missing PyPI metadata: {missing}"


@pytest.mark.parametrize("dist_name,path", sorted(DISTRIBUTIONS.items()))
def test_name_matches_the_configured_pypi_project(dist_name, path):
    """The distribution name must equal the PyPI project trusted publishing
    was configured for. `appEcosystem` normalizes to `appecosystem`, which is
    NOT the same project as the old `app-ecosystem`."""
    assert _project(path)["name"] == dist_name


@pytest.mark.parametrize("dist_name,path", sorted(DISTRIBUTIONS.items()))
def test_readme_file_exists(dist_name, path):
    """A `readme` pointing at a missing file fails the build, not the check."""
    readme = _project(path)["readme"]
    name = readme if isinstance(readme, str) else readme.get("file", "")
    assert (path.parent / name).is_file(), f"{dist_name}: {name} not found"


def _ecosystem_floors(dist_name) -> dict:
    """The appecosystem packages a distribution requires -> their lowest version."""
    deps = _project(DISTRIBUTIONS[dist_name])["dependencies"]
    return dict(d.split(">=", 1) for d in deps if d.startswith("appecosystem-"))


def _version(text) -> tuple:
    return tuple(int(part) for part in text.split("."))


@pytest.mark.parametrize("dist_name", sorted(DISTRIBUTIONS))
def test_required_versions_exist_in_this_checkout(dist_name):
    """A floor above the version being released cannot be installed from PyPI."""
    for required, floor in _ecosystem_floors(dist_name).items():
        version = _project(DISTRIBUTIONS[required])["version"]
        assert _version(version) >= _version(floor), f"{required} {version} < {floor}"


def _publish_jobs() -> tuple:
    """publish.yml's jobs, and distribution name -> (job id, environment)."""
    workflow = yaml.safe_load((REPO / ".github/workflows/publish.yml").read_text())
    published = {}
    for job_id, job in workflow["jobs"].items():
        for row in job.get("strategy", {}).get("matrix", {}).get("include", [{}]):
            for step in job["steps"]:
                if "gh-action-pypi-publish" not in step.get("uses", ""):
                    continue
                folder, environment = step["with"]["packages-dir"], job["environment"]
                for key, value in row.items():
                    folder = folder.replace("${{ matrix.%s }}" % key, value)
                    environment = environment.replace("${{ matrix.%s }}" % key, value)
                assert job["permissions"]["id-token"] == "write", job_id
                published[folder.removeprefix("dist/").replace("_", "-")] = (job_id, environment)
    return workflow["jobs"], published


def test_a_tagged_release_publishes_every_package():
    """hub, policy, compute and voice were once missing here, so a tag could
    publish an umbrella whose requirements were not on PyPI."""
    in_repo = {
        _project(path)["name"]
        for pattern in ("pyproject.toml", "auth/*/pyproject.toml", "packages/*/pyproject.toml")
        for path in REPO.glob(pattern)
    }
    _, published = _publish_jobs()
    assert set(published) == in_repo == set(DISTRIBUTIONS)
    environments = {name: environment for name, (_, environment) in published.items()}
    assert environments == {
        name: "pypi-" + (name.removeprefix("appecosystem").lstrip("-") or "umbrella")
        for name in DISTRIBUTIONS
    }


@pytest.mark.parametrize("dist_name", sorted(DISTRIBUTIONS))
def test_a_package_is_published_after_what_it_requires(dist_name):
    jobs, published = _publish_jobs()
    earlier, pending = set(), [published[dist_name][0]]
    while pending:
        needs = jobs[pending.pop()].get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        earlier.update(needs)
        pending.extend(needs)
    assert "build" in earlier
    for required in _ecosystem_floors(dist_name):
        assert published[required][0] in earlier, f"{required} may be published after {dist_name}"


def test_client_declares_its_auth_dependency():
    """ecosystem-client imports ecosystem_auth at runtime for request signing.
    That was carried as a comment while both were path-installed; publishing is
    exactly the condition the comment named for making it real."""
    deps = _project(DISTRIBUTIONS["appecosystem-client"])["dependencies"]
    assert any(d.startswith("appecosystem-auth") for d in deps), (
        f"appecosystem-client must depend on appecosystem-auth; got {deps}"
    )


def test_umbrella_requires_a_hub_with_known_device_ids():
    """registry/commands.py passes known_device_ids to policy_target, which hub
    0.3.0 on PyPI rejects with a TypeError. The floor must exclude it, or pip can
    leave an already-installed 0.3.0 in place under a newer registry."""
    deps = _project(DISTRIBUTIONS["appecosystem"])["dependencies"]
    floor = next(d for d in deps if d.startswith("appecosystem-hub")).split(">=", 1)[1]
    assert tuple(int(p) for p in floor.split(".")) >= (0, 3, 1), floor


@pytest.mark.parametrize("path", [
    REPO / "pyproject.toml",
    REPO / "packages/ecosystem-hub/pyproject.toml",
], ids=["appecosystem", "appecosystem-hub"])
def test_hub_upgrades_bring_the_auth_that_keeps_existing_secrets(path):
    """Auth before 0.4.2 can replace an existing shared secret file, which locks
    out every enrolled app. pip leaves an installed 0.4.1 alone unless the floor
    excludes it."""
    deps = _project(path)["dependencies"]
    floor = next(d for d in deps if d.startswith("appecosystem-auth")).split(">=", 1)[1]
    assert tuple(int(p) for p in floor.split(".")) >= (0, 4, 2), floor


@pytest.mark.parametrize("path", ["pyproject.toml", "packages/ecosystem-hub/pyproject.toml"])
def test_upgrades_bring_the_step_up_fixes(path):
    """The registry imports StepUpStoreError, which appecosystem-policy 0.4.1
    lacks, and 0.4.0 let a made-up operator skip step-up. pip leaves an installed
    older version alone unless the floor excludes it."""
    deps = _project(REPO / path)["dependencies"]
    floor = next(d for d in deps if d.startswith("appecosystem-policy")).split(">=", 1)[1]
    assert tuple(int(p) for p in floor.split(".")) >= (0, 4, 2), floor


def test_umbrella_upgrades_bring_the_model_selection_fix():
    """Before appecosystem-ai 0.3.1 a selected model did not apply to every text
    task. pip leaves an installed 0.3.0 alone unless the floor excludes it."""
    deps = _project(REPO / "pyproject.toml")["dependencies"]
    floor = next(d for d in deps if d.startswith("appecosystem-ai")).split(">=", 1)[1]
    assert tuple(int(p) for p in floor.split(".")) >= (0, 3, 1), floor


@pytest.mark.parametrize("package_dir,init", [
    ("packages/ecosystem-client", "ecosystem_client/__init__.py"),
    ("packages/ecosystem-ai", "packages/ecosystem-ai/ecosystem_ai/__init__.py"),
    ("packages/ecosystem-hub", "packages/ecosystem-hub/ecosystem_hub/__init__.py"),
])
def test_declared_version_matches_the_runtime_version(package_dir, init):
    """ecosystem_client.__version__ drifted from its pyproject once already
    (0.1.0 vs 0.3.1), so anything reporting the runtime version named a release
    that never shipped."""
    declared = _project(REPO / package_dir / "pyproject.toml")["version"]
    for line in (REPO / init).read_text().splitlines():
        if line.startswith("__version__"):
            runtime = line.split("=", 1)[1].strip().strip('"').strip("'")
            assert runtime == declared, (
                f"pyproject says {declared}, __init__ says {runtime}"
            )
            return
    pytest.fail(f"no __version__ found in {init}")


def test_the_hub_reports_the_installed_version(monkeypatch):
    from importlib import metadata

    from registry import app as hub

    assert hub.app.version == hub._installed_version()
    monkeypatch.setattr(metadata, "version", lambda name: {"appecosystem": "9.8.7"}[name])
    assert hub._installed_version() == "9.8.7"

    def missing(name):
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "version", missing)
    assert hub._installed_version() == "unknown"
