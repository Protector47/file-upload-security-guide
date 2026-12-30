from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vc = _load("validate_controls")
dashes = _load("check_dashes")


@pytest.fixture(scope="module")
def catalog():
    return vc.load_catalog()


def test_catalog_is_valid(catalog):
    assert vc.validate(catalog) == []


def test_catalog_has_55_controls(catalog):
    assert sum(len(doc["controls"]) for _, doc in catalog) == 55


def test_every_domain_has_controls(catalog):
    assert len(catalog) == 14
    assert all(doc["controls"] for _, doc in catalog)


def test_validator_catches_duplicate_id(catalog):
    broken = copy.deepcopy(catalog)
    broken[0][1]["controls"][1]["id"] = broken[0][1]["controls"][0]["id"]
    errors = vc.validate(broken)
    assert any("duplicate id" in e for e in errors)


def test_validator_catches_missing_field(catalog):
    broken = copy.deepcopy(catalog)
    del broken[0][1]["controls"][0]["verify"]
    assert any("missing verify" in e for e in vc.validate(broken))


def test_validator_catches_bad_severity(catalog):
    broken = copy.deepcopy(catalog)
    broken[0][1]["controls"][0]["severity"] = "urgent"
    assert any("severity" in e for e in vc.validate(broken))


def test_validator_catches_gap(catalog):
    broken = copy.deepcopy(catalog)
    del broken[0][1]["controls"][1]
    assert any("out of order" in e for e in vc.validate(broken))


def test_validator_catches_missing_guide(catalog):
    broken = copy.deepcopy(catalog)
    broken[0][1]["guide"] = "docs/guides/nope.md"
    assert any("does not exist" in e for e in vc.validate(broken))


def test_validator_catches_bad_cwe(catalog):
    broken = copy.deepcopy(catalog)
    broken[0][1]["controls"][0]["references"] = ["CWE 400"]
    assert any("bad CWE" in e for e in vc.validate(broken))


def test_validator_empty_catalog():
    assert vc.validate([]) == ["no control files found"]


def test_no_dashes_in_repo():
    assert dashes.find_dashes(ROOT) == []


def test_readme_lists_every_guide():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for guide in sorted((ROOT / "docs" / "guides").glob("*.md")):
        assert f"docs/guides/{guide.name}" in readme
