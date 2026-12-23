"""Unit tests: typosquat detection, version ordering, trust score signals."""
from datetime import datetime, timedelta, timezone

import pytest

from depfw import trust
from depfw.checks.typosquat import damerau_levenshtein, find_lookalike, popular_names
from depfw.models import Ecosystem, PackageMeta, VersionMeta
from depfw.versions import newest, previous

PY, NPM, GO = Ecosystem.PYPI, Ecosystem.NPM, Ecosystem.GO
NOW = datetime.now(timezone.utc)


@pytest.mark.parametrize("name,target,technique", [
    ("reqeusts", "requests", "edit-distance-1"),          # swapped letters
    ("requets", "requests", "edit-distance-1"),           # missing letter
    ("djang0", "django", "lookalike-characters"),         # 0 for o
    ("python_dateutil", "python-dateutil", None),         # same after normalisation -> exact (handled upstream)
    ("pythondateutil", "python-dateutil", "lookalike-characters"),
    ("requests-python", "requests", "suspicious-affix"),
    ("cryptograpy", "cryptography", "edit-distance-1"),
])
def test_pypi_typosquats(name, target, technique):
    refs = popular_names(PY)
    hit = find_lookalike(name.replace("_", "-"), refs)
    if technique is None:
        assert hit is None
    else:
        assert hit and hit["target"] == target and hit["technique"] == technique


@pytest.mark.parametrize("name", ["requests", "numpy", "flask", "my-company-tool", "zzzz-unrelated"])
def test_legit_or_unrelated_names_not_flagged(name):
    assert find_lookalike(name, popular_names(PY)) is None


def test_npm_and_go_typosquats():
    assert find_lookalike("expresss", popular_names(NPM))["target"] == "express"
    assert find_lookalike("github.com/gin-gornic/gin", popular_names(GO))["target"] == "github.com/gin-gonic/gin"


def test_damerau_levenshtein():
    assert damerau_levenshtein("abcd", "abdc") == 1
    assert damerau_levenshtein("kitten", "sitting") == 3


def test_version_ordering():
    assert newest(NPM, ["1.0.0", "1.10.0", "1.9.0", "2.0.0-rc.1"]) == "1.10.0"
    assert newest(PY, ["1.0", "1.0.post1", "1.1rc1"]) == "1.0.post1"
    assert previous(GO, ["v1.0.0", "v1.2.0", "v1.1.0"], "v1.2.0") == "v1.1.0"


def _meta(versions):
    m = PackageMeta(NPM, "x")
    for v, days, pub in versions:
        m.versions[v] = VersionMeta(v, published=NOW - timedelta(days=days), publisher=pub,
                                    maintainers=["a", "b"], repository="https://github.com/x/x")
    return m


def test_trust_new_publisher_signal():
    m = _meta([("1.0.0", 900, "alice"), ("1.1.0", 600, "alice"), ("1.2.0", 300, "alice"), ("1.2.1", 10, "mallory")])
    score, b = trust.score(m, "1.2.1", now=NOW)
    assert "new-publisher" in [x["signal"] for x in b]
    assert trust.score(m, "1.2.0", now=NOW)[0] > score


def test_trust_dormant_revival_signal():
    m = _meta([("1.0.0", 2000, "alice"), ("1.0.1", 1900, "alice"), ("1.0.2", 5, "alice")])
    _, b = trust.score(m, "1.0.2", now=NOW)
    assert "dormant-revival" in [x["signal"] for x in b]


def test_trust_provenance_bonus_and_grade():
    m = _meta([("1.0.0", 900, "alice"), ("1.1.0", 600, "alice"), ("2.0.0", 300, "alice")])
    m.versions["2.0.0"].has_provenance = True
    m.versions["2.0.0"].install_scripts = {"postinstall": "x"}
    score, b = trust.score(m, "2.0.0", now=NOW)
    assert score == 95 and trust.grade(score) == "A"


# ---- workstream 1's internal_packages.txt ---------------------------------------------------
def test_internal_names_file(tmp_path, monkeypatch):
    from depfw.config import load_internal_names, policy_from_dict
    lst = tmp_path / "internal_packages.txt"
    lst.write_text("# internal packages\nvulnmart_Utils   # bare name: every ecosystem\n"
                   "pkg:npm/%40acme/secret-sdk\npkg:golang/git.acme.lab/billing\npkg:maven/x/y\n\n")
    names = load_internal_names(lst)
    assert "vulnmart-utils" in names["pypi"] and "vulnmart_utils" in names["npm"]
    assert names["npm"] >= {"@acme/secret-sdk"} and names["go"] >= {"git.acme.lab/billing"}

    monkeypatch.setenv("DEPFW_INTERNAL_PACKAGES", str(lst))
    p = policy_from_dict({"internal": {"pypi_prefixes": []}})
    assert p.is_internal(Ecosystem.PYPI, "Vulnmart.Utils")
    assert p.is_internal(Ecosystem.NPM, "@acme/secret-sdk") and not p.is_internal(Ecosystem.NPM, "@acme/other")
    assert p.is_internal(Ecosystem.GO, "git.acme.lab/billing")


def test_missing_internal_names_file_is_not_fatal(tmp_path):
    from depfw.config import policy_from_dict
    p = policy_from_dict({"internal": {"names_file": "nope.txt", "pypi_prefixes": ["vulnmart-"]}}, base_dir=tmp_path)
    assert p.is_internal(Ecosystem.PYPI, "vulnmart-x") and not p.is_internal(Ecosystem.PYPI, "requests")
