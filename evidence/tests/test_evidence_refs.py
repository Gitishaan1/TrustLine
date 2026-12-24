import pytest

from trustline_evidence.refs import parse_image_ref

D = "sha256:" + "ab" * 32


def test_parses_registry_with_port_and_tag():
    ref = parse_image_ref(f"registry:5000/vulnmart/api:9c1e7b3@{D}")
    assert ref.registry == "registry:5000"
    assert ref.repository == "vulnmart/api"
    assert ref.tag == "9c1e7b3"
    assert ref.digest == D
    assert ref.canonical == f"registry:5000/vulnmart/api@{D}"


def test_canonical_drops_the_tag_because_tags_are_not_trusted():
    assert "9c1e7b3" not in parse_image_ref(f"registry:5000/vulnmart/api:9c1e7b3@{D}").canonical


def test_purl_is_percent_encoded():
    purl = parse_image_ref(f"registry:5000/vulnmart/api@{D}").purl
    assert purl == f"pkg:oci/api@sha256%3A{'ab' * 32}?repository_url=registry:5000/vulnmart/api"


def test_with_registry_keeps_digest():
    ref = parse_image_ref(f"localhost:5000/vulnmart/web@{D}").with_registry("registry:5000")
    assert ref.canonical == f"registry:5000/vulnmart/web@{D}"


@pytest.mark.parametrize("bad", [
    "registry:5000/vulnmart/api:latest",            # tag only
    "registry:5000/vulnmart/api@sha256:1234",        # short digest
    f"vulnmart/api@{D}",                             # no registry host
    f"registry:5000/VulnMart/api@{D}",               # upper case repo
    f"registry:5000/vulnmart/api@{D.upper()}",       # upper case digest
    "",
])
def test_rejects_bad_references(bad):
    with pytest.raises(ValueError):
        parse_image_ref(bad)
