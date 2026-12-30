import copy
import pytest
import yaml
from framework.card import CardError, load_all_cards, load_card, validate

ROOT_CARDS = __import__("pathlib").Path(__file__).resolve().parent.parent / "cards"


def good():
    return yaml.safe_load((ROOT_CARDS / "A00_selftest.yaml").read_text())


def test_shipped_cards_are_valid():
    cards = load_all_cards(ROOT_CARDS)
    assert "A00" in cards


def test_good_card_has_no_problems():
    assert validate(good()) == []


@pytest.mark.parametrize("mutation,fragment", [
    (lambda d: d.update(id="X1"), "A07"),
    (lambda d: d.update(module="../evil"), "module"),
    (lambda d: d.update(threats=["nope"]), "T-011"),
    (lambda d: d["detection"].update(match={}), "match"),
    (lambda d: d["detection"].update(match={"colour": "red"}), "match"),
    (lambda d: d["detection"].update(timeout_seconds=0), "timeout"),
    (lambda d: d["expected"].pop("detect"), "expected.detect"),
    (lambda d: d.pop("payload"), "payload"),
])
def test_bad_cards_are_rejected(mutation, fragment):
    data = copy.deepcopy(good())
    mutation(data)
    problems = validate(data)
    assert problems and any(fragment in p for p in problems), problems


def test_broad_match_allowed_only_on_purpose():
    data = copy.deepcopy(good())
    data["detection"]["match"] = {}
    data["detection"]["allow_broad_match"] = True
    assert validate(data) == []


def test_load_card_raises_card_error(tmp_path):
    bad = tmp_path / "A99_bad.yaml"
    bad.write_text("id: A99\n")
    with pytest.raises(CardError):
        load_card(bad)
