import pytest
from framework.runner import classify


@pytest.mark.parametrize("mode,errored,attempted,effect,alert,expected", [
    ("protected", False, True,  False, False, "prevented"),
    ("protected", False, True,  False, True,  "prevented"),   # blocked AND reported: still prevented
    ("protected", False, True,  True,  True,  "detected"),
    ("protected", False, True,  True,  False, "missed"),
    ("protected", True,  True,  True,  True,  "errored"),     # a crash never counts
    ("protected", False, False, False, False, "errored"),     # attack never reached the payload point
    ("baseline",  False, True,  True,  False, "missed"),
    ("baseline",  False, True,  False, False, "errored"),     # payload failed with NO defence: attack is broken
])
def test_classify(mode, errored, attempted, effect, alert, expected):
    assert classify(mode, errored, attempted, effect, alert) == expected
