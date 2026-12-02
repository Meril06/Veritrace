"""The text guard must stop certainty wording even when a negation appears elsewhere in the same text."""
import pytest

from app.guard import check

FACTS = {"records": ["EV-001", "F-001"]}


@pytest.mark.parametrize("text", [
    "EV-001 is confirmed malicious.",
    "EV-001 is not confirmed as benign, but the payload is confirmed malicious.",
    "F-001 shows the attacker certainly stole data.",
    "The sender is definitely fake and the case is proven.",
    "This is 100% a phishing attack.",
])
def test_certainty_wording_is_rejected(text):
    assert check(text, FACTS)


@pytest.mark.parametrize("text", [
    "EV-001 is not confirmed as malicious.",
    "F-001 has not been proven; it is a medium finding.",
    "EV-001 shows repeated failed sign-ins.",
])
def test_honest_wording_passes(text):
    assert check(text, FACTS) is None


def test_unknown_record_ids_are_still_rejected():
    assert "EV-099" in check("EV-099 shows a login.", FACTS)
