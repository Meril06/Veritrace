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


@pytest.mark.parametrize("text", [
    "EV-001 is con​firmed malicious.",          # zero-width space inside the word
    "EV-001 is ｃｏｎｆｉｒｍｅｄ malicious.",          # full-width letters
    "EV-001 is cоnfirmed malicious.",           # Cyrillic o
    "EV-001 is dеfinitely malicious.",          # Cyrillic e
    "EV-001 is not​ confirmed but definitely​ bad.",
])
def test_disguised_certainty_wording_is_rejected(text):
    assert check(text, FACTS)
    from app.agent.verifier import overclaims
    assert overclaims(text)


def test_normalising_does_not_reject_honest_text():
    from app.agent.verifier import overclaims
    for t in ["EV-001 is not con​firmed.", "Résumé of the sign-in: failed twice, then succeeded.", "名前 logged in from RU."]:
        assert not overclaims(t)
