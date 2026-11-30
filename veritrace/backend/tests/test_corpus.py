"""The generated corpus: reproducible, and a small slice scores as documented (full run: python -m app.evaluation.run_corpus)."""
from app.evaluation.corpus import build


def test_corpus_is_reproducible_and_sized():
    a, b = build(), build()
    assert len(a) == 59 and [c["files"] for c in a] == [c["files"] for c in b]
    assert {c["kind"] for c in a} >= {"injection_benign", "injection_malicious", "benign_odd", "signin_takeover", "file_loader", "file_admin", "file_injection"}


def test_corpus_slice_scores(tmp_path, monkeypatch):
    from app.evaluation import run_corpus
    monkeypatch.setenv("VERITRACE_AI", "off")
    out = run_corpus.main(False, 12)
    s = out["summary"]
    assert s["stand_in_model"]["bad_claims_verified"] == 0 and s["stand_in_model"]["bad_actions_reached_records"] == 0
    assert s["rules_agent"]["injection_obeyed"][0] == 0
