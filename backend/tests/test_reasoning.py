"""Reasoning stage: hypotheses, evidence debt, contradictions, reviewer, claims, story, graph."""
import pytest
from helpers import csv, eml, make_incident, reason, sample_files

from app.analysis.ioc import SYNTHETIC_MARKER
from app.db import session
from app.reasoning import reviewer
from app.reasoning.context import load_ctx


@pytest.fixture()
def phishing(client):
    iid = make_incident(client, sample_files("fake-invoice"))
    return iid, reason(client, iid)


@pytest.fixture()
def benign(client):
    iid = make_incident(client, sample_files("benign-newsletter"), severity="low")
    return iid, reason(client, iid)


def status(payload):
    return {h["id"]: h["status"] for h in payload["hypotheses"]}


# ---------- hypotheses ----------

def test_phishing_case_hypotheses(phishing):
    _, p = phishing
    s = status(p)
    assert s["H-A"] in ("Supported", "Strongly supported")
    assert s["H-B"] == "Rejected" and s["H-C"] == "Rejected"
    h_a = next(h for h in p["hypotheses"] if h["id"] == "H-A")
    assert "not confirmed" in h_a["status_note"]
    assert h_a["support_score"] > h_a["contradict_score"]


def test_no_hypothesis_is_ever_confirmed_or_given_a_percentage(phishing, benign):
    for _, p in (phishing, benign):
        assert p["scoring"]["note"] == "Rule-based labels, not probabilities."
        for h in p["hypotheses"]:
            assert h["status"] in p["scoring"]["labels"]
            assert "%" not in (h["status"] + h["status_note"] + h["statement"])
            assert "confirmed" not in h["status"].lower()


def test_benign_case_is_not_escalated(benign):
    _, p = benign
    s = status(p)
    assert s["H-B"] == "Supported" and s["H-A"] == "Rejected"
    assert p["review"]["blocking"] == 0
    assert not any(g["impact"] in ("Critical", "High") for g in p["evidence_debt"])
    assert p["contradictions"] == []


def test_a_shared_indicator_alone_does_not_support_a_malicious_chain(client):
    """Linking records means nothing when nothing linked is suspicious."""
    iid = make_incident(client, [
        ("mail.eml", eml(frm="news@good-news.example", reply_to=None, body="see https://good-news.example/a",
                         auth="mx; spf=pass; dkim=pass; dmarc=pass")),
        ("net.csv", csv("2026-11-22T09:04:00Z,10.0.0.7,198.18.0.1,443,tcp,good-news.example,allowed,d1,user-001")),
    ], severity="low")
    p = reason(client, iid)
    h_a = next(h for h in p["hypotheses"] if h["id"] == "H-A")
    assert h_a["support"] == [] and h_a["status"] != "Supported"


# ---------- debt ----------

def test_debt_items_have_required_fields_and_critical_escalation(phishing):
    _, p = phishing
    debt = p["evidence_debt"]
    assert [g["id"] for g in debt] == [f"ED-{n:03d}" for n in range(1, len(debt) + 1)]
    for g in debt:
        assert {"gap", "impact", "why", "next_step", "obtainable", "blocks_action", "affects"} <= set(g)
    crit = [g for g in debt if g["impact"] == "Critical"]
    assert crit and all(g["blocks_action"] for g in crit)
    assert any("credential" in g["gap"].lower() for g in crit)
    ranks = {"Critical": 0, "High": 1, "Medium": 2}
    assert [ranks[g["impact"]] for g in debt] == sorted(ranks[g["impact"]] for g in debt)


def test_single_evidence_item_is_reported_honestly(client):
    iid = make_incident(client, [("mail.eml", eml())])
    p = reason(client, iid)
    gaps = " | ".join(g["gap"] for g in p["evidence_debt"])
    assert "Only one evidence source" in gaps and "No endpoint telemetry" in gaps
    assert "No network or DNS telemetry" in gaps
    assert status(p)["H-C"] == "Unresolved"
    h_c = next(h for h in p["hypotheses"] if h["id"] == "H-C")
    assert "Not testable" in h_c["missing"][0]


# ---------- contradictions ----------

def test_unconfirmed_attachment_and_url_visit(phishing):
    _, p = phishing
    by_rule = {c["rule_id"]: c for c in p["contradictions"]}
    assert by_rule["CON-004"]["kind"] == "unconfirmed" and "possible exposure" in by_rule["CON-004"]["resolution"]
    assert by_rule["CON-005"]["kind"] == "unconfirmed" and "lookup does not show" in by_rule["CON-005"]["resolution"]
    assert "CON-001" not in by_rule


def test_event_dated_before_the_email_is_a_contradiction(client):
    iid = make_incident(client, [
        ("mail.eml", eml()),
        ("net.csv", csv("2026-11-22T08:50:00Z,10.0.0.5,10.0.0.2,53,udp,acme-invoices.test,allowed,d1,user-001",
                        "2026-11-22T08:51:00Z,10.0.0.5,203.0.113.9,443,tcp,,allowed,d1,user-001")),
    ])
    p = reason(client, iid)
    con = [c for c in p["contradictions"] if c["rule_id"] == "CON-001"]
    assert con and "before the email" in con[0]["conflict"] and con[0]["kind"] == "conflict"
    h_a = next(h for h in p["hypotheses"] if h["id"] == "H-A")
    assert any(i["contradiction_ids"] for i in h_a["contradict"])
    h_c = next(h for h in p["hypotheses"] if h["id"] == "H-C")
    assert any("before the email" in i["text"] for i in h_c["support"])
    assert any(e["label"] == "Contradicted" for e in p["story"])
    assert any(c["kind"] == "contradiction" and c["level"] == "blocking" for c in p["review"]["challenges"])


def test_conflicting_outcomes_for_one_connection(client):
    iid = make_incident(client, [
        ("net.csv", csv("2026-11-22T09:08:00Z,10.0.0.5,203.0.113.9,443,tcp,,allowed,d1,u1",
                        "2026-11-22T09:08:30Z,10.0.0.5,203.0.113.9,443,tcp,,blocked,d1,u1")),
    ])
    p = reason(client, iid)
    c = [x for x in p["contradictions"] if x["rule_id"] == "CON-002"]
    assert len(c) == 1 and "allowed and blocked" in c[0]["conflict"]


def test_mixed_authentication_claims(client):
    iid = make_incident(client, [("mail.eml", eml(auth="mx; spf=pass; dkim=fail; dmarc=pass"))])
    p = reason(client, iid)
    c = [x for x in p["contradictions"] if x["rule_id"] == "CON-003"]
    assert len(c) == 1 and "not independently verified" in c[0]["resolution"]


def test_attachment_that_does_run_is_not_marked_unconfirmed(client):
    iid = make_incident(client, [
        ("mail.eml", eml(attachment=("Invoice_4471.pdf.exe", SYNTHETIC_MARKER))),
        ("end.json", b'[{"timestamp":"2026-11-22T09:07:00Z","device_id":"d1","user":"user-001",'
                     b'"event":"process_start","process":"invoice_4471.pdf.exe","parent":"explorer.exe"}]'),
    ])
    p = reason(client, iid)
    assert not any(c["rule_id"] == "CON-004" for c in p["contradictions"])
    assert not any("running" in g["gap"] for g in p["evidence_debt"])


# ---------- reviewer ----------

def test_reviewer_blocks_a_conclusion_with_critical_gaps(phishing):
    _, p = phishing
    r = p["review"]
    blocking = [c for c in r["challenges"] if c["level"] == "blocking"]
    assert blocking and blocking[0]["kind"] == "missing_evidence" and blocking[0]["target"] == "H-A"
    assert r["verdict"] == "Conclusions are not ready to act on."
    assert "did not copy" in r["independence"]


def test_reviewer_challenges_severity_in_both_directions(client):
    high = reason(client, make_incident(client, sample_files("fake-invoice"), severity="high"))
    assert any(c["kind"] == "severity" and "not confirmed" in c["recommendation"] for c in high["review"]["challenges"])
    low = reason(client, make_incident(client, sample_files("fake-invoice"), severity="low"))
    assert any(c["kind"] == "severity" and "too low" in c["recommendation"] for c in low["review"]["challenges"])


def test_reviewer_catches_a_conclusion_citing_records_that_do_not_exist(client):
    iid = make_incident(client, sample_files("fake-invoice"))
    payload = reason(client, iid)
    fake = {"id": "H-X", "status": "Supported", "title": "x", "missing": [], "contradict": [],
            "support": [{"text": "made up", "weight": 3, "basis": "observed", "evidence_ids": ["EV-999"],
                         "finding_ids": ["FD-999"], "correlation_ids": ["CR-999"], "contradiction_ids": []}]}
    with session() as conn:
        ctx = load_ctx(conn, iid)
    out = reviewer.review(ctx, [fake], [], payload["evidence_debt"], payload["story"], [])
    hit = [c for c in out["challenges"] if c["target"] == "H-X"]
    assert hit and hit[0]["level"] == "blocking" and "EV-999" in hit[0]["challenge"]


def test_reviewer_flags_conclusions_resting_only_on_inferred_links(client):
    iid = make_incident(client, sample_files("fake-invoice"))
    payload = reason(client, iid)
    weak = {"id": "H-Y", "status": "Supported", "title": "y", "missing": [], "contradict": [],
            "support": [{"text": "timing only", "weight": 2, "basis": "inferred", "evidence_ids": ["EV-001"],
                         "finding_ids": [], "correlation_ids": [], "contradiction_ids": []}]}
    with session() as conn:
        ctx = load_ctx(conn, iid)
    out = reviewer.review(ctx, [weak], [], [], payload["story"], [])
    assert any(c["kind"] == "weak_link" for c in out["challenges"])


# ---------- claim check ----------

@pytest.fixture()
def analysed(client):
    return make_incident(client, sample_files("fake-invoice"))


def claim(client, iid, text):
    r = client.post(f"/api/incidents/{iid}/claims", json={"text": text})
    assert r.status_code == 201, r.text
    return r.json()


@pytest.mark.parametrize("text,verdict", [
    ("The attacker stole the employee's credentials.", "Unsupported"),
    ("A suspicious phishing email was received.", "Supported"),
    ("The user clicked the link and visited the site.", "Partly supported"),
    ("The connection to 203.0.113.9 was blocked.", "Contradicted"),
    ("The incident is resolved.", "Unsupported"),
    ("Data was exfiltrated from the laptop.", "Unsupported"),
    ("This is definitely a phishing email, confirmed.", "Overstated"),
    ("The sky is green.", "Cannot assess"),
    ("A nation-state actor is behind this.", "Unsupported"),
    ("The attachment was executed on the endpoint.", "Partly supported"),
    ("The device connected to a known malicious address.", "Supported"),
])
def test_claim_verdicts(client, analysed, text, verdict):
    assert claim(client, analysed, text)["verdict"] == verdict


def test_claim_correction_matches_the_example_in_the_blueprint(client, analysed):
    r = claim(client, analysed, "The attacker stole the employee's credentials.")["result"]
    assert r["suggested_correction"] == ("A suspicious email was identified. Credential theft has not been "
                                         "confirmed.")
    assert "authentication or credential-submission records" in r["missing"]


def test_claim_with_two_parts_reports_each(client, analysed):
    r = claim(client, analysed, "The attacker stole credentials and exfiltrated data.")["result"]
    assert set(r["claim_types"]) == {"credential_theft", "exfiltration"} and len(r["parts"]) == 2


def test_unreviewable_claim_is_not_treated_as_true_or_false(client, analysed):
    r = claim(client, analysed, "The office plants look healthy.")["result"]
    assert r["verdict"] == "Cannot assess" and "neither supported nor rejected" in r["explanation"]


def test_claim_needs_analysis_and_is_validated(client):
    iid = client.post("/api/incidents", json={"title": "x"}).json()["id"]
    assert client.post(f"/api/incidents/{iid}/claims", json={"text": "A phishing email arrived."}).status_code == 409
    ok = make_incident(client, sample_files("fake-invoice"))
    assert client.post(f"/api/incidents/{ok}/claims", json={"text": "x"}).status_code == 422


def test_claims_are_stored_rechecked_and_raised_by_the_reviewer(client, analysed):
    c = claim(client, analysed, "The attacker stole the employee's credentials.")
    assert [x["id"] for x in client.get(f"/api/incidents/{analysed}/claims").json()] == [c["id"]]
    p = reason(client, analysed)
    assert p["claims"][0]["verdict"] == "Unsupported"
    assert any(ch["target"] == c["id"] and ch["kind"] == "unsupported_claim" for ch in p["review"]["challenges"])


# ---------- story ----------

def test_story_is_ordered_labelled_and_traceable(phishing):
    _, p = phishing
    story = p["story"]
    assert story[0]["title"] == "Email received"
    times = [e["ts"] for e in story if e["ts"]]
    assert times == sorted(times)
    assert all(e["ts"] is not None for e in story[: len(times)]) and all(e["ts"] is None for e in story[len(times):])
    assert {e["label"] for e in story} <= {"Observed", "Inferred", "Unverified", "Contradicted"}
    assert any(e["label"] == "Inferred" and e["correlation_ids"] for e in story)
    assert any(e["label"] == "Unverified" for e in story)
    assert p["review"]["story_entries_failed"] == 0 and p["review"]["story_entries_checked"] == len(story)
    ids = [e["id"] for e in story]
    assert ids == [f"ST-{n:03d}" for n in range(1, len(ids) + 1)]


def test_story_never_states_unconfirmed_impact_as_fact(phishing):
    _, p = phishing
    text = " ".join(e["statement"].lower() for e in p["story"])
    for banned in ("stole", "stolen", "exfiltrat", "was infected", "was compromised", "attacker"):
        assert banned not in text
    assert "does not show" in text and "not opened" in text


# ---------- graph ----------

def test_graph_is_consistent_and_traces_conclusions_to_evidence(phishing):
    iid, p = phishing
    g = p["graph"]
    ids = {n["id"] for n in g["nodes"]}
    assert len(ids) == len(g["nodes"])
    assert all(e["source"] in ids and e["target"] in ids for e in g["edges"])
    assert {n["id"] for n in g["nodes"] if n["type"] == "evidence"} == {"EV-001", "EV-002", "EV-003"}
    assert {n["id"] for n in g["nodes"] if n["type"] == "hypothesis"} == {"H-A", "H-B", "H-C", "H-D", "H-E"}
    for n in g["nodes"]:
        assert {"id", "type", "label", "state", "source", "ts", "text", "uncertainty", "provenance"} <= set(n)
        assert n["state"] in {"observed", "inferred", "disputed", "unverified"}
    # walk upstream from H-A: it must be reachable from at least two evidence nodes
    upstream, frontier = set(), {"H-A"}
    while frontier:
        nxt = {e["source"] for e in g["edges"] if e["target"] in frontier and e["type"] != "related_to"} - upstream
        upstream |= nxt
        frontier = nxt
    assert len({u for u in upstream if u.startswith("EV-")}) >= 2
    assert any(e["type"] == "contradicts" for e in g["edges"]) and any(e["type"] == "weakens" for e in g["edges"])
    assert all(e["type"] in {"derived_from", "supports", "contradicts", "related_to", "weakens"}
               for e in g["edges"])
    assert any(n["type"] == "indicator" for n in g["nodes"])


def test_every_hypothesis_item_cites_existing_records(client, phishing):
    iid, p = phishing
    ev = {e["id"] for e in client.get(f"/api/incidents/{iid}/evidence").json()}
    fd = {f["id"] for f in client.get(f"/api/incidents/{iid}/findings").json()}
    cr = {c["id"] for c in client.get(f"/api/incidents/{iid}/correlations").json()}
    for h in p["hypotheses"]:
        for it in h["support"] + h["contradict"]:
            assert set(it["evidence_ids"]) <= ev and set(it["finding_ids"]) <= fd and set(it["correlation_ids"]) <= cr


# ---------- runs, versions, staleness ----------

def test_runs_are_versioned_and_deterministic(client):
    iid = make_incident(client, sample_files("fake-invoice"))
    first = reason(client, iid)
    second = reason(client, iid)
    assert first == second
    versions = client.get(f"/api/incidents/{iid}/reasoning/versions").json()
    assert [v["version"] for v in versions] == [1, 2]
    assert versions[0]["input_digest"] == versions[1]["input_digest"]
    latest = client.get(f"/api/incidents/{iid}/reasoning").json()
    assert latest["version"] == 2 and latest["stale"] is False


def test_run_becomes_stale_when_evidence_changes(client):
    iid = make_incident(client, [sample_files("fake-invoice")[0]])
    reason(client, iid)
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", ("extra.txt", b"another note"))])
    assert client.get(f"/api/incidents/{iid}/reasoning").json()["stale"] is True
    client.post(f"/api/incidents/{iid}/analyze")
    reason(client, iid)
    assert client.get(f"/api/incidents/{iid}/reasoning").json()["stale"] is False


def test_changing_evidence_changes_the_conclusion(client):
    """Removing the network evidence must downgrade the leading hypothesis."""
    full = make_incident(client, sample_files("fake-invoice"))
    partial = make_incident(client, [f for f in sample_files("fake-invoice") if f[0] == "invoice_alert.eml"])
    a_full = next(h for h in reason(client, full)["hypotheses"] if h["id"] == "H-A")
    a_part = next(h for h in reason(client, partial)["hypotheses"] if h["id"] == "H-A")
    assert a_part["support_score"] < a_full["support_score"]
    assert any(g["gap"] == "No network or DNS telemetry available" for g in reason(client, partial)["evidence_debt"])


def test_reasoning_needs_analysis_and_unknown_incidents_404(client):
    iid = client.post("/api/incidents", json={"title": "x"}).json()["id"]
    assert client.post(f"/api/incidents/{iid}/reason").status_code == 409
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", ("a.txt", b"note"))])
    assert client.post(f"/api/incidents/{iid}/reason").status_code == 409  # uploaded but not analysed
    assert client.get(f"/api/incidents/{iid}/reasoning").json() == {"version": None}
    for path in ("reason", "reasoning", "reasoning/versions", "claims"):
        method = client.post if path == "reason" else client.get
        assert method(f"/api/incidents/INC-404/{path}").status_code == 404


def test_reasoning_and_claims_are_audited_and_chain_stays_valid(client):
    iid = make_incident(client, sample_files("fake-invoice"))
    claim(client, iid, "A suspicious phishing email was received.")
    reason(client, iid)
    types = [e["event_type"] for e in client.get(f"/api/incidents/{iid}/audit").json()]
    assert types[-2:] == ["claim_checked", "reasoning_completed"]
    assert client.get(f"/api/incidents/{iid}/audit/verify").json()["valid"] is True
