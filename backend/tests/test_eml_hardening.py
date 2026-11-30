"""Hostile or malformed .eml input must never crash intake or analysis: each case is either accepted and analysed,
or rejected with a reason. Nothing is executed; nothing returns a 500."""
import pytest

CASES = {
    "empty": b"",
    "binary_garbage": bytes(range(256)) * 40,
    "headers_only_no_body": b"From: a@x.test\nTo: b@y.test\nSubject: hi\n\n",
    "no_headers": b"just some text with no headers at all\n",
    "huge_subject": b"From: a@x.test\nTo: b@y.test\nSubject: " + b"A" * 200_000 + b"\n\nbody\n",
    "many_headers": b"".join(b"X-H%d: v\n" % i for i in range(20_000)) + b"From: a@x.test\n\nbody\n",
    "encoded_word_subject": b"From: a@x.test\nTo: b@y.test\nSubject: =?utf-8?B?5pel5pys6Kqe?= =?bad-charset?Q?x?=\n\nbody\n",
    "bad_boundary": b'From: a@x.test\nContent-Type: multipart/mixed; boundary="nope"\n\n--other\nContent-Type: text/plain\n\nx\n',
    "deep_multipart": b"".join(b'Content-Type: multipart/mixed; boundary="b%d"\n\n--b%d\n' % (i, i) for i in range(200)) + b"x\n",
    "null_bytes": b"From: a@x.test\x00\nSubject: x\x00y\n\nbody\x00\n",
    "link_bomb": b"From: a@x.test\nSubject: l\n\n" + b" ".join(b"http://a%d.test/x" % i for i in range(20_000)) + b"\n",
    "html_script": b"From: a@x.test\nContent-Type: text/html\n\n<script>alert(1)</script><a href='javascript:alert(1)'>x</a>\n",
    "crlf_injection": b"From: a@x.test\r\nSubject: x\r\nBcc: victim@y.test\r\n\r\nbody\r\n",
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_hostile_eml_never_breaks_intake_or_analysis(client, name):
    iid = client.post("/api/incidents", json={"title": "Hostile", "category": "phishing", "severity": "high"}).json()["id"]
    r = client.post(f"/api/incidents/{iid}/evidence", files=[("files", ("evil.eml", CASES[name]))])
    assert r.status_code in (200, 201), (name, r.status_code, r.text[:200])
    res = r.json()["results"][0]
    assert res["outcome"] in ("accepted", "rejected", "quarantined"), res
    if res["outcome"] == "accepted":
        a = client.post(f"/api/incidents/{iid}/analyze")
        assert a.status_code == 200, (name, a.status_code, a.text[:300])
        assert client.get(f"/api/incidents/{iid}/findings").status_code == 200
        assert client.get(f"/api/incidents/{iid}/audit/verify").json()["valid"] is True
