"""Builders for small custom evidence files used by the reasoning tests."""
from email.message import EmailMessage
from pathlib import Path

SAMPLES = Path(__file__).resolve().parents[2] / "samples"
HEADER = "timestamp,src_ip,dst_ip,dst_port,protocol,dns_query,outcome,device,user"


def eml(*, subject="Invoice", frm="Billing <billing@acme-invoices.test>", reply_to="collections@payroll-update.test",
        to="user-001@example.test", date="Sun, 22 Nov 2026 09:03:00 +0000",
        body="Pay here: http://acme-invoices.test/invoice/verify?id=1", auth=None, attachment=None) -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Date"] = frm, to, subject, date
    if reply_to:
        m["Reply-To"] = reply_to
    if auth:
        m["Authentication-Results"] = auth
    m.set_content(body)
    if attachment:
        m.add_attachment(attachment[1], maintype="application", subtype="octet-stream", filename=attachment[0])
    return m.as_bytes()


def csv(*rows: str) -> bytes:
    return ("\n".join([HEADER, *rows]) + "\n").encode()


def sample_files(name: str):
    return [(p.name, p.read_bytes()) for p in sorted((SAMPLES / name).iterdir())]


def make_incident(client, files, severity="high", analyze=True) -> str:
    iid = client.post("/api/incidents", json={"title": "Case", "category": "phishing",
                                              "severity": severity}).json()["id"]
    r = client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in files])
    assert all(x["outcome"] == "accepted" for x in r.json()["results"]), r.json()
    if analyze:
        assert client.post(f"/api/incidents/{iid}/analyze").status_code == 200
    return iid


def reason(client, iid) -> dict:
    r = client.post(f"/api/incidents/{iid}/reason")
    assert r.status_code == 200, r.text
    return client.get(f"/api/incidents/{iid}/reasoning").json()["payload"]
