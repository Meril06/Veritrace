"""Fills an empty data directory with a small, labelled, synthetic front-door demo: services for two named customers,
an intake request waiting in the inbox and a customer link to open. Run once, on an empty data directory:

    VERITRACE_AUTH=off python -m app.seed_demo

It uses the public API in-process, so everything it creates went through the same checks as real use. (The plain
two-incident loader is `python seed_demo.py` in the backend folder.)"""
import sys
from pathlib import Path

from fastapi.testclient import TestClient

SAMPLES = Path(__file__).resolve().parents[2] / "samples"

# (customer, service type, sample folder, what the customer said)
CASES = [
    ("Harbor Bakery", "signin", "account-takeover", "The owner's mailbox sent messages she did not write. Please check her sign-ins."),
    ("Harbor Bakery", "phishing", "fake-invoice", "Our bookkeeper received an overdue-invoice email and clicked the link."),
    ("Northgate Dental", "signin", "legit-travel", "The practice manager signed in while travelling. Is that fine?"),
    ("Northgate Dental", "file_triage", "malicious-script", "A colleague forwarded this script and asked us to run it."),
]


def _run(c, customer: str, stype: str, folder: str, request: str) -> None:
    svc = c.post("/api/services", json={"service_type": stype, "customer": customer, "request": request}).json()
    files = [("files", (p.name, p.read_bytes())) for p in sorted((SAMPLES / folder).iterdir())]
    c.post(f"/api/incidents/{svc['incident_id']}/evidence", files=files)
    c.post(f"/api/services/{svc['id']}/advance")


def main() -> int:
    from .main import app
    with TestClient(app, headers={"X-Requested-With": "veritrace"}) as c:
        if c.get("/api/services").json():
            print("This data directory already has services. Use an empty VERITRACE_DATA to seed a demo.")
            return 1
        for case in CASES:
            _run(c, *case)
        tok = c.post("/api/admin/intake-links", json={"label": "Northgate Dental front desk", "kind": "intake"}).json()["token"]
        c.post(f"/api/public/intake/{tok}", json={"name": "Priya (front desk)", "contact": "front@northgate.example.test", "kind": "signin",
                                                  "message": "The practice manager's account sent an email she did not write. Please check her sign-ins."})
        print(f"Demo seeded: {len(c.get('/api/services').json())} services, 1 request waiting in the inbox.")
        print("Intake link for the customer form:  /intake/" + tok)
    return 0


if __name__ == "__main__":
    sys.exit(main())
