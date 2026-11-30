"""Load the synthetic sample cases into the local database.

    cd backend && python seed_demo.py

Creates two incidents (a fake-invoice phishing case and a benign newsletter), uploads their
evidence through the real API code path, and runs the analysis. Safe to run on an empty
database; running it again simply adds two more incidents.
"""
import os
from pathlib import Path

os.environ["VERITRACE_AUTH"] = "off"  # seeds the default organisation directly; no sign-in needed for this local script

from fastapi.testclient import TestClient

from app.main import app

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

CASES = [
    {"dir": "fake-invoice",
     "incident": {"title": "Fake invoice email reported", "category": "phishing", "severity": "high",
                  "affected": "user-001 / device-001", "incident_date": "2026-11-22",
                  "description": "User-001 reported an overdue-invoice email from an unknown sender. "
                                 "Synthetic scenario."}},
    {"dir": "benign-newsletter",
     "incident": {"title": "Newsletter flagged by a user", "category": "phishing", "severity": "low",
                  "affected": "user-002 / device-002", "incident_date": "2026-11-22",
                  "description": "A user asked whether a weekly newsletter is safe. Synthetic benign scenario."}},
]


def main() -> None:
    with TestClient(app) as client:
        for case in CASES:
            inc = client.post("/api/incidents", json=case["incident"]).json()
            files = [("files", (p.name, p.read_bytes())) for p in sorted((SAMPLES / case["dir"]).iterdir())]
            up = client.post(f"/api/incidents/{inc['id']}/evidence", files=files).json()
            summary = client.post(f"/api/incidents/{inc['id']}/analyze").json()
            print(inc["id"], case["incident"]["title"])
            print("  intake:", [r["outcome"] for r in up["results"]])
            print("  analysis:", summary)


if __name__ == "__main__":
    main()
