"""Live sign-in feed. A customer's identity system posts batches of sign-in records with a secret token.
Each batch is stored as evidence on one standing incident and the whole record set is re-analysed by the same
fixed rules. New high-severity findings add a request to the staff inbox. No response action is ever taken here."""
import csv
import io
import json

from . import audit, customer_intake, intake
from .analysis.pipeline import run_analysis
from .db import now_iso

FIELDS = ("timestamp", "user", "src_ip", "country", "device", "outcome", "mfa", "app")
MAX_ROWS = 2000
MAX_BATCHES = 50


class FeedError(Exception):
    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


def _cell(v) -> str:
    s = "" if v is None else str(v).replace("\r", " ").replace("\n", " ").replace(",", " ").strip()[:100]
    return "'" + s if s[:1] in "=+@" else s


def to_csv(records: list[dict]) -> bytes:
    if not records:
        raise FeedError("Send at least one record.")
    if len(records) > MAX_ROWS:
        raise FeedError(f"At most {MAX_ROWS} records per batch.", 413)
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(FIELDS)
    for r in records:
        if not isinstance(r, dict):
            raise FeedError("Each record must be an object.")
        if not r.get("timestamp") or not r.get("user"):
            raise FeedError("Each record needs a timestamp and a user.")
        w.writerow([_cell(r.get(k)) for k in FIELDS])
    return out.getvalue().encode()


def _incident(conn, link: dict) -> tuple[str, dict]:
    st = conn.execute("SELECT * FROM feed_state WHERE link_id = ?", (link["id"],)).fetchone()
    if st:
        return st["incident_id"], dict(st)
    n = conn.execute("SELECT COUNT(*) AS n FROM incidents").fetchone()["n"]
    iid = f"INC-{n + 1:03d}"
    ts = now_iso()
    conn.execute("INSERT INTO incidents (id, title, description, category, severity, incident_date, affected, status, created_at, updated_at)"
                 " VALUES (?,?,?,?,?,?,?,'new',?,?)",
                 (iid, f"Live feed: {link['label']}"[:200], "Sign-in records received automatically from a customer feed. Synthetic or test data only.",
                  "account", "low", None, link["label"], ts, ts))
    audit.record(conn, iid, f"feed:{link['label']}", "incident_created", {"title": f"Live feed: {link['label']}", "category": "account", "severity": "low"})
    conn.execute("INSERT INTO feed_state (link_id, incident_id) VALUES (?,?)", (link["id"], iid))
    conn.commit()
    return iid, {"link_id": link["id"], "incident_id": iid, "batches": 0, "alerted": "[]"}


def ingest(conn, link: dict, records: list[dict]) -> dict:
    data = to_csv(records)
    iid, st = _incident(conn, link)
    if st["batches"] >= MAX_BATCHES:
        raise FeedError("This feed reached its batch limit. Ask the firm to start a new one.", 409)
    n = st["batches"] + 1
    res = intake.process_upload(conn, iid, f"feed-batch-{n:03d}.csv", data, actor=f"feed:{link['label']}")
    if res.get("outcome") != "accepted":
        # a byte-identical batch is a duplicate; anything else is refused by the normal intake checks
        return {"incident_id": iid, "outcome": res.get("outcome"), "rows": len(records), "new_alerts": 0}
    conn.execute("UPDATE feed_state SET batches = ? WHERE link_id = ?", (n, link["id"]))
    conn.commit()
    run_analysis(conn, iid, f"feed:{link['label']}")
    high = conn.execute("SELECT rule_id, title FROM findings WHERE incident_id = ? AND severity = 'high' ORDER BY id", (iid,)).fetchall()
    seen = set(json.loads(st["alerted"]))
    fresh = []
    for f in high:
        key = f"{f['rule_id']}|{f['title']}"
        if key not in seen:
            seen.add(key)
            fresh.append(f["title"])
    if fresh:
        customer_intake.auto_alert(conn, link["label"], iid,
                                   f"Automatic alert from feed '{link['label']}': {'; '.join(sorted(set(fresh)))}. "
                                   f"Rule-based detection on the records received so far; review incident {iid} before acting.")
        conn.execute("UPDATE feed_state SET alerted = ? WHERE link_id = ?", (json.dumps(sorted(seen)), link["id"]))
        conn.commit()
    return {"incident_id": iid, "outcome": "accepted", "batch": n, "rows": len(records), "new_alerts": len(fresh)}
