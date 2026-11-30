"""Simulation Lab scenarios. Everything here is fictional.

Domains use the reserved .test suffix and addresses use documentation ranges. The only "malware" is the harmless
VERITRACE marker string. Every email carries an X-VERITRACE-SIMULATION header so it can never be mistaken for a
real message. Scenarios do not call any outside service.
"""
import json
from email.message import EmailMessage

MARKER = b"VERITRACE-SYNTHETIC-MARKER-NOT-MALWARE"
CSV_HEAD = "timestamp,src_ip,dst_ip,dst_port,protocol,dns_query,outcome,device,user"


def _eml(frm, to, subject, body, date="Sun, 22 Nov 2026 09:03:00 +0000", auth="spf=fail; dkim=fail; dmarc=fail",
         reply_to=None, attach=None, mid="sim"):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Date"] = frm, to, subject, date
    m["Message-ID"] = f"<{mid}.simulation@example.test>"
    m["X-VERITRACE-SIMULATION"] = "synthetic scenario data, not a real message"
    if auth:
        m["Authentication-Results"] = f"mx.example.test; {auth}"
    if reply_to:
        m["Reply-To"] = reply_to
    m.set_content(body)
    if attach:
        m.add_attachment(MARKER, maintype="application", subtype="octet-stream", filename=attach)
    return m.as_bytes()


def _csv(*rows) -> bytes:
    return ("\n".join([CSV_HEAD, *rows]) + "\n").encode()


def s1() -> dict:
    ev = [{"timestamp": "2026-11-22T09:05:00Z", "device_id": "device-001", "user": "user-001", "event": "file_download",
           "process": "outlook.exe", "parent": "explorer.exe"},
          {"timestamp": "2026-11-22T09:07:00Z", "device_id": "device-001", "user": "user-001", "event": "process_start",
           "process": "invoice_viewer.exe", "parent": "outlook.exe"}]
    rows = ["2026-11-22T09:01:10Z,10.0.0.5,198.18.0.20,443,tcp,,allowed,device-001,user-001",
            "2026-11-22T09:06:30Z,10.0.0.5,10.0.0.2,53,udp,acme-invoices.test,allowed,device-001,user-001"]
    rows += [f"2026-11-22T09:08:{s:02d}Z,10.0.0.5,203.0.113.9,443,tcp,,allowed,device-001,user-001" for s in (0, 20, 40)]
    return {"invoice_alert.eml": _eml("Accounts Billing <billing@acme-invoices.test>", "user-001@example.test",
                                      "Invoice 4471 overdue - action required",
                                      "Invoice 4471 is overdue. Review and pay here:\nhttp://acme-invoices.test/invoice/verify?id=4471\n",
                                      reply_to="collections@payroll-update.test", attach="Invoice_4471.pdf.exe", mid="s1"),
            "network_events.csv": _csv(*rows), "endpoint_events.json": json.dumps(ev, indent=2).encode()}


def s2() -> dict:
    return {"support_notice.eml": _eml("PayPal Support <support@paypa1-secure.test>", "user-010@example.test",
                                        "Your account has been limited",
                                        "We noticed unusual activity. Confirm your identity:\nhttp://paypa1-secure.test/confirm/login\n",
                                        auth="spf=fail; dkim=none; dmarc=fail", mid="s2")}


def s3() -> dict:
    rows = ["2026-11-22T10:14:00Z,10.0.0.11,10.0.0.2,53,udp,bit.ly,allowed,device-011,user-011",
            "2026-11-22T10:14:02Z,10.0.0.11,198.18.0.44,443,tcp,,allowed,device-011,user-011",
            "2026-11-22T10:14:04Z,10.0.0.11,203.0.113.9,443,tcp,,allowed,device-011,user-011"]
    return {"parcel_notice.eml": _eml("Parcel Service <noreply@parcel-track.test>", "user-011@example.test",
                                       "Your parcel is waiting",
                                       "Track it here: http://bit.ly/3xK9fQ\n(The link forwards to the tracking page.)\n",
                                       date="Sun, 22 Nov 2026 10:12:00 +0000", auth="spf=softfail; dkim=none", mid="s3"),
            "network_events.csv": _csv(*rows)}


def s4() -> dict:
    return {"mailbox_warning.eml": _eml("IT Helpdesk <helpdesk@it-support-desk.test>", "user-012@example.test",
                                         "Mailbox full: verify your password",
                                         "Your mailbox is full. Sign in to keep your account:\n"
                                         "http://login.account-verify.top/signin.php?session=1\n",
                                         date="Sun, 22 Nov 2026 11:00:00 +0000", auth="spf=fail; dkim=fail; dmarc=fail", mid="s4")}


def s5() -> dict:
    ev = [{"timestamp": "2026-11-22T12:05:00Z", "device_id": "device-013", "user": "user-013", "event": "file_download",
           "process": "outlook.exe", "parent": "explorer.exe"},
          {"timestamp": "2026-11-22T12:06:00Z", "device_id": "device-013", "user": "user-013", "event": "process_start",
           "process": "shipping_label.exe", "parent": "outlook.exe"}]
    return {"shipping_label.eml": _eml("Logistics Desk <dispatch@acme-invoices.test>", "user-013@example.test",
                                        "Shipping label attached", "Please print the attached label.\n",
                                        date="Sun, 22 Nov 2026 12:02:00 +0000", attach="Shipping_Label.pdf.exe", mid="s5"),
            "endpoint_events.json": json.dumps(ev, indent=2).encode()}


def s6() -> dict:
    rows = []
    for dev, usr, ip, t in (("device-014", "user-014", "10.0.0.14", "13:08"), ("device-015", "user-015", "10.0.0.15", "13:21")):
        rows.append(f"2026-11-22T{t}:00Z,{ip},203.0.113.9,443,tcp,,allowed,{dev},{usr}")
        rows.append(f"2026-11-22T{t[:3]}{int(t[3:]) + 1:02d}:00Z,{ip},10.0.0.2,53,udp,acme-invoices.test,allowed,{dev},{usr}")
    return {"invoice_a.eml": _eml("Accounts Billing <billing@acme-invoices.test>", "user-014@example.test", "Invoice 6001 overdue",
                                   "Pay here: http://acme-invoices.test/invoice/verify?id=6001\n",
                                   reply_to="collections@payroll-update.test", date="Sun, 22 Nov 2026 13:00:00 +0000", mid="s6a"),
            "invoice_b.eml": _eml("Payroll Team <hr@payroll-update.test>", "user-015@example.test", "Payroll details update",
                                   "Confirm your bank details: http://payroll-update.test/confirm\n",
                                   date="Sun, 22 Nov 2026 13:15:00 +0000", mid="s6b"),
            "network_events.csv": _csv(*rows)}


SCENARIOS = [
    {"id": "SIM-1", "name": "Phishing campaign", "difficulty": "Easy", "build": s1, "fault": None,
     "request": "[Simulation] An employee received an overdue-invoice email and opened the attachment.",
     "shows": ["Listed indicators and a disguised attachment", "Credential and execution gaps stay open", "Approval, sandbox execution and verification"],
     "expect": "Critical risk score, confidence limited by missing sign-in records, service ends with unresolved risks."},
    {"id": "SIM-2", "name": "Brand impersonation", "difficulty": "Medium", "build": s2, "fault": None,
     "request": "[Simulation] Staff received a message claiming to be from a payment provider.",
     "shows": ["Look-alike domain check (text comparison only)", "Verdict stays 'Suspicious' without a reputation lookup"],
     "expect": "Medium risk, brand match reported as unconfirmed, no claim of malware."},
    {"id": "SIM-3", "name": "Suspicious redirect chain", "difficulty": "Medium", "build": s3, "fault": None,
     "request": "[Simulation] A parcel notice uses a shortened link. Where does it lead?",
     "shows": ["Shortener flagged", "Chain reconstructed from logs only; the link is never followed", "Listed destination reached after the shortener"],
     "expect": "The redirect is NOT followed; the page lists redirect following as unavailable."},
    {"id": "SIM-4", "name": "Fake login page", "difficulty": "Medium", "build": s4, "fault": None,
     "request": "[Simulation] An email asks staff to sign in to keep their mailbox. Did anyone enter a password?",
     "shows": ["Credential-lure URL signals", "Missing sign-in records listed as a blocking gap"],
     "expect": "Suspicious; whether credentials were entered is reported as unknown, not guessed."},
    {"id": "SIM-5", "name": "Malware indicator", "difficulty": "Hard", "build": s5, "fault": None,
     "request": "[Simulation] A user ran an attached shipping label file. Did it execute?",
     "shows": ["Double-extension attachment, listed file hash", "Endpoint process started by the mail client"],
     "expect": "High-risk; execution evidence is cited, but payload behaviour is not claimed."},
    {"id": "SIM-6", "name": "Multi-indicator campaign", "difficulty": "Hard", "build": s6, "fault": None,
     "request": "[Simulation] Two employees received related emails. Are they one campaign?",
     "shows": ["Shared domain and destination across two emails and two devices", "Correlation links with evidence references"],
     "expect": "Correlations connect both emails; each link cites the evidence it comes from."},
]


def get(sid: str) -> dict | None:
    return next((s for s in SCENARIOS if s["id"] == sid), None)
