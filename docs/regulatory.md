# Regulatory filing (India): what it does, what it does not

VERITRACE prepares the paperwork a small organisation owes after a cyber incident. A person decides and files.

## The duties it models (checked 28 Nov 2026)

| Duty | Clock | Source |
|---|---|---|
| Report a listed cyber incident to CERT-In | 6 hours from noticing it | CERT-In Directions, 28 April 2022 (in effect 27 June 2022) |
| Tell the Data Protection Board of India of a personal data breach, with a detailed report | Intimation without delay, detailed report within 72 hours of becoming aware | DPDP Act 2023 s.8(6); DPDP Rules 2025 r.7 |
| Tell each affected Data Principal | Without delay | DPDP Rules 2025 r.7 |

The DPDP breach duty begins on **13 May 2027**. Before that date VERITRACE labels its DPDP clocks "readiness", not a current legal deadline. Where both regimes apply, the 6-hour CERT-In clock is the binding one.

Check these against the primary texts and a lawyer before relying on them: rule numbers, field lists and reporting channels can change. The CERT-In email address and the Board's channel are printed in the drafts with a "check before sending" note.

## How a case is classified

Deterministic rules over stored findings (`backend/app/regulatory/rules.py`). No language model.

- Successful but suspicious sign-ins (R-AUTH-001 to 004), medium or higher: CERT-In type "Unauthorised access of IT systems / data".
- Phishing email findings (R-EMAIL-001 to 003): "Identity theft, spoofing and phishing attacks".
- Script findings (R-FILE-001 to 005): "Malicious code attacks". A script that was only read as text is capped at "possible".
- Failed attempts only (R-AUTH-005, 006): not established; the organisation may still choose to report.
- "Likely" needs a high finding and the reasoning rating the malicious explanation (H-A) Supported or Strongly supported. If the reasoning rates it Rejected or Contradicted, nothing is proposed.
- DPDP needs two things: a sign of compromise (an access finding, or a process started from a mail client) and personal data on the affected system. The second is asked of the organisation. A phishing email alone is not a personal data breach.

## Honest limits

- It does not send anything. The person files and records the regulator's reference number.
- The "noticed at" time matters. The clock starts when the organisation noticed, which may be before the case was opened here. The default is the case creation time, and the person can set it earlier.
- Open fields (organisation name, contact, number of people affected, impact) are never invented. Submission is blocked until the person confirms they completed them.
- Not legal advice. Not tested with a regulator. Synthetic cases only.
- Other regimes (RBI, SEBI, IRDAI, sector rules, GDPR for EU customers) are not modelled.
