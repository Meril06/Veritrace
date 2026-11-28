"""Hypothesis Arena for suspicious-file triage (incident category 'malware').

Same fixed scoring rule as the phishing arena (see hypotheses.py): strong 3, moderate 2, weak 1, qualitative labels, no
probabilities, nothing ever "Confirmed". The five explanations keep the same IDs, so the risk score, quality gate,
policy gate and report work unchanged. The evidence is static: the file was read as text and never run.

    H-A  the file is malicious
    H-B  the file is legitimate
    H-C  the matched techniques are ordinary administration
    H-D  the file is a loader that fetches and runs more code
    H-E  the evidence is not enough to classify
"""
from .context import Ctx
from .hypotheses import W, _item, _status

HARD = ("evasion", "credentials")          # techniques with little everyday use
COMMON = ("download", "execute", "persistence")


def _labels() -> dict[str, str]:
    from ..analysis.file_analyzer import TECHNIQUES
    return {f"Script technique: {label}": fam for fam, (label, *_rest) in TECHNIQUES.items()}


def families(ctx: Ctx) -> dict[str, list[dict]]:
    """Technique findings grouped by family. The family is read from the finding's own stored title."""
    names, out = _labels(), {}
    for f in ctx.find("R-FILE-004"):
        fam = names.get(f["title"]) or ("obfuscation" if f["title"].startswith("Script technique: obfuscation") else None)
        if fam:
            out.setdefault(fam, []).append(f)
    return out


def build(ctx: Ctx, contradictions: list[dict], debt: list[dict]) -> list[dict]:
    ids = lambda items: [i["id"] for i in items]  # noqa: E731
    ev_ids = ctx.evidence_ids()
    ev_of = lambda fs: {e for f in fs for e in f["evidence_ids"]}  # noqa: E731
    fam = families(ctx)
    chain = ctx.find("R-FILE-005")
    listed = ctx.find("R-IOC-001")
    strings = ctx.find("R-FILE-002", "R-FILE-003", min_severity="medium")
    hard = [f for k in HARD for f in fam.get(k, [])]
    obf = fam.get("obfuscation", [])
    common = [k for k in COMMON if k in fam]
    anything = bool(chain or listed or strings or fam)
    heavy = bool(chain or listed or hard)

    # ---------------- H-A: malicious ----------------
    a_sup, a_con = [], []
    if chain:
        a_sup.append(_item("One script both fetches remote content and runs or hides what it builds.", W["strong"], "observed", ev_of(chain), ids(chain)))
    for k in HARD:
        if k in fam:
            a_sup.append(_item(f"The text matches a technique that is rarely used for everyday work: {fam[k][0]['title'].split(': ', 1)[-1].lower()}.",
                               W["strong"], "observed", ev_of(fam[k]), ids(fam[k])))
    if listed:
        a_sup.append(_item("The file's hash, or an address or domain inside it, is on the local synthetic indicator list.",
                           W["strong"], "observed", ev_of(listed), ids(listed)))
    for k in COMMON:
        if k in fam:
            a_sup.append(_item(f"The text matches a technique malware and administrators both use: {fam[k][0]['title'].split(': ', 1)[-1].lower()}.",
                               W["moderate"], "observed", ev_of(fam[k]), ids(fam[k])))
    if obf:
        a_sup.append(_item("The text is obfuscated, which hides what it does.", W["moderate"], "observed", ev_of(obf), ids(obf)))
    if strings:
        a_sup.append(_item("A known suspicious text pattern or rule match was found.", W["moderate"], "observed", ev_of(strings), ids(strings)))
    if len(common) == 1 and not (obf or heavy or strings):
        a_con.append(_item("Only one technique that administrators commonly use is present, with nothing else suspicious.", W["moderate"],
                           "observed", ev_of(fam[common[0]]), ids(fam[common[0]])))
    a_status = _status(a_sup, a_con)
    a_missing = [g["gap"] for g in debt if "H-A" in g["affects"] and g["impact"] in ("High", "Critical")]

    # ---------------- H-B: legitimate ----------------
    b_sup, b_con = [], []
    if not anything:
        b_sup.append(_item("No technique, rule or indicator-list match was found in the text. This is the absence of a signal from a "
                           "static read, not proof the file is safe.", W["moderate"], "observed", ev_ids))
    if heavy:
        b_con.append(_item("Strong suspicious signals are present.", W["strong"], "observed", ev_of(chain + listed + hard), ids(chain + listed + hard)))
    elif anything:
        b_con.append(_item("At least one suspicious technique is present.", W["weak"], "observed", ev_of([f for v in fam.values() for f in v]),
                           ids([f for v in fam.values() for f in v])))
    b_status = _status(b_sup, b_con)

    # ---------------- H-C: ordinary administration ----------------
    c_sup, c_con = [], []
    if common and not (heavy or obf):
        c_sup.append(_item("Only techniques that administrators commonly use appear, with no evasion, credential access, obfuscation "
                           "or listed indicator.", W["moderate"], "observed", ev_of([f for k in common for f in fam[k]]),
                           ids([f for k in common for f in fam[k]])))
    if chain or listed or hard or obf:
        c_con.append(_item("The text goes beyond ordinary administration (chain, evasion, credential access, obfuscation or a listed "
                           "indicator).", W["strong"], "observed", ev_of(chain + listed + hard + obf), ids(chain + listed + hard + obf)))
    c_status = _status(c_sup, c_con)

    # ---------------- H-D: loader ----------------
    d_sup, d_con = [], []
    if chain:
        d_sup.append(_item("The script fetches remote content and runs or hides it.", W["strong"], "observed", ev_of(chain), ids(chain)))
    elif "download" in fam:
        d_sup.append(_item("The script fetches remote content.", W["moderate"], "observed", ev_of(fam["download"]), ids(fam["download"])))
    if "download" in fam and listed:
        d_sup.append(_item("What it fetches or contacts is on the local synthetic indicator list.", W["strong"], "observed", ev_of(listed), ids(listed)))
    if not fam.get("download"):
        d_con.append(_item("The text contains no download technique.", W["moderate"], "observed", ev_ids))
    d_status = _status(d_sup, d_con)
    d_missing = ["What the downloaded content is, and whether it was fetched, is not in the records"] if d_sup else []

    # ---------------- H-E: not enough ----------------
    e_sup, e_con = [], []
    leading = [x for x in (a_status, b_status, c_status) if x in ("Supported", "Strongly supported")]
    if len(ctx.evidence) == 1:
        e_sup.append(_item("Only the file itself was provided: nothing shows how it arrived, whether it ran, or what it did.",
                           W["moderate"], "observed", ev_ids))
    if not leading:
        e_sup.append(_item("None of the malicious, legitimate or administrative explanations is supported.", W["strong"], "observed", ev_ids))
    if a_status == "Strongly supported" or (leading and len(ctx.evidence) >= 2):
        e_con.append(_item("An explanation is supported by records from more than one source.", W["strong"], "observed", ev_ids))
    e_status = _status(e_sup, e_con)

    def note(status, missing, subject):
        if subject == "H-E" and status in ("Supported", "Strongly supported"):
            return "More evidence is needed before this file can be classified."
        if status in ("Supported", "Strongly supported") and missing:
            return f"{status}, not confirmed: {missing[0].lower()}."
        if status in ("Supported", "Strongly supported"):
            return f"{status}. This is a static read of text; the file was never run, so support is not proof."
        if status == "Unresolved":
            return "Evidence does not settle this either way."
        if status == "Contradicted":
            return "Contradicting evidence outweighs support."
        return f"No support found for this explanation ({subject})."

    hyps = [
        {"id": "H-A", "title": "The file is malicious",
         "statement": "The text of the file contains techniques and indicators that fit malware.",
         "support": a_sup, "contradict": a_con, "missing": a_missing, "status": a_status},
        {"id": "H-B", "title": "The file is legitimate",
         "statement": "Nothing in the text points to harm and a legitimate purpose fits.",
         "support": b_sup, "contradict": b_con, "missing": [], "status": b_status},
        {"id": "H-C", "title": "The matched techniques are ordinary administration",
         "statement": "The patterns found are ones administrators and installers commonly use.",
         "support": c_sup, "contradict": c_con, "missing": [], "status": c_status},
        {"id": "H-D", "title": "The file is a loader that fetches and runs more code",
         "statement": "The script's job is to bring in and start something else.",
         "support": d_sup, "contradict": d_con, "missing": d_missing, "status": d_status},
        {"id": "H-E", "title": "The evidence is not enough to classify the file",
         "statement": "The available records do not settle what the file is.",
         "support": e_sup, "contradict": e_con, "missing": [], "status": e_status},
    ]
    for h in hyps:
        h["support_score"] = sum(i["weight"] for i in h["support"])
        h["contradict_score"] = sum(i["weight"] for i in h["contradict"])
        h["status_note"] = note(h["status"], h["missing"], h["id"])
    return hyps
