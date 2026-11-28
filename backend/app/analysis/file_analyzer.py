"""Static, text-only file checks. Uploaded content is read as text and never executed.

Built-in string rules always run. YARA rules run in addition when yara-python is installed;
if it is not, the result says so instead of silently skipping.
"""
import hashlib
import json
import re
from pathlib import Path

from .. import config

from .ioc import SYNTHETIC_MARKER

RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "veritrace.yar"

# (id, label, lowercase needle)
STRING_RULES = [
    ("encoded_powershell", "Encoded PowerShell command text", "powershell -enc"),
    ("encoded_powershell", "Encoded PowerShell command text", "-encodedcommand"),
    ("base64_decode", "Base64 decoding call", "frombase64string"),
    ("cmd_exec", "Command interpreter invocation", "cmd.exe /c"),
    ("download_exec", "Download-and-run pattern", "invoke-expression"),
    ("synthetic_marker", "Harmless synthetic test marker", SYNTHETIC_MARKER.decode().lower()),
]


# Static technique families for submitted script files. Text patterns only: nothing is run, so a match shows that the
# text contains the pattern, not that the script does harm. Administrators legitimately use several of these.
# family -> (label, severity, [lowercase needles], explanation)
TECHNIQUES = {
    "download": ("Downloads content from a remote address", "medium",
                 ["downloadstring", "downloadfile", "invoke-webrequest", "net.webclient", "certutil -urlcache", "bitsadmin /transfer",
                  "msxml2.xmlhttp", "urllib.request", "| sh", "| bash", "start-bitstransfer"],
                 "The text fetches content from a remote address."),
    "execute": ("Runs text or commands it builds at run time", "medium",
                ["invoke-expression", "iex ", "iex(", "eval(", "exec(", "wscript.shell", "shellexecute", "os.system", "subprocess",
                 "activexobject", "start-process"],
                "The text hands a string or command to an interpreter."),
    "persistence": ("Sets itself up to run again later", "medium",
                    ["schtasks /create", "currentversion\\run", "reg add", "\\startup\\", "new-scheduledtask", "sc create", "crontab", "register-scheduledtask"],
                    "The text creates a scheduled task, run key, service or startup entry."),
    "evasion": ("Weakens or hides from security controls", "high",
                ["set-mpreference", "disablerealtimemonitoring", "-executionpolicy bypass", "-ep bypass", "amsiutils", "wevtutil cl",
                 "vssadmin delete shadows", "bcdedit", "add-mppreference -exclusionpath"],
                "The text disables protection, clears logs or removes recovery points."),
    "credentials": ("Reaches for stored credentials", "high",
                    ["mimikatz", "sekurlsa", "lsass", "procdump", "ntds.dit", "reg save hklm\\sam"],
                    "The text refers to credential-dumping tools or stores."),
}
OBFUSCATION = [
    ("A long encoded (base64-like) block", re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
    ("Many character-code joins", re.compile(r"(?:\[char\]\s*\d+|chr\(\d+\)|fromcharcode)", re.I)),
    ("Heavy hex escaping", re.compile(r"(?:\\x[0-9a-f]{2}){12,}", re.I)),
]


def script_flags(filename: str, text: str) -> tuple[list[dict], list[str]]:
    """Static findings for a submitted script. Observation index 0 is the file's own hash observation."""
    low, flags, families = text.lower(), [], []
    for fam, (label, sev, needles, why) in TECHNIQUES.items():
        hits = sorted({n.strip() for n in needles if n in low})
        if hits:
            families.append(fam)
            flags.append({"rule_id": "R-FILE-004", "title": f"Script technique: {label}",
                          "description": f"{filename}: {why} Matched text: {', '.join(hits[:4])}. This is a static text match; the "
                                         "script was never run, and some administrators use these on purpose.",
                          "severity": sev, "obs": [0], "key": f"tech:{fam}"})
    for label, rx in OBFUSCATION:
        if rx.search(text if "base64" in label or "hex" in label else low):
            if "Many character" in label and len(rx.findall(low)) < 5:
                continue
            families.append("obfuscation")
            flags.append({"rule_id": "R-FILE-004", "title": f"Script technique: obfuscation ({label.lower()})",
                          "description": f"{filename} contains {label.lower()}. Obfuscation hides what a script does; it also appears in "
                                         "legitimate packed or generated scripts. Static match only.",
                          "severity": "medium", "obs": [0], "key": "tech:obfuscation:" + label[:12]})
            break
    if "download" in families and ("execute" in families or "obfuscation" in families):
        flags.append({"rule_id": "R-FILE-005", "title": "Download-and-run chain in one script",
                      "description": f"{filename} both fetches remote content and runs or hides what it builds. Together these are the usual "
                                     "shape of a loader script. Static text evidence only; no run was observed.",
                      "severity": "high", "obs": [0], "key": "chain:download-run"})
    return flags, sorted(set(families))


def yara_status() -> dict:
    try:
        import yara  # noqa: F401
    except ImportError:
        return {"available": False, "note": "yara-python is not installed; built-in string rules only"}
    if not RULES_PATH.exists():
        return {"available": False, "note": "rules file missing"}
    return {"available": True, "note": "yara-python with bundled rules"}


def run_yara(data: bytes) -> list[str]:
    if not yara_status()["available"]:
        return []
    import yara

    rules = yara.compile(filepath=str(RULES_PATH))
    return sorted({m.rule for m in rules.match(data=data)})


def detect_format(text: str) -> str:
    stripped = text.lstrip()
    if stripped[:1] in "{[":
        try:
            json.loads(text)
            return "json"
        except ValueError:
            pass
    head = text[:2000].lower()
    if ("from:" in head and ("subject:" in head or "to:" in head)) or "received:" in head:
        return "email"
    first = text.splitlines()[0] if text.strip() else ""
    if first.count(",") >= 2:
        return "csv"
    return "plain"


def analyze_file(filename: str, ext: str, data: bytes, text: str) -> dict:
    fmt = detect_format(text)
    flags: list[dict] = []
    lowered = text.lower()
    seen_ids = set()
    for rid, label, needle in STRING_RULES:
        if needle in lowered and rid not in seen_ids:
            seen_ids.add(rid)
            flags.append({
                "rule_id": "R-FILE-003",
                "title": f"Text pattern: {label}",
                "description": (f"The text of {filename} contains a pattern associated with '{label}'. "
                                "The content was read as text only and never executed."),
                "severity": "info" if rid == "synthetic_marker" else "medium",
                "obs": [], "key": rid,
            })

    yara_hits = run_yara(data)
    for rule in yara_hits:
        flags.append({
            "rule_id": "R-FILE-002",
            "title": f"YARA rule matched: {rule}",
            "description": f"Bundled YARA rule '{rule}' matched the stored bytes of {filename}.",
            "severity": "info" if rule == "veritrace_synthetic_marker" else "medium",
            "obs": [], "key": rule,
        })

    expected = {".eml": "email", ".json": "json", ".csv": "csv"}.get(ext)
    if expected and fmt != expected and not (ext == ".csv" and fmt == "plain" and "," not in text):
        flags.append({
            "rule_id": "R-FILE-001",
            "title": "File extension does not match detected format",
            "description": f"{filename} has extension '{ext}' but its content looks like '{fmt}'.",
            "severity": "low", "obs": [], "key": f"{ext}:{fmt}",
        })

    observations: list[dict] = []
    techniques: list[str] = []
    if ext in config.SCRIPT_EXTENSIONS:
        # The submitted file's own hash is an observation, so the indicator list can match it and a quarantine action
        # can name it. Flags that refer to the file use observation index 0.
        digest = hashlib.sha256(data).hexdigest()
        observations.append({"kind": "file_hash", "value": digest,
                             "detail": {"filename": filename, "role": "submitted file", "sha256": digest, "size_bytes": len(data)}})
        extra, techniques = script_flags(filename, text)
        for f in flags:
            f["obs"] = [0]
        flags.extend(extra)
    facts = {"format_detected": fmt, "lines": text.count("\n") + 1, "size_bytes": len(data),
             "yara": yara_status(), "yara_matches": yara_hits, "techniques": techniques}
    return {"facts": facts, "observations": observations, "flags": flags}
