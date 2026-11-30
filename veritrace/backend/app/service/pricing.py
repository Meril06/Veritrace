"""Illustrative fixed-price quote. These numbers are a price list the firm would set, not measured costs or market data."""

PRICE_LIST = {
    "phishing": {"base": 49, "includes_items": 3, "per_extra_item": 8, "turnaround": "same working day"},
    "file_triage": {"base": 69, "includes_items": 3, "per_extra_item": 10, "turnaround": "same working day"},
    "signin": {"base": 59, "includes_items": 3, "per_extra_item": 8, "turnaround": "same working day"},
}
CURRENCY = "USD"
NOTE = "Illustrative price list for the demo. It is an assumption, not a measured cost or a market price."


def quote(service_type: str, item_count: int = 1) -> dict | None:
    p = PRICE_LIST.get({"script": "file_triage"}.get(service_type, service_type))
    if not p:
        return None
    extra = max(0, item_count - p["includes_items"])
    return {"service_type": {"script": "file_triage"}.get(service_type, service_type), "currency": CURRENCY, "price": p["base"] + extra * p["per_extra_item"],
            "includes": f"up to {p['includes_items']} evidence items, one report, approval-gated fixes",
            "extra_items": extra, "turnaround": p["turnaround"], "note": NOTE}
