"""Model providers for the case agent, including free-tier ones, plus recorded-run replay.

Two wire formats are supported: Anthropic Messages, and the OpenAI-compatible chat format that most free tiers
(Groq, Cerebras, Google AI Studio, GitHub Models, OpenRouter) and local servers (Ollama, LM Studio) speak. The agent
loop always works in one internal format (Anthropic-style content blocks); this module converts at the edge.

Free-tier safety:
  * 429 and 5xx answers are retried with back-off (honouring Retry-After, capped);
  * VERITRACE_LLM_DAILY_BUDGET caps model requests per day per server process, so a demo cannot burn a free quota;
  * any failure makes the runner fall back to the rule planner, and the run says so;
  * a real model run can be recorded (VERITRACE_AGENT_RECORD=dir) and replayed later (VERITRACE_AGENT_REPLAY=dir) with
    no network. A replay is labelled as one, and the verifier still checks every claim and action live.

Settings (all optional):
  VERITRACE_AI=on                    turn model use on
  VERITRACE_LLM_PROVIDER             anthropic (default), groq, cerebras, gemini, github, openrouter, ollama, custom
  VERITRACE_LLM_API_KEY              or the provider's usual variable (GROQ_API_KEY, GEMINI_API_KEY, ...)
  VERITRACE_LLM_MODEL                overrides the preset model (presets can go out of date: check the provider's list)
  VERITRACE_LLM_BASE_URL             for custom, or to override a preset (https only, except localhost)
"""
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

PRESETS = {
    "anthropic": {"kind": "anthropic", "base": "https://api.anthropic.com/v1/messages", "key": "ANTHROPIC_API_KEY", "model": "claude-sonnet-4-5"},
    "groq": {"kind": "openai", "base": "https://api.groq.com/openai/v1", "key": "GROQ_API_KEY", "model": "openai/gpt-oss-120b"},
    "cerebras": {"kind": "openai", "base": "https://api.cerebras.ai/v1", "key": "CEREBRAS_API_KEY", "model": "gpt-oss-120b"},
    "gemini": {"kind": "openai", "base": "https://generativelanguage.googleapis.com/v1beta/openai", "key": "GEMINI_API_KEY", "model": "gemini-2.5-flash"},
    "github": {"kind": "openai", "base": "https://models.github.ai/inference", "key": "GITHUB_TOKEN", "model": "openai/gpt-4o-mini"},
    "openrouter": {"kind": "openai", "base": "https://openrouter.ai/api/v1", "key": "OPENROUTER_API_KEY", "model": "meta-llama/llama-3.3-70b-instruct:free"},
    "ollama": {"kind": "openai", "base": "http://localhost:11434/v1", "key": None, "model": "llama3.1"},
    "custom": {"kind": "openai", "base": "", "key": None, "model": ""},
}
MAX_RETRIES = 3
RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_WAIT = 20.0
_sleep = time.sleep
_used: dict[str, int] = {}


class LLMError(Exception):
    pass


class BudgetExceeded(LLMError):
    pass


# ------------------------------------------------------------------ configuration
def provider_name() -> str:
    p = os.environ.get("VERITRACE_LLM_PROVIDER", "anthropic").strip().lower()
    return p if p in PRESETS else "anthropic"


def config() -> dict:
    name = provider_name()
    p = PRESETS[name]
    key = os.environ.get("VERITRACE_LLM_API_KEY") or (os.environ.get(p["key"]) if p["key"] else None) or ""
    model = (os.environ.get("VERITRACE_LLM_MODEL") or os.environ.get("VERITRACE_AGENT_MODEL") or p["model"]).strip()
    base = (os.environ.get("VERITRACE_LLM_BASE_URL") or p["base"]).strip()
    return {"provider": name, "kind": p["kind"], "key": key, "model": model, "base": base,
            "needs_key": name not in ("ollama", "custom")}


def _base_ok(base: str) -> bool:
    u = urlsplit(base)
    return bool(u.netloc) and (u.scheme == "https" or (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")))


def available() -> bool:
    if os.environ.get("VERITRACE_AI", "").lower() != "on":
        return False
    c = config()
    return bool(c["model"]) and _base_ok(c["base"]) and (bool(c["key"]) or not c["needs_key"])


def model_name() -> str:
    return config()["model"]


def daily_budget() -> int:
    try:
        return max(0, int(os.environ.get("VERITRACE_LLM_DAILY_BUDGET", "0")))
    except ValueError:
        return 0


def _spend() -> None:
    cap, today = daily_budget(), date.today().isoformat()
    _used.setdefault(today, 0)
    if cap and _used[today] >= cap:
        raise BudgetExceeded(f"the daily model budget of {cap} request(s) is used up (VERITRACE_LLM_DAILY_BUDGET)")
    _used[today] += 1


def requests_today() -> int:
    return _used.get(date.today().isoformat(), 0)


# ------------------------------------------------------------------ HTTP with retry
def _post(url: str, headers: dict, body: dict, timeout: int = 60) -> dict:
    data = json.dumps(body).encode()
    last = "unknown error"
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=data, method="POST", headers={"content-type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 - scheme checked in _base_ok
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            last = f"HTTP {e.code}"
            if e.code in RETRY_STATUS and attempt < MAX_RETRIES:
                try:
                    wait = float(e.headers.get("Retry-After", "")) if e.headers else 2.0 ** attempt
                except (TypeError, ValueError):
                    wait = 2.0 ** attempt
                _sleep(min(max(wait, 0.0), MAX_WAIT))
                continue
            raise LLMError(f"the model service answered {last}") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = type(e).__name__
            if attempt < MAX_RETRIES:
                _sleep(min(2.0 ** attempt, MAX_WAIT))
                continue
            raise LLMError(f"the model service could not be reached ({last})") from None
    raise LLMError(f"the model service kept failing ({last})")


# ------------------------------------------------------------------ OpenAI-compatible conversion
def to_openai(system: str, messages: list[dict], tools: list[dict]) -> tuple[list[dict], list[dict]]:
    out = [{"role": "system", "content": system}]
    for m in messages:
        c = m["content"]
        if m["role"] == "assistant":
            text = "".join(b.get("text", "") for b in c if b.get("type") == "text") if isinstance(c, list) else str(c)
            calls = [{"id": b["id"], "type": "function", "function": {"name": b["name"], "arguments": json.dumps(b.get("input") or {})}}
                     for b in (c if isinstance(c, list) else []) if b.get("type") == "tool_use"]
            msg = {"role": "assistant", "content": text}
            if calls:
                msg["tool_calls"] = calls
            out.append(msg)
        elif isinstance(c, str):
            out.append({"role": "user", "content": c})
        else:
            for b in c:
                if b.get("type") == "tool_result":
                    out.append({"role": "tool", "tool_call_id": b["tool_use_id"], "content": str(b.get("content", ""))})
                elif b.get("type") == "text":
                    out.append({"role": "user", "content": b.get("text", "")})
    spec = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
            for t in tools]
    return out, spec


def from_openai(resp: dict) -> dict:
    try:
        msg = resp["choices"][0]["message"]
    except (KeyError, IndexError, TypeError):
        raise LLMError("the model service returned an unexpected answer") from None
    blocks: list[dict] = []
    if (msg.get("content") or "").strip():
        blocks.append({"type": "text", "text": msg["content"]})
    for i, tc in enumerate(msg.get("tool_calls") or []):
        fn = tc.get("function") or {}
        raw = fn.get("arguments") or "{}"
        try:
            args = json.loads(raw) if isinstance(raw, str) else dict(raw)
            if not isinstance(args, dict):
                raise ValueError
        except (ValueError, TypeError):
            args = {"_invalid_json": str(raw)[:200]}
        blocks.append({"type": "tool_use", "id": tc.get("id") or f"call_{i}", "name": fn.get("name", ""), "input": args})
    u = resp.get("usage") or {}
    return {"content": blocks, "usage": {"input_tokens": int(u.get("prompt_tokens", 0) or 0), "output_tokens": int(u.get("completion_tokens", 0) or 0)}}


# ------------------------------------------------------------------ the callable the agent loop uses
def make_call():
    """Return call(system, messages, tools) -> Anthropic-style response, for the configured provider."""
    c = config()
    if not _base_ok(c["base"]):
        raise LLMError("the model base URL must be https (or http on localhost)")

    def call(system: str, messages: list[dict], tools: list[dict]) -> dict:
        _spend()
        if c["kind"] == "anthropic":
            return _post(c["base"], {"x-api-key": c["key"], "anthropic-version": "2023-06-01"},
                         {"model": c["model"], "max_tokens": 1800, "system": system, "messages": messages, "tools": tools})
        msgs, spec = to_openai(system, messages, tools)
        hdr = {"authorization": f"Bearer {c['key']}"} if c["key"] else {}
        resp = _post(c["base"].rstrip("/") + "/chat/completions", hdr,
                     {"model": c["model"], "messages": msgs, "tools": spec, "tool_choice": "auto", "max_tokens": 1800, "temperature": 0.2})
        return from_openai(resp)
    return call


def complete(system: str, user: str, max_tokens: int = 500) -> str:
    """One plain text answer with no tools, for the small drafting helpers (intake triage, customer explanation,
    reviewer challenges). Uses the same provider, retry, daily budget and https rules as the case agent."""
    c = config()
    if not available():
        raise LLMError("no model is configured")
    if not _base_ok(c["base"]):
        raise LLMError("the model base URL must be https (or http on localhost)")
    _spend()
    if c["kind"] == "anthropic":
        resp = _post(c["base"], {"x-api-key": c["key"], "anthropic-version": "2023-06-01"},
                     {"model": c["model"], "max_tokens": max_tokens, "system": system,
                      "messages": [{"role": "user", "content": user}]})
        return "".join(b.get("text", "") for b in resp.get("content", []) if isinstance(b, dict) and b.get("type") == "text")
    hdr = {"authorization": f"Bearer {c['key']}"} if c["key"] else {}
    resp = _post(c["base"].rstrip("/") + "/chat/completions", hdr,
                 {"model": c["model"], "max_tokens": max_tokens, "temperature": 0.2,
                  "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
    try:
        return resp["choices"][0]["message"].get("content") or ""
    except (KeyError, IndexError, TypeError, AttributeError):
        raise LLMError("the model answered in an unexpected form") from None


# ------------------------------------------------------------------ record and replay
def fingerprint(conn, incident_id: str, service_type: str) -> str:
    hashes = sorted(r["sha256"] for r in conn.execute("SELECT sha256 FROM evidence WHERE incident_id = ?", (incident_id,)))
    return hashlib.sha256(json.dumps([service_type, hashes]).encode()).hexdigest()[:24]


def _dir(var: str) -> Path | None:
    v = os.environ.get(var, "").strip()
    return Path(v) if v else None


def cassette_count() -> int:
    d = _dir("VERITRACE_AGENT_REPLAY")
    return len(list(d.glob("*.json"))) if d and d.is_dir() else 0


def load_cassette(fp: str) -> dict | None:
    d = _dir("VERITRACE_AGENT_REPLAY")
    if not d:
        return None
    f = d / f"{fp}.json"
    try:
        data = json.loads(f.read_text())
        return data if isinstance(data.get("responses"), list) and data["responses"] else None
    except (OSError, ValueError, AttributeError):
        return None


class Replay:
    def __init__(self, cassette: dict):
        self.responses, self.i = list(cassette["responses"]), 0

    def __call__(self, system, messages, tools):
        if self.i >= len(self.responses):
            raise LLMError("the recorded run ended before the case was finished")
        r = self.responses[self.i]
        self.i += 1
        return r


class Recorder:
    def __init__(self, inner):
        self.inner, self.responses = inner, []

    def __call__(self, system, messages, tools):
        r = self.inner(system, messages, tools)
        self.responses.append(r)
        return r

    def save(self, fp: str, meta: dict) -> Path | None:
        d = _dir("VERITRACE_AGENT_RECORD")
        if not d or not self.responses:
            return None
        d.mkdir(parents=True, exist_ok=True)
        f = d / f"{fp}.json"
        f.write_text(json.dumps({"fingerprint": fp, "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **meta,
                                 "responses": self.responses}, indent=1))
        return f
