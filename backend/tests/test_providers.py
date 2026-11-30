"""Free-tier model support: OpenAI-compatible conversion, retry, daily budget, fallback, record and replay."""
import json
import urllib.error

import pytest
from helpers import reason, sample_files

from app.agent import providers, runner
from app.db import session


class Resp:
    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self.data


class FakeHTTP:
    def __init__(self, *script):
        self.script, self.requests = list(script), []

    def __call__(self, req, timeout=None):
        self.requests.append({"url": req.full_url, "headers": {k.lower(): v for k, v in req.header_items()}, "body": json.loads(req.data)})
        if not self.script:
            raise AssertionError("unexpected extra request")
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return Resp(json.dumps(item).encode())


def oa(*calls, text="", usage=(50, 10)):
    return {"choices": [{"message": {"role": "assistant", "content": text, "tool_calls": [
        {"id": f"call_{i}", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}} for i, (n, a) in enumerate(calls)]}}],
        "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]}}


def http_error(code, retry_after=None):
    return urllib.error.HTTPError("https://x", code, "err", {"Retry-After": retry_after} if retry_after else {}, None)


@pytest.fixture()
def free(monkeypatch, tmp_path):
    for k in ("VERITRACE_LLM_PROVIDER", "VERITRACE_LLM_MODEL", "VERITRACE_LLM_BASE_URL", "VERITRACE_LLM_DAILY_BUDGET",
              "VERITRACE_AGENT_RECORD", "VERITRACE_AGENT_REPLAY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("VERITRACE_AI", "on")
    monkeypatch.setenv("VERITRACE_LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_SECRET_123")
    waits = []
    monkeypatch.setattr(providers, "_sleep", lambda s: waits.append(s))
    providers._used.clear()
    return waits


def _case(client, name="fake-invoice", category="phishing"):
    iid = client.post("/api/incidents", json={"title": "Case", "category": category, "severity": "high"}).json()["id"]
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files(name)])
    client.post(f"/api/incidents/{iid}/analyze")
    reason(client, iid)
    return iid


def _good_script(client, iid):
    f = next(x for x in client.get(f"/api/incidents/{iid}/findings").json() if x["rule_id"] == "R-IOC-001" and "acme-invoices.test" in x["title"])
    h = client.get(f"/api/incidents/{iid}/reasoning").json()["payload"]["hypotheses"][0]
    return [oa(("get_case_overview", {}), ("list_findings", {})),
            oa(("propose_action", {"template": "block_domain", "target": "acme-invoices.test", "rationale": "Listed indicator.", "cites": [f["id"]]})),
            oa(("finish_case", {"headline": "One listed domain is linked to this email.",
                                "claims": [{"text": f"The rule engine rates '{h['title']}' as {h['status']}.", "cites": [h["id"]],
                                            "hypothesis_id": h["id"], "label": h["status"]}]}))]


# ------------------------------------------------------------------ availability
def test_availability_rules(monkeypatch, free):
    assert providers.available() and providers.model_name() == "openai/gpt-oss-120b"
    monkeypatch.delenv("GROQ_API_KEY")
    assert not providers.available()
    monkeypatch.setenv("VERITRACE_LLM_PROVIDER", "ollama")                 # local, free, no key
    assert providers.available() and providers.config()["base"].startswith("http://localhost")
    monkeypatch.setenv("VERITRACE_LLM_PROVIDER", "custom")
    monkeypatch.setenv("VERITRACE_LLM_BASE_URL", "http://evil.example/v1")  # plain http to a remote host is refused
    monkeypatch.setenv("VERITRACE_LLM_MODEL", "m")
    assert not providers.available()
    monkeypatch.setenv("VERITRACE_LLM_BASE_URL", "https://api.example.test/v1")
    assert providers.available()                                            # a custom https gateway may not need a key
    monkeypatch.setenv("VERITRACE_AI", "off")
    assert not providers.available()


# ------------------------------------------------------------------ conversion
def test_conversion_to_and_from_openai_format():
    from app.agent.toolbox import TOOL_SPECS
    msgs = [{"role": "user", "content": "go"},
            {"role": "assistant", "content": [{"type": "text", "text": "ok"}, {"type": "tool_use", "id": "c1", "name": "list_findings", "input": {"min_severity": "low"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "c1", "content": "{\"ok\": true}"}]}]
    out, spec = providers.to_openai("SYS", msgs, TOOL_SPECS)
    assert out[0] == {"role": "system", "content": "SYS"} and out[1]["role"] == "user"
    assert out[2]["tool_calls"][0]["function"]["arguments"] == '{"min_severity": "low"}'
    assert out[3] == {"role": "tool", "tool_call_id": "c1", "content": "{\"ok\": true}"}
    assert spec[0]["type"] == "function" and spec[0]["function"]["parameters"]["type"] == "object"
    back = providers.from_openai({"choices": [{"message": {"content": "hi", "tool_calls": [
        {"id": "a", "function": {"name": "x", "arguments": "{not json"}}, {"function": {"name": "y", "arguments": "{\"k\": 1}"}}]}}],
        "usage": {"prompt_tokens": 7, "completion_tokens": 3}})
    assert back["usage"] == {"input_tokens": 7, "output_tokens": 3}
    assert back["content"][0] == {"type": "text", "text": "hi"}
    assert back["content"][1]["input"] == {"_invalid_json": "{not json"}      # a malformed call is passed on and then refused by the tool
    assert back["content"][2]["id"] == "call_1" and back["content"][2]["input"] == {"k": 1}
    with pytest.raises(providers.LLMError):
        providers.from_openai({"nope": 1})


# ------------------------------------------------------------------ retry
def test_retry_honours_retry_after_then_succeeds(monkeypatch, free):
    http = FakeHTTP(http_error(429, "3"), http_error(503), oa())
    monkeypatch.setattr(providers.urllib.request, "urlopen", http)
    r = providers.make_call()("s", [{"role": "user", "content": "x"}], [])
    assert r["content"] == [] and len(http.requests) == 3 and free == [3.0, 2.0]


def test_gives_up_after_bounded_retries_and_does_not_retry_client_errors(monkeypatch, free):
    http = FakeHTTP(*[http_error(500)] * 4)
    monkeypatch.setattr(providers.urllib.request, "urlopen", http)
    with pytest.raises(providers.LLMError, match="HTTP 500"):
        providers.make_call()("s", [], [])
    assert len(http.requests) == 4
    http = FakeHTTP(http_error(401))
    monkeypatch.setattr(providers.urllib.request, "urlopen", http)
    with pytest.raises(providers.LLMError, match="HTTP 401"):
        providers.make_call()("s", [], [])
    assert len(http.requests) == 1


# ------------------------------------------------------------------ end to end on a free provider
def test_full_run_on_a_free_provider(client, monkeypatch, free):
    iid = _case(client)
    http = FakeHTTP(*_good_script(client, iid))
    monkeypatch.setattr(providers.urllib.request, "urlopen", http)
    with session() as conn:
        run = runner.run(conn, iid)
    assert run["mode"] == "llm" and run["model"] == "openai/gpt-oss-120b" and run["status"] == "completed"
    assert run["stats"]["claims_verified"] == 1 and run["stats"]["proposals_accepted"] == 1
    assert run["stats"]["input_tokens"] == 150 and run["stats"]["model_calls"] == 3
    first = http.requests[0]
    assert first["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert first["headers"]["authorization"] == "Bearer gsk_test_SECRET_123"
    assert first["body"]["tools"] and first["body"]["messages"][0]["role"] == "system"
    assert "gsk_test_SECRET_123" not in json.dumps(run) and providers.requests_today() == 3
    assert client.get("/api/agent/status").json()["provider"] == "groq"


def test_http_failure_falls_back_to_rules_and_hides_nothing(client, monkeypatch, free):
    iid = _case(client)
    monkeypatch.setattr(providers.urllib.request, "urlopen", FakeHTTP(*[http_error(500)] * 4))
    with session() as conn:
        run = runner.run(conn, iid)
    assert run["mode"] == "rules (fallback)" and run["status"] == "degraded" and "HTTP 500" in run["note"]
    assert run["stats"]["proposals_accepted"] > 0 and "gsk_test_SECRET_123" not in json.dumps(run)


def test_daily_budget_protects_the_free_quota(client, monkeypatch, free):
    monkeypatch.setenv("VERITRACE_LLM_DAILY_BUDGET", "2")
    iid = _case(client)
    monkeypatch.setattr(providers.urllib.request, "urlopen", FakeHTTP(*[oa(("get_case_overview", {}))] * 5))
    with session() as conn:
        run = runner.run(conn, iid)
    assert run["mode"] == "rules (fallback)" and "daily model budget of 2" in run["note"]
    assert providers.requests_today() == 2
    st = client.get("/api/agent/status").json()
    assert st["daily_budget"] == 2 and st["requests_today"] == 2


# ------------------------------------------------------------------ record and replay
def test_record_then_replay_without_a_network(client, monkeypatch, free, tmp_path):
    rec = tmp_path / "cassettes"
    monkeypatch.setenv("VERITRACE_AGENT_RECORD", str(rec))
    a = _case(client)
    monkeypatch.setattr(providers.urllib.request, "urlopen", FakeHTTP(*_good_script(client, a)))
    with session() as conn:
        live = runner.run(conn, a)
    assert live["mode"] == "llm" and len(list(rec.glob("*.json"))) == 1

    # Later: no key, no network. Same evidence in a new case. The recording is replayed and re-verified live.
    monkeypatch.delenv("VERITRACE_AGENT_RECORD")
    monkeypatch.delenv("VERITRACE_AI")
    monkeypatch.setenv("VERITRACE_AGENT_REPLAY", str(rec))

    def no_network(*a, **k):
        raise AssertionError("replay must not touch the network")
    monkeypatch.setattr(providers.urllib.request, "urlopen", no_network)
    b = _case(client)
    with session() as conn:
        rep = runner.run(conn, b)
    assert rep["mode"] == "llm (replay)" and "recorded" in rep["model"] and rep["status"] == "completed"
    assert rep["stats"]["claims_verified"] == 1 and rep["stats"]["proposals_accepted"] == 1
    assert [s["tool"] for s in rep["steps"] if s["kind"] == "tool"] == [s["tool"] for s in live["steps"] if s["kind"] == "tool"]
    assert client.get("/api/agent/status").json()["replay_recordings"] == 1
    # Different evidence has no recording, so it uses the rule planner instead of replaying the wrong run.
    c = _case(client, "benign-newsletter")
    with session() as conn:
        assert runner.run(conn, c)["mode"] == "rules"


def test_replay_is_still_verified_against_the_new_records(client, monkeypatch, free, tmp_path):
    """A tampered recording cannot smuggle in an action: the verifier checks it against the live records."""
    iid = _case(client)
    script = _good_script(client, iid)
    script[1] = oa(("propose_action", {"template": "block_domain", "target": "not-in-evidence.test", "rationale": "x", "cites": ["FD-007"]}))
    fp = None
    with session() as conn:
        fp = providers.fingerprint(conn, iid, "phishing")
    d = tmp_path / "tampered"
    d.mkdir()
    (d / f"{fp}.json").write_text(json.dumps({"model": "m", "recorded_at": "2026-01-01T00:00:00Z", "responses": [
        providers.from_openai(r) for r in script]}))
    monkeypatch.setenv("VERITRACE_AGENT_REPLAY", str(d))
    with session() as conn:
        run = runner.run(conn, iid)
    assert run["mode"] == "llm (replay)" and run["stats"]["proposals_rejected"] == 1 and run["stats"]["proposals_accepted"] == 0


def test_real_http_round_trip_against_a_local_openai_compatible_server(client, monkeypatch, tmp_path):
    """No monkeypatching of urllib: a real socket, real headers, a real 429 with Retry-After, then a full verified run."""
    import http.server
    import threading
    for k in ("VERITRACE_LLM_PROVIDER", "VERITRACE_LLM_MODEL", "VERITRACE_LLM_DAILY_BUDGET", "VERITRACE_AGENT_RECORD",
              "VERITRACE_AGENT_REPLAY", "ANTHROPIC_API_KEY", "GROQ_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    iid = _case(client)
    script, seen = _good_script(client, iid), []
    script.insert(1, "429")

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers.get("Authorization"), body["model"], bool(body["tools"])))
            item = script.pop(0)
            if item == "429":
                self.send_response(429); self.send_header("Retry-After", "0"); self.end_headers(); return
            data = json.dumps(item).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("VERITRACE_AI", "on")
    monkeypatch.setenv("VERITRACE_LLM_PROVIDER", "custom")
    monkeypatch.setenv("VERITRACE_LLM_BASE_URL", f"http://127.0.0.1:{srv.server_port}/v1")
    monkeypatch.setenv("VERITRACE_LLM_API_KEY", "sk_local_SECRET")
    monkeypatch.setenv("VERITRACE_LLM_MODEL", "local-model")
    providers._used.clear()
    try:
        with session() as conn:
            run = runner.run(conn, iid)
    finally:
        srv.shutdown()
    assert run["mode"] == "llm" and run["status"] == "completed" and run["stats"]["proposals_accepted"] == 1
    assert seen[0] == ("/v1/chat/completions", "Bearer sk_local_SECRET", "local-model", True) and len(seen) == 4   # one retry after the 429
    assert "sk_local_SECRET" not in json.dumps(run)
