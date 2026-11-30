"""One small door to a language model for the drafting helpers. It reuses the case agent's provider layer
(agent/providers.py), so there is a single place that decides which model, which key and how many requests a day.

Settings are the case agent's: VERITRACE_AI=on, VERITRACE_LLM_PROVIDER, VERITRACE_LLM_API_KEY (or the provider's own
variable), VERITRACE_LLM_MODEL, VERITRACE_LLM_DAILY_BUDGET. With nothing set no call is made and every helper uses its
rule-based fallback. Callers must treat the answer as untrusted text: check it (guard.py), label it, fall back on failure.
"""
from .agent import providers
from .agent.providers import LLMError  # noqa: F401  (re-exported for callers)


def available() -> bool:
    return providers.available()


def provider() -> str:
    return providers.provider_name()


def model_name() -> str:
    return providers.model_name()


def complete(system: str, user: str, max_tokens: int = 500, timeout: int = 25) -> str:
    """Return the model's text. Raises LLMError on any problem."""
    return providers.complete(system, user, max_tokens)
