"""
shared/llm.py
LLM factory using OpenRouter via langchain-openai compatible endpoint.
Change the model string in .env — no code changes needed.
Temperature=0 for both roles ensures reproducible results across users.
"""
import httpx
from langchain_openai import ChatOpenAI
from shared.config import get_settings


OPENROUTER_BASE = "https://openrouter.ai/api/v1"
_HTTP_CLIENT = httpx.Client(timeout=httpx.Timeout(connect=10.0, read=90.0, write=10.0, pool=5.0))
_ASYNC_HTTP_CLIENT = httpx.AsyncClient(timeout=httpx.Timeout(connect=10.0, read=90.0, write=10.0, pool=5.0))

# Registry populated at runtime: model_string -> version/metadata from OpenRouter headers
_model_version_log: dict[str, str] = {}


def get_model_versions() -> dict[str, str]:
    """Return logged model version metadata for report embedding."""
    return dict(_model_version_log)


class _VersionLoggingClient(httpx.Client):
    """Wraps httpx.Client to capture x-model-id / openrouter-model headers."""
    def send(self, request, **kwargs):
        response = super().send(request, **kwargs)
        model_id = (
            response.headers.get("x-model-id") or
            response.headers.get("openrouter-model") or
            response.headers.get("x-openrouter-model", "")
        )
        if model_id:
            requested = request.headers.get("x-model-requested", model_id)
            _model_version_log[requested] = model_id
        return response


_HTTP_CLIENT = _VersionLoggingClient(
    timeout=httpx.Timeout(connect=10.0, read=90.0, write=10.0, pool=5.0)
)
_ASYNC_HTTP_CLIENT = httpx.AsyncClient(
    timeout=httpx.Timeout(connect=10.0, read=90.0, write=10.0, pool=5.0)
)


def get_llm(role: str = "offensive", tools: list = None,
            model: str | None = None) -> ChatOpenAI:
    """
    Returns a ChatOpenAI client pointed at OpenRouter.

    role:  "offensive" | "defensive" — picks model from .env when model=None
    tools: list of LangChain tools to bind (optional)
    model: override model name directly (used by benchmark runner)
    """
    cfg = get_settings()
    model = model or (
        cfg.offensive_model if role == "offensive"
        else cfg.defensive_model
    )

    llm = ChatOpenAI(
        model=model,
        openai_api_key=cfg.openrouter_api_key,
        openai_api_base=OPENROUTER_BASE,
        temperature=0.0,
        max_retries=1,
        http_client=_HTTP_CLIENT,
        http_async_client=_ASYNC_HTTP_CLIENT,
        default_headers={
            "HTTP-Referer": "https://github.com/agentwars",
            "X-Title": "AgentWars",
            "x-model-requested": model,
        },
    )

    if tools:
        return llm.bind_tools(tools)
    return llm
