"""Fixed destinations. Cloud requires admin opt-in, credentials and a shared quota."""

import asyncio
import json
import os
from threading import BoundedSemaphore
from unicodedata import category

import httpx
from redis import asyncio as redis
from redis.exceptions import RedisError

from app.core.config import settings

_slots = BoundedSemaphore(2)
DEADLINE = 12

# The model sees only case status and severity. It can select a review step,
# but has no event evidence from which to make factual claims.
REVIEW_STEPS = {
    "en": ("Review the case timeline.", "Verify the linked evidence."),
    "tr": ("Vaka zaman çizelgesini inceleyin.", "Bağlantılı kanıtları doğrulayın."),
}


async def reserve_cloud_call() -> str:
    """One fixed 24-hour allowance shared across workers and tenants per deployment."""
    raw = os.getenv("AI_CLOUD_CALLS_PER_24H", "0")
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 6 or int(raw) == 0:
        return "denied"
    if not settings.redis_url:
        return "budget_unavailable"
    try:
        async with (
            asyncio.timeout(2),
            redis.Redis.from_url(
                settings.redis_url, socket_connect_timeout=0.5, socket_timeout=0.5
            ) as client,
        ):
            key = "sentinel:advisor:cloud:24h"
            async with client.pipeline(transaction=True) as pipe:
                pipe.incr(key)
                pipe.expire(key, 86400, nx=True)
                count, _ = await pipe.execute()
        return "ok" if 1 <= int(count) <= int(raw) else "budget_exhausted"
    except (RedisError, TimeoutError, OSError, ValueError, TypeError):
        return "budget_unavailable"


class Ollama:
    url = "http://127.0.0.1:11434/api/generate"
    model = "llama3.2:1b"

    @classmethod
    def body(cls, instruction, prompt):
        return dict(
            model=cls.model,
            system=instruction,
            prompt=prompt,
            stream=False,
            keep_alive="1m",
            options=dict(num_ctx=1024, num_predict=128, temperature=0),
        )

    @staticmethod
    def extract(data):
        # Legacy completions omit done_reason. An explicit reason must indicate success.
        if (
            "error" not in data
            and data["done"] is True
            and data.get("done_reason", "stop") == "stop"
        ):
            return data["response"]
        return None


class Cloud:
    url = "https://api.openai.com/v1/chat/completions"
    model = "gpt-4o-mini"

    @classmethod
    def body(cls, instruction, prompt):
        return dict(
            model=cls.model,
            messages=[dict(role="system", content=instruction), dict(role="user", content=prompt)],
            max_completion_tokens=128,
            store=False,
        )

    @staticmethod
    def extract(data):
        choice = data["choices"][0]
        if choice["finish_reason"] == "stop":
            return choice["message"]["content"]
        return None


async def generate(provider, status, severity, language, *, admin=False, transport=None):
    headers = {"Accept-Encoding": "identity"}
    if provider == "cloud":
        if not admin or os.getenv("AI_ALLOW_CLOUD") != "1":
            return {"state": "denied"}
        key = os.getenv("AI_CLOUD_KEY", "")
        if not key or not key.isascii() or not key.isprintable() or " " in key:
            return {"state": "unconfigured"}
        headers["Authorization"] = "Bearer " + key
        adapter = Cloud
    elif provider == "ollama":
        adapter = Ollama
        local_model = os.getenv("AI_LOCAL_MODEL", Ollama.model)
        if local_model not in (Ollama.model, "llama3.2:3b"):
            return {"state": "model_missing"}
    else:
        return {"state": "denied"}

    # Project onto closed vocabularies before constructing any outbound payload.
    if status not in (
        "open",
        "new",
        "in_progress",
        "closed",
        "resolved",
        "investigating",
        "false-positive",
    ):
        status = "[masked]"
    if severity not in ("critical", "high", "medium", "low", "info", "informational"):
        severity = "[masked]"
    lang = "Turkish" if language == "tr" else "English"
    options = json.dumps(REVIEW_STEPS[language], ensure_ascii=False)
    instruction = f"Choose exactly one {lang} review step. Return its text verbatim: {options}"
    prompt = json.dumps({"status": status, "severity": severity})
    if not _slots.acquire(blocking=False):
        return {"state": "busy"}
    try:
        body = adapter.body(instruction, prompt)
        if adapter is Cloud:
            budget = await reserve_cloud_call()
            if budget != "ok":
                return {"state": budget}
        else:
            body["model"] = local_model
        async with (
            asyncio.timeout(DEADLINE),
            httpx.AsyncClient(
                transport=transport, trust_env=False, follow_redirects=False, timeout=8
            ) as client,
        ):
            async with client.stream(
                "POST", adapter.url, headers=headers, json=body
            ) as response:
                if response.status_code == 404:
                    return {"state": "model_missing"}
                response.raise_for_status()
                if response.headers.get("content-encoding", "identity") != "identity":
                    return {"state": "invalid"}
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(raw) + len(chunk) > 16384:
                        return {"state": "oversize"}
                    raw.extend(chunk)
                answer = adapter.extract(json.loads(raw))
                if (
                    isinstance(answer, str)
                    and 0 < len(answer) <= 1200
                    and answer.strip()
                    and not any(category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in answer)
                ):
                    return {"state": "ok", "text": answer.strip()}
                return {"state": "invalid"}
    except (TimeoutError, httpx.TimeoutException):
        return {"state": "timeout"}
    except httpx.HTTPError:
        return {"state": "unavailable"}
    except (ValueError, LookupError, TypeError, AttributeError, RecursionError):
        return {"state": "invalid"}
    finally:
        _slots.release()
