"""The ONLY module that touches the network.

Outbound traffic is restricted to HTTPS requests to a short, operator-configured
host allow-list. The destination is never derived from request data, redirects are
refused, responses are size- and time-bounded, and error messages never contain
the API key or any provider response text.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .generation import ProviderError

DEFAULT_ALLOWED_HOSTS = frozenset({"api.groq.com", "api.deepseek.com"})
MAX_RESPONSE_BYTES = 65_536
_MODEL_RE = re.compile(r"[A-Za-z0-9._:/-]{1,100}")


def validate_base_url(url: str, allowed_hosts) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https":
        raise ValueError("LLM base URL must use https")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("LLM base URL must not contain credentials, query or fragment")
    if parts.port not in (None, 443):
        raise ValueError("LLM base URL must use the default HTTPS port")
    if host not in {h.lower() for h in allowed_hosts}:
        raise ValueError(f"LLM host '{host}' is not in the allow-list")
    return f"https://{host}{parts.path.rstrip('/')}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect becomes an HTTPError, so the destination can never change


class OpenAICompatProvider:
    """Chat Completions client for OpenAI-compatible APIs (Groq, DeepSeek, ...)."""

    def __init__(self, base_url: str, api_key: str, model: str, allowed_hosts=DEFAULT_ALLOWED_HOSTS,
                 json_mode: bool = True, opener=None, debug_errors: bool = False):
        self._url = validate_base_url(base_url, allowed_hosts) + "/chat/completions"
        if not _MODEL_RE.fullmatch(model or ""):
            raise ValueError("invalid model name")
        if not api_key or len(api_key) > 512 or re.search(r"\s", api_key):
            raise ValueError("invalid API key")
        self._key, self._model, self._json_mode = api_key, model, json_mode
        self._debug = debug_errors
        self.last_error_detail = None  # only ever populated when debug_errors=True (smoke script); the server never reads it
        self._opener = opener or urllib.request.build_opener(_NoRedirect)

    def __repr__(self) -> str:  # never include the key
        return f"OpenAICompatProvider(url={self._url!r}, model={self._model!r})"

    def complete(self, system: str, user: str, *, max_tokens: int, timeout: float) -> str:
        payload = {
            "model": self._model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0,
            "max_tokens": max_tokens,
            "stream": False,
        }
        if self._json_mode:
            payload["response_format"] = {"type": "json_object"}
        req = urllib.request.Request(
            self._url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": f"Bearer {self._key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "rag-abstain",
            },
        )
        deadline = time.monotonic() + timeout
        self.last_error_detail = None
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                if resp.status != 200:
                    raise ProviderError(f"status_{resp.status}")
                chunks, size = [], 0
                while True:
                    if time.monotonic() > deadline:
                        raise ProviderError("timeout")
                    chunk = resp.read(8192)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise ProviderError("response_too_large")
                    chunks.append(chunk)
        except ProviderError:
            raise
        except urllib.error.HTTPError as exc:
            code = exc.code
            if self._debug:  # operator-only diagnostics: short, key-redacted, never logged or returned by the API
                try:
                    body = exc.read(600).decode("utf-8", "replace")
                except Exception:
                    body = ""
                self.last_error_detail = body.replace(self._key, "[REDACTED]").strip()[:500]
            exc.close()  # by default the response body is never read or surfaced
            raise ProviderError(f"http_{code}") from None
        except Exception as exc:
            raise ProviderError(type(exc).__name__) from None  # class name only: no URL, headers or key
        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
            choice = data["choices"][0]
            content = choice["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError, UnicodeDecodeError):
            raise ProviderError("bad_response") from None
        if choice.get("finish_reason") == "length":
            raise ProviderError("truncated")
        if not isinstance(content, str):
            raise ProviderError("bad_response")
        return content
