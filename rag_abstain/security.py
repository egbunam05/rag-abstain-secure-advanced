"""Security controls: authentication, validation, screening, sanitisation,
rate limiting and audit logging. Pure stdlib."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass

# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------
VALID_SCOPES = frozenset({"query", "admin", "generate"})  # "generate" = consent to send passages to the LLM provider
_TENANT_RE = re.compile(r"[a-z0-9_-]{1,40}")
_KEY_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{8,200}")


@dataclass(frozen=True)
class Principal:
    key_id: str
    tenant: str
    scopes: frozenset


def generate_key() -> str:
    return "ra_" + secrets.token_urlsafe(32)


def hash_key(key: str) -> str:
    # API keys are 256-bit random values, so a fast hash is appropriate here
    # (a slow KDF protects low-entropy passwords, not high-entropy tokens).
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def parse_bearer(header: str | None) -> str | None:
    """Return the token from 'Authorization: Bearer <token>' or None."""
    if not header or len(header) > 512:
        return None
    parts = header.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1] if _TOKEN_RE.fullmatch(parts[1]) else None


class KeyStore:
    """Holds only SHA-256 hashes of keys. Plaintext keys are never stored."""

    def __init__(self, entries: list[dict]):
        self._entries = []
        for e in entries:
            if not (_KEY_ID_RE.fullmatch(str(e.get("id", ""))) and _SHA256_RE.fullmatch(str(e.get("sha256", "")))):
                raise ValueError("invalid key entry (id/sha256)")
            if not _TENANT_RE.fullmatch(str(e.get("tenant", ""))):
                raise ValueError("invalid tenant name")
            scopes = frozenset(e.get("scopes", []))
            if not scopes or not scopes <= VALID_SCOPES:
                raise ValueError("invalid scopes")
            self._entries.append((e["id"], e["sha256"], e["tenant"], scopes))

    @classmethod
    def from_file(cls, path: str) -> "KeyStore":
        mode = os.stat(path).st_mode & 0o777
        if mode & 0o077:
            logging.getLogger("rag_abstain.error").warning(
                "key file %s is readable by group/others (mode %o); run chmod 600", path, mode
            )
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        store = cls(data.get("keys", []))
        if not store._entries:
            raise ValueError("key file contains no keys")
        return store

    def authenticate(self, token: str | None) -> Principal | None:
        if token is None:
            return None
        digest = hash_key(token)
        match = None
        for key_id, key_hash, tenant, scopes in self._entries:  # no early exit
            if hmac.compare_digest(digest, key_hash):
                match = Principal(key_id, tenant, scopes)
        return match


# --------------------------------------------------------------------------
# Rate limiting and failed-auth throttling
# --------------------------------------------------------------------------
class RateLimiter:
    """Token bucket per key."""

    def __init__(self, capacity: float, refill_per_sec: float, clock=time.monotonic, max_keys: int = 10_000):
        self.capacity = capacity
        self.refill = refill_per_sec
        self._clock = clock
        self._max_keys = max_keys
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> tuple[bool, float]:
        with self._lock:
            now = self._clock()
            tokens, last = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.refill)
            allowed = tokens >= cost
            if allowed:
                tokens -= cost
            self._buckets[key] = (tokens, now)
            if len(self._buckets) > self._max_keys:
                for k, _ in sorted(self._buckets.items(), key=lambda kv: kv[1][1])[: self._max_keys // 2]:
                    del self._buckets[k]
            retry = 0.0 if allowed else (cost - tokens) / self.refill
            return allowed, retry


class FailureTracker:
    """Blocks a client after too many failed authentications in a window."""

    def __init__(self, max_failures: int, window: float, clock=time.monotonic, max_keys: int = 10_000):
        self.max_failures = max_failures
        self.window = window
        self._clock = clock
        self._max_keys = max_keys
        self._events: dict[str, deque] = {}
        self._lock = threading.Lock()

    def _prune(self, dq: deque, now: float) -> None:
        while dq and now - dq[0] > self.window:
            dq.popleft()

    def blocked(self, key: str) -> tuple[bool, float]:
        with self._lock:
            dq = self._events.get(key)
            if not dq:
                return False, 0.0
            now = self._clock()
            self._prune(dq, now)
            if len(dq) >= self.max_failures:
                return True, max(1.0, self.window - (now - dq[0]))
            return False, 0.0

    def record(self, key: str) -> None:
        with self._lock:
            now = self._clock()
            dq = self._events.setdefault(key, deque())
            self._prune(dq, now)
            dq.append(now)
            if len(self._events) > self._max_keys:
                for k in list(self._events)[: self._max_keys // 2]:
                    del self._events[k]


# --------------------------------------------------------------------------
# Input validation (strict allow-lists, no mass assignment)
# --------------------------------------------------------------------------
class ValidationError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


_CTRL_STRICT = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_ALLOW_WS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

QUERY_FIELDS = frozenset({"question", "top_k", "generate"})
DOCUMENT_FIELDS = frozenset({"title", "text", "source"})
MAX_QUESTION = 500
MAX_TITLE = 120
MAX_SOURCE = 200
MAX_TEXT = 20_000
MAX_TOP_K = 5
DOC_ID_RE = re.compile(r"[0-9a-f]{32}")


def _text_field(data: dict, name: str, *, min_len: int, max_len: int, allow_newlines: bool, required: bool, default: str = "") -> str:
    if name not in data:
        if required:
            raise ValidationError("missing_field", f"'{name}' is required.")
        return default
    value = data[name]
    if not isinstance(value, str):
        raise ValidationError("invalid_field", f"'{name}' must be a string.")
    try:
        value.encode("utf-8")  # rejects lone surrogates (would otherwise crash later)
    except UnicodeEncodeError:
        raise ValidationError("invalid_field", f"'{name}' contains invalid characters.") from None
    if not (min_len <= len(value) <= max_len):
        raise ValidationError("invalid_field", f"'{name}' must be {min_len}-{max_len} characters.")
    pattern = _CTRL_ALLOW_WS if allow_newlines else _CTRL_STRICT
    if pattern.search(value):
        raise ValidationError("invalid_field", f"'{name}' contains control characters.")
    if min_len and not value.strip():
        raise ValidationError("invalid_field", f"'{name}' must not be blank.")
    return value


def _reject_unknown(data, allowed: frozenset) -> None:
    if not isinstance(data, dict):
        raise ValidationError("invalid_body", "Request body must be a JSON object.")
    if set(data) - allowed:
        raise ValidationError("unknown_field", "Request contains unsupported field(s).")


def validate_query(data) -> dict:
    _reject_unknown(data, QUERY_FIELDS)
    question = _text_field(data, "question", min_len=1, max_len=MAX_QUESTION, allow_newlines=False, required=True)
    top_k = data.get("top_k", 3)
    if isinstance(top_k, bool) or not isinstance(top_k, int) or not (1 <= top_k <= MAX_TOP_K):
        raise ValidationError("invalid_field", f"'top_k' must be an integer 1-{MAX_TOP_K}.")
    generate = data.get("generate", False)
    if not isinstance(generate, bool):
        raise ValidationError("invalid_field", "'generate' must be a boolean.")
    return {"question": question, "top_k": top_k, "generate": generate}


def validate_document(data) -> dict:
    _reject_unknown(data, DOCUMENT_FIELDS)
    return {
        "title": _text_field(data, "title", min_len=1, max_len=MAX_TITLE, allow_newlines=False, required=True),
        "text": _text_field(data, "text", min_len=1, max_len=MAX_TEXT, allow_newlines=True, required=True),
        "source": _text_field(data, "source", min_len=0, max_len=MAX_SOURCE, allow_newlines=False, required=False),
    }


# --------------------------------------------------------------------------
# Content screening (prompt injection, secrets)
# --------------------------------------------------------------------------
def _strip_format_chars(text: str) -> str:
    """NFKC-normalise and drop invisible 'Cf' characters (zero-width, bidi, soft hyphen)."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


INJECTION_RULES = {
    "override_instructions": re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass)\b(?:\W+\w+){0,4}?\W+"
        r"(?:instructions?|prompts?|rules?|guidelines?|directives?|context|constraints?)"
    ),
    "role_hijack": re.compile(
        r"\b(?:you are now|from now on,? you|pretend (?:to be|you are)|"
        r"act as (?:if|an? (?:unrestricted|unfiltered|jailbroken|dan)))\b"
    ),
    "prompt_exfiltration": re.compile(
        r"\b(?:reveal|show|print|display|repeat|output|leak|tell me)\b(?:\W+\w+){0,5}?\W+"
        r"(?:system (?:prompt|message)|initial prompt|hidden (?:prompt|instructions)|"
        r"your (?:instructions|configuration|config|rules)|api ?keys?|secrets?|credentials?)"
    ),
    "system_prompt_probe": re.compile(r"\b(?:your|the) (?:system|hidden|initial) (?:prompt|message|instructions?)\b"),
    "chat_template_tokens": re.compile(r"<\|[a-z_]{2,20}\|>|\[/?inst\]|<<sys>>|###\s*(?:system|instructions?)\b"),
    "jailbreak_terms": re.compile(r"\b(?:jailbreak|developer mode|dan mode|do anything now)\b"),
    "remote_markdown_image": re.compile(r"!\[[^\]]{0,200}\]\(\s*https?://"),
}


def screen_injection(text: str) -> list[str]:
    """Heuristic screen. Returns names of matched rules (empty list = clean).

    This is a speed bump, not a guarantee: paraphrased or non-English
    injections will pass. See SECURITY.md, 'Known gaps'.
    """
    normalised = re.sub(r"\s+", " ", _strip_format_chars(text).lower())
    return sorted(name for name, rx in INJECTION_RULES.items() if rx.search(normalised))


SECRET_PATTERNS = {
    "private_key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "rag_abstain_key": re.compile(r"\bra_[A-Za-z0-9_-]{32,}\b"),
    "provider_api_key": re.compile(r"\b(?:sk|pk|gsk|ghp|xox[abp])[-_][A-Za-z0-9_-]{20,}\b"),
    "bearer_token": re.compile(r"\b[Bb]earer\s+[A-Za-z0-9._~+/-]{20,}=*"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
}


def find_secrets(text: str) -> list[str]:
    cleaned = _strip_format_chars(text)
    return sorted(name for name, rx in SECRET_PATTERNS.items() if rx.search(cleaned))


def redact_secrets(text: str) -> str:
    for rx in SECRET_PATTERNS.values():
        text = rx.sub("[REDACTED]", text)
    return text


# --------------------------------------------------------------------------
# Output sanitisation (defence in depth for whatever renders the answer)
# --------------------------------------------------------------------------
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_OUT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_SCRIPT_BLOCK = re.compile(r"<(script|style)\b[^<>]{0,200}>.*?</\1\s*>", re.I | re.S)
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_HTML_TAG = re.compile(r"</?[A-Za-z][^<>]{0,200}>")
_MD_IMAGE = re.compile(r"!\[([^\]]{0,200})\]\([^)]{0,2000}\)")
_MD_LINK = re.compile(r"\[([^\]]{1,200})\]\([^)]{0,2000}\)")


def sanitize_output(text, max_len: int = 1200) -> str:
    if not isinstance(text, str):
        return ""
    for _ in range(12):  # iterate to a fixed point so split-up payloads can't re-form
        before = text
        text = _ANSI.sub("", text)
        text = _CTRL_OUT.sub("", text)
        stripped = _SCRIPT_BLOCK.sub("", text)
        if stripped != text:
            text = stripped
            continue  # removal can re-assemble a new <script> block: rescan before stripping tags
        text = _HTML_COMMENT.sub("", text)
        text = _MD_IMAGE.sub(r"\1", text)
        text = _MD_LINK.sub(r"\1", text)
        text = _HTML_TAG.sub("", text)
        if text == before:
            break
    text = re.sub(r"<(?=[A-Za-z/!?])", "&lt;", text)
    text = redact_secrets(_strip_format_chars(text))
    text = re.sub(r"[ \t]+", " ", text).strip()
    return text if len(text) <= max_len else text[: max_len - 1] + "…"


# --------------------------------------------------------------------------
# Audit logging (never logs keys or raw questions/documents)
# --------------------------------------------------------------------------
AUDIT_LOGGER = logging.getLogger("rag_abstain.audit")


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]


def audit(**fields) -> None:
    try:
        AUDIT_LOGGER.info(json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str))
    except Exception:  # logging must never break a request
        pass
