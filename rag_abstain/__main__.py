"""CLI: `python -m rag_abstain keygen ...` and `python -m rag_abstain serve ...`"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from .core import DocumentStore
from .security import VALID_SCOPES, KeyStore, generate_key, hash_key
from .generation import LLMService
from .providers import DEFAULT_ALLOWED_HOSTS, OpenAICompatProvider
from .server import App, create_server


def cmd_keygen(args) -> int:
    scopes = sorted({s.strip() for s in args.scopes.split(",") if s.strip()})
    if not scopes or not set(scopes) <= VALID_SCOPES:
        print(f"scopes must be a subset of {sorted(VALID_SCOPES)}", file=sys.stderr)
        return 2
    key = generate_key()
    entry = {"id": args.id, "tenant": args.tenant, "scopes": scopes, "sha256": hash_key(key)}
    KeyStore([entry])  # validates id / tenant / scopes before anything is written
    data = {"keys": []}
    if os.path.exists(args.file):
        with open(args.file, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if any(k.get("id") == args.id for k in data.get("keys", [])):
            print(f"key id '{args.id}' already exists in {args.file}", file=sys.stderr)
            return 2
    data.setdefault("keys", []).append(entry)
    fd = os.open(args.file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.chmod(args.file, 0o600)
    print(f"Stored SHA-256 hash for key '{args.id}' in {args.file} (mode 600).", file=sys.stderr)
    print("Plaintext key (shown once, not stored anywhere):", file=sys.stderr)
    print(key)
    return 0


def cmd_serve(args) -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    keystore = KeyStore.from_file(args.keys)
    llm = None
    api_key = os.environ.get("RAG_ABSTAIN_LLM_KEY")
    if api_key or args.llm_model:
        if not (api_key and args.llm_model):
            print("LLM mode needs both RAG_ABSTAIN_LLM_KEY (env) and --llm-model", file=sys.stderr)
            return 2
        hosts = {h.strip() for h in args.llm_allowed_hosts.split(",") if h.strip()}
        try:
            provider = OpenAICompatProvider(args.llm_base_url, api_key, args.llm_model, hosts, json_mode=not args.llm_no_json_mode)
        except ValueError as exc:  # refuse to start with an unsafe LLM configuration
            print(f"invalid LLM configuration: {exc}", file=sys.stderr)
            return 2
        llm = LLMService(provider)
        print(f"LLM generation enabled: {provider!r}", file=sys.stderr)
    app = App(keystore, DocumentStore(support_threshold=args.threshold), llm=llm)
    server = create_server(args.host, args.port, app)
    print(f"listening on http://{args.host}:{args.port}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="rag_abstain")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="create an API key (stores only its hash)")
    k.add_argument("--id", required=True)
    k.add_argument("--tenant", required=True)
    k.add_argument("--scopes", default="query")
    k.add_argument("--file", default="keys.json")
    k.set_defaults(fn=cmd_keygen)
    s = sub.add_parser("serve", help="run the API server")
    s.add_argument("--keys", default=os.environ.get("RAG_ABSTAIN_KEYS", "keys.json"))
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--threshold", type=float, default=0.6)
    s.add_argument("--llm-model", default=None, help="enable LLM mode (also needs env RAG_ABSTAIN_LLM_KEY)")
    s.add_argument("--llm-base-url", default="https://api.groq.com/openai/v1")
    s.add_argument("--llm-allowed-hosts", default=",".join(sorted(DEFAULT_ALLOWED_HOSTS)))
    s.add_argument("--llm-no-json-mode", action="store_true", help="omit response_format for providers that reject it")
    s.set_defaults(fn=cmd_serve)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
