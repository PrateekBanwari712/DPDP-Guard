from copy import deepcopy
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.detector.normalizer import normalize_text
from app.detector.regex_rules import detect_pii
from app.erasure import ErasureOrchestrator
from app.ledger import Ledger
from app.vault import Vault


app = FastAPI(title="DPDP Shield", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
static_dir = Path(__file__).resolve().parent / "static"
app.mount("/app", StaticFiles(directory=static_dir, html=True), name="frontend")

vault = Vault(settings.redis_url, settings.vault_ttl_seconds)
ledger = Ledger(settings.postgres_url, settings.sqlite_path)
erasure = ErasureOrchestrator(vault, ledger)


def tokenize_text(text: str) -> tuple[str, dict[str, str]]:
    replacements: dict[str, str] = {}
    normalized = normalize_text(text)
    detections = detect_pii(normalized)
    result = normalized
    for item in reversed(detections):
        original = item["value"]
        token = replacements.get(original)
        if token is None:
            token = vault.tokenize(original)
            replacements[token] = original
        start, end = item["start"], item["end"]
        result = result[:start] + token + result[end:]
    return result, replacements


def transform_payload(payload: dict[str, Any]) -> dict[str, Any]:
    transformed = deepcopy(payload)

    def visit(value: Any) -> Any:
        if isinstance(value, str):
            transformed_text, _ = tokenize_text(value)
            return transformed_text
        if isinstance(value, list):
            return [visit(item) for item in value]
        if isinstance(value, dict):
            return {key: visit(item) for key, item in value.items()}
        return value

    return visit(transformed)


def rehydrate(value: Any) -> Any:
    if isinstance(value, str):
        result = value
        for token in vault._memory:
            resolved = vault.resolve(token)
            if resolved is not None:
                result = result.replace(token, resolved)
        return result
    if isinstance(value, list):
        return [rehydrate(item) for item in value]
    if isinstance(value, dict):
        return {key: rehydrate(item) for key, item in value.items()}
    return value


@app.get("/")
async def frontend():
    return RedirectResponse(url="/app/")


@app.get("/health")
async def status():
    return {
        "status": "ok",
        "service": "dpdp-shield",
        "fail_closed": settings.fail_closed,
        "redis": bool(vault._redis),
        "vault_ttl_seconds": settings.vault_ttl_seconds,
        "audit_backend": "postgres" if settings.postgres_url else "sqlite",
    }


@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from exc

    safe_payload = transform_payload(payload)
    ledger.append("chat_completion", str(payload.get("user", "anonymous")), {"pii_detected": safe_payload != payload})

    headers = {"Content-Type": "application/json"}
    authorization = request.headers.get("authorization")
    if authorization:
        headers["Authorization"] = authorization
    elif settings.upstream_llm_api_key:
        headers["Authorization"] = f"Bearer {settings.upstream_llm_api_key}"

    upstream_url = settings.upstream_llm_url.rstrip("/") + "/chat/completions"
    if settings.upstream_llm_url.endswith("/v1"):
        upstream_url = settings.upstream_llm_url.rstrip("/") + "/chat/completions"

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(upstream_url, json=safe_payload, headers=headers)
            try:
                response_payload = response.json()
            except Exception:
                response_payload = {"error": response.text}
            response_payload = rehydrate(response_payload)
            return response_payload
    except httpx.HTTPError as exc:
        if settings.fail_closed:
            raise HTTPException(status_code=502, detail="Upstream unavailable; request blocked fail-closed") from exc
        raise HTTPException(status_code=502, detail="Upstream unavailable") from exc


@app.post("/v1/users/{user_id}/erase")
async def erase_user(user_id: str):
    return erasure.erase(user_id)


@app.get("/preview")
async def preview():
    return RedirectResponse(url="/static/index.html")


@app.post("/v1/scan")
async def scan(request: Request):
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from exc

    text = payload.get("text")
    if not isinstance(text, str):
        raise HTTPException(status_code=400, detail="text must be a string")

    normalized = normalize_text(text)
    detections = detect_pii(normalized)
    safe_text = normalized
    matches = []
    for item in reversed(detections):
        token = vault.tokenize(item["value"])
        start, end = item["start"], item["end"]
        matches.append({
            "type": item["type"],
            "value": item["value"],
            "token": token,
            "start": start,
            "end": end,
        })
        safe_text = safe_text[:start] + token + safe_text[end:]

    ledger.append("scan_preview", str(payload.get("user_id", "anonymous")), {"pii_types": sorted({item["type"] for item in detections})})
    matches.sort(key=lambda item: (item["start"], item["end"], item["type"]))
    return {
        "original": text,
        "normalized": normalized,
        "safe_text": safe_text,
        "detections": matches,
        "count": len(matches),
        "llm_payload": {"model": payload.get("model", "demo-model"), "messages": [{"role": "user", "content": safe_text}]},
    }


@app.get("/v1/ledger")
async def ledger_preview(limit: int = 20):
    if ledger.postgres_url:
        return {"entries": [], "backend": "postgres", "note": "Configure PostgreSQL event listing"}
    import sqlite3
    with sqlite3.connect(ledger.sqlite_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, record, hash, previous_hash, created_at FROM ledger ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 100)),),
        ).fetchall()
    return {"entries": [dict(row) for row in rows], "backend": "sqlite"}