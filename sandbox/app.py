"""Internal-only FastAPI app for the optional isolated Playwright sandbox worker."""

from __future__ import annotations

import asyncio
import hmac
import os

from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

from sandbox.fetcher import inspect_url_in_sandbox
from sandbox.ssrf import SSRFBlockedError, validate_redirect_target

_MAX_CONCURRENCY = 2
_SEMAPHORE = asyncio.Semaphore(_MAX_CONCURRENCY)
_TOKEN = os.environ.get("SANDBOX_INTERNAL_TOKEN", "")

app = FastAPI(title="LinkSentinel AI Isolated Sandbox Worker", docs_url=None, redoc_url=None)


class InspectRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


def _require_internal_token(x_sandbox_token: str | None) -> None:
    if not _TOKEN:
        # Refuse to serve unauthenticated sandbox traffic if token wasn't configured.
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Sandbox token not configured.")
    if not x_sandbox_token or not hmac.compare_digest(x_sandbox_token, _TOKEN):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized sandbox caller.")


@app.get("/health")
def health(x_sandbox_token: str | None = Header(default=None)):
    _require_internal_token(x_sandbox_token)
    return {"status": "ok"}


@app.post("/inspect")
async def inspect_url(payload: InspectRequest, x_sandbox_token: str | None = Header(default=None)):
    _require_internal_token(x_sandbox_token)
    try:
        await asyncio.to_thread(validate_redirect_target, payload.url)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    async with _SEMAPHORE:
        result = await inspect_url_in_sandbox(payload.url)
    if result.get("status") == "blocked_ssrf":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=result.get("detail", "Blocked by SSRF."))
    return result
