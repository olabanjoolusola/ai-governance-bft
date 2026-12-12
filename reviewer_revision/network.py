"""Experiment-only HTTP response-delay and loss proxy; not TCP/WAN emulation."""

import asyncio
import hashlib
from contextlib import asynccontextmanager
import os
from pathlib import Path
import random

import httpx
from fastapi import FastAPI, HTTPException, Request, Response

from reviewer_revision.crypto import strict_json


def create_proxy(routes: dict, fault_file: Path):
    @asynccontextmanager
    async def lifespan(app):
        async with httpx.AsyncClient(timeout=10, trust_env=False, limits=httpx.Limits(max_connections=128, max_keepalive_connections=64)) as client:
            app.state.client = client
            yield

    app = FastAPI(title="Controlled HTTP response-delay proxy", lifespan=lifespan)

    @app.get("/health")
    def health():
        return {"status": "healthy", "routes": sorted(routes)}

    @app.post("/{identifier}/review")
    async def forward(identifier: str, request: Request):
        if identifier not in routes:
            raise HTTPException(404, "Unknown route")
        faults = strict_json(fault_file.read_bytes())
        settings = faults.get("validators", {}).get(identifier, {})
        body = await request.body()
        payload = strict_json(body)
        seed = int.from_bytes(hashlib.sha256(f"{faults.get('seed', 0)}|{identifier}|{payload['request_id']}".encode()).digest()[:8], "big")
        rng = random.Random(seed)
        if settings.get("blocked", False):
            raise HTTPException(503, "Injected unavailable route")
        dropped = rng.random() < settings.get("drop_ppm", 0) / 1_000_000
        try:
            response = await app.state.client.post(routes[identifier] + "/review", content=body, headers={"Content-Type": "application/json"})
        except httpx.RequestError as exc:
            raise HTTPException(503, "Upstream reviewer unavailable") from exc
        latency = settings.get("latency_ms", 0)
        jitter = settings.get("jitter_ms", 0)
        delay = max(0, latency + rng.uniform(-jitter, jitter))
        if delay:
            await asyncio.sleep(delay / 1000)
        if dropped:
            raise HTTPException(503, "Injected reviewer response loss")
        return Response(content=response.content, status_code=response.status_code, media_type="application/json")

    return app


def make_app():
    return create_proxy(strict_json(os.environ["REVISION_PROXY_ROUTES"]), Path(os.environ["REVISION_FAULT_FILE"]))
