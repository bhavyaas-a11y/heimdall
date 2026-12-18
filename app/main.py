"""Aegis Gate API entry point.

Only the liveness endpoint is implemented in this initial scaffold.
Authentication routes will be added in subsequent milestones.
"""
from fastapi import FastAPI

app = FastAPI(
    title="Aegis Gate",
    description="Heimdall — a self-built identity provider",
    version="0.1.0",
)


@app.get("/health", tags=["operations"])
async def health() -> dict[str, str]:
    """Liveness endpoint; database status will be added with persistence."""
    return {"status": "ok", "db": "not_configured", "replica": "gate-1"}
