"""Uvicorn ASGI entrypoint for AegisOps FastAPI modular monolith."""

from __future__ import annotations

import uvicorn

from aegisops.api.app import create_app
from aegisops.core.config import get_settings

app = create_app()

if __name__ == "__main__":
    cfg = get_settings()
    uvicorn.run(
        "aegisops.main:app",
        host=cfg.aegisops_host,
        port=cfg.aegisops_api_port,
        log_level=cfg.log_level.lower(),
    )
