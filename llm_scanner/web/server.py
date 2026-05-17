"""FastAPI application factory for the Web Dashboard."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from llm_scanner.web.db import scan_store
from llm_scanner.web.routes import router


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title="LLM-Scanner API",
        description="REST API for the LLM-Scanner security testing tool",
        version="0.1.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.on_event("shutdown")
    async def _shutdown():
        await scan_store.close()

    app.include_router(router)

    return app
