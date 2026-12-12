"""ForenX entry point.

Usage::

    python run.py                 # development server on 127.0.0.1:8000
    python run.py --reload        # auto-reload for development
    python run.py --host 0.0.0.0 --port 8080

For production, run Uvicorn directly behind a TLS-terminating reverse proxy::

    uvicorn forenx.app.main:app --host 0.0.0.0 --port 8000 --workers 2
"""

from __future__ import annotations

import argparse
import logging

import uvicorn

from forenx.app.config import get_settings


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Run the ForenX platform")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload (development only)")
    parser.add_argument("--log-level", default="info", help="Uvicorn log level")
    args = parser.parse_args()

    logging.basicConfig(
        level=args.log_level.upper(),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
    print(
        f"\n  {settings.app_name} v{settings.version} — {settings.tagline}\n"
        f"  Environment : {settings.environment}\n"
        f"  Database    : {settings.database_url}\n"
        f"  Workspace   : http://{args.host}:{args.port}/\n"
        f"  API docs    : http://{args.host}:{args.port}/api/docs\n"
    )
    uvicorn.run(
        "forenx.app.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level=args.log_level,
    )


if __name__ == "__main__":
    main()
