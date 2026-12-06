"""Sovereign Graph -- FastAPI entry point.

Install once with ``pip install -e .`` (or ``pip install -e .[dev]``), then run:

    python main.py            (or)   uvicorn main:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import os

from sovereign_api import create_app

app = create_app()

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8000")))
