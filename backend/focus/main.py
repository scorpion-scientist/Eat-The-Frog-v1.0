"""Uvicorn entry point: uvicorn focus.main:app --host 127.0.0.1 --port 3000."""
from .app import create_app

app = create_app()
