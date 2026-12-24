"""
app_config.py
-------------
Minimal bootstrap shim — loads .env before any other module imports config.
Only used by alembic/env.py and similar entry points that run outside uvicorn.
"""
from dotenv import load_dotenv
load_dotenv()
