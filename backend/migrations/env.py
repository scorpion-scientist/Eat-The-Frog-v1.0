"""Alembic environment using the same configured URL as the running API.

Migrations own schema changes in production. Never print a URL: it may contain
the database password. Offline SQL generation is supported for operator review.
"""
import os
from alembic import context
from sqlalchemy import create_engine, pool
from focus.models import Base

target_metadata = Base.metadata
url = os.environ.get("FOCUS_DATABASE_URL", "sqlite:///./focus.db")

if context.is_offline_mode():
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = create_engine(url, poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
