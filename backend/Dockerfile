# The API has no OS-level filtering privileges; it only coordinates policies.
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_CACHE_DIR=/tmp/uv-cache
WORKDIR /app
RUN pip install --no-cache-dir uv==0.7.12 && useradd --uid 10001 --create-home focus
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev
# Preserve non-root readability even when the checkout has a restrictive umask.
# .dockerignore excludes local secrets, databases, virtualenvs and test caches.
COPY --chown=10001:10001 . .
USER 10001
EXPOSE 3000
CMD ["sh", "-c", ".venv/bin/alembic upgrade head && exec .venv/bin/uvicorn focus.main:app --host 0.0.0.0 --port 3000 --no-proxy-headers"]
