# Cyber Shield 253 - image de l'interface web (acces de test)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    CYBERSHIELD_CACHE=/tmp/cybershield-cache

RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# utilisateur sans privileges
RUN useradd --create-home --uid 10001 cybershield
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY cybershield ./cybershield
COPY examples ./examples
RUN pip install --no-cache-dir ".[web]"

USER cybershield
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/health')"

# prepare la base, cree l'administrateur la premiere fois, puis demarre
# 1 processus (rapports et limites sont gardes en memoire), plusieurs fils d'execution
CMD cybershield-web migrate --noinput && cybershield-web creer_admin && \
    exec gunicorn --workers 1 --threads 8 --timeout 180 --bind 0.0.0.0:${PORT} cybershield.web.wsgi:application
