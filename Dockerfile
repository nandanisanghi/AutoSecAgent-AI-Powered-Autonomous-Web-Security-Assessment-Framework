# ---- Frontend build -------------------------------------------------------
FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- Backend runtime (Python 3.12 + Playwright Chromium preinstalled) -----
FROM mcr.microsoft.com/playwright/python:v1.49.1-noble
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    API_HOST=0.0.0.0 API_PORT=8700 DATA_DIR=/data FRONTEND_DIST=/app/frontend/dist \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
# cryptography: only used by the training lab to generate its self-signed certificate (HTTPS scenario)
RUN pip install --break-system-packages -r backend/requirements.txt cryptography==44.0.0
COPY backend/ backend/
COPY lab/ lab/
COPY experiments/evaluation.py experiments/evaluation.py
COPY --from=web /web/dist frontend/dist
RUN mkdir -p /data experiments/results && chown -R pwuser:pwuser /data /app
USER pwuser
EXPOSE 8700
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8700/api/health',timeout=4).status==200 else 1)"
CMD ["python", "-m", "uvicorn", "app.main:app", "--app-dir", "backend", "--host", "0.0.0.0", "--port", "8700"]
