FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

# exiftool for file metadata scans; libatomic1 for the Playwright driver
RUN apt-get update \
 && apt-get install -y --no-install-recommends libimage-exiftool-perl libatomic1 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install .

# SearXNG, bundled: its own virtualenv, started by the app on 127.0.0.1 when a scan
# needs web search. No second container. (AGPL-3.0, installed unmodified from upstream.)
RUN pts setup-search --prefix /opt/searxng

# Headless Chromium for data broker opt-out forms (shared path so the pts user can run it)
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN playwright install --with-deps chromium && chmod -R a+rX /ms-playwright

RUN useradd --create-home --uid 1000 pts && mkdir -p /data && chown pts /data
USER pts
ENV PTS_DATA_DIR=/data PTS_REMOVAL_EVIDENCE_DIR=/data/removal-evidence
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "pts.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
