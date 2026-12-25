FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    INCIDENT_DB_PATH=/data/incidents.db

WORKDIR /app

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid appuser --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /app /data

COPY requirements.txt ./
# Upgrade pip/setuptools for build time, install runtime dependencies, then
# strip installer/packaging tooling (pip, setuptools, ensurepip) from the
# runtime image to reduce attack surface and remove bundled pip-25.0.1 /
# vendored setuptools==70.3.0 metadata (CVE-2025-47273).
RUN pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1" \
    && pip install --no-cache-dir -r requirements.txt \
    && python -m pip uninstall -y pip setuptools \
    && rm -rf /usr/local/lib/python3.12/ensurepip /usr/local/bin/pip*

# Copy all backend Python modules and runtime packages so newly added
# internal engines cannot be silently omitted from the image.
COPY --chown=appuser:appuser *.py ./
COPY --chown=appuser:appuser evaluation ./evaluation
COPY --chown=appuser:appuser providers ./providers
COPY --chown=appuser:appuser models ./models

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
