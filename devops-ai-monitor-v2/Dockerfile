FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN apt-get update \
    && apt-get install -y --no-install-recommends gosu passwd \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir -r requirements.txt \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin appuser

COPY main.py monitor.py incident_manager.py database.py thresholds.py ai_investigator.py docker_event_collector.py followup_collector.py evaluation.py telemetry.py provider_registry.py metrics_utils.py confidence_engine.py evidence_engine.py recommendation_engine.py response_composer.py ./
COPY evaluation ./evaluation
COPY providers ./providers
COPY models ./models
COPY docker-entrypoint.sh ./
RUN sed -i 's/\r$//' ./docker-entrypoint.sh \
    && chmod 755 ./docker-entrypoint.sh \
    && mkdir -p /data /app/data \
    && chown appuser:appuser /data /app/data

EXPOSE 8000
ENTRYPOINT ["./docker-entrypoint.sh"]
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
