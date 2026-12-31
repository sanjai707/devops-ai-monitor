# Contributing

Thank you for contributing to `devops-ai-monitor-v2`.

## Workflow

1. Branch from `integrate/production-platform` using a descriptive branch name (for example `feat/<topic>` or `fix/<topic>`).
2. Keep changes focused, minimal, and free of hardcoded machine-specific paths or committed secrets.
3. Never commit `.env` files, SQLite databases, API keys, or private logs.

## Local Checks Before Opening a PR

Run from `devops-ai-monitor-v2/`:

```bash
python -m compileall -q .
python -m unittest discover -s tests -p "test_*.py" -v
python scripts/evaluate_validator.py --output reports/deterministic-evaluation.json
docker compose config --quiet
docker compose --profile telemetry config --quiet
```

Run from `devops-ai-monitor-v2/frontend/`:

```bash
npm ci
npm run typecheck
npm run build
```

If you modify Dockerfiles, backend imports, or Compose files, verify the container build and import smoke test:

```bash
cd devops-ai-monitor-v2
docker build -t devops-ai-monitor:local .
docker run --rm --entrypoint python devops-ai-monitor:local -c \
  "import main, ai_investigator, evidence_engine, confidence_engine, recommendation_engine, response_composer; print('ok')"
```

## Security & Testing Guidelines

- Mock Docker, Ollama, and secret values in unit tests; tests must run offline and deterministically.
- Update documentation honestly — never claim unimplemented integrations, auth features, or verification steps that were not executed.
- New API endpoints should remain protected by `API_KEY` middleware, validate inputs strictly, emit consistent JSON errors, and redact sensitive values from logs and model inputs.
- See [`RELEASE.md`](RELEASE.md) and [`CHANGELOG.md`](CHANGELOG.md) for SemVer versioning and the draft release process.
