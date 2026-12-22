# Release & Versioning Guide

This repository follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`vMAJOR.MINOR.PATCH`) and records user-visible changes in [`CHANGELOG.md`](CHANGELOG.md).

## Version Locations

Keep these fields aligned when preparing a release tag:

- Backend FastAPI app version: `devops-ai-monitor-v2/main.py` (`version="..."`, currently `0.4.0`)
- OpenTelemetry resource version: `devops-ai-monitor-v2/telemetry.py` (`service.version`, currently `0.4.0`)
- Frontend package version: `devops-ai-monitor-v2/frontend/package.json` (`version`, currently `0.1.0`)

Pre-release identifiers (for example `v0.5.0-rc.1`) are permitted for release candidates.

## Release Workflow

Releases are drafted automatically by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a SemVer tag matching `v*` is pushed:

1. Verifies the tag matches `^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$`.
2. Builds the backend Docker image and runs an import smoke test.
3. Type-checks and builds the frontend bundle and dashboard Docker image.
4. Generates SPDX JSON SBOMs for both the backend image and frontend lockfile.
5. Creates a **draft** GitHub release (never auto-published) with auto-generated notes and attached SBOM artifacts.

## Pre-Release Checklist (Maintainer)

1. Confirm all CI jobs (backend tests, Compose validation, Docker smoke tests, frontend/Playwright, secret/vulnerability scans, SBOM generation) are green on `integrate/production-platform`.
2. Review any Dependabot PRs and `pip-audit` / `npm audit` / Trivy findings.
3. Align version strings above and move items from `[Unreleased]` to the new version section in `CHANGELOG.md`.
4. Commit the version/changelog bump, create an annotated tag (`git tag -a vX.Y.Z -m "Release vX.Y.Z"`), and push the tag when approved.
5. Inspect the resulting **draft** GitHub Release (notes, SBOM attachments, known limitations) before publishing manually.
