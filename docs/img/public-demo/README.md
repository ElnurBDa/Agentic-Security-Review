# Synthetic UI screenshots

Captured 2026-11-03 from `scripts/demo-preview.ts`, served on loopback port 3100,
under the Agentic Security Review branding (single consolidated environment banner).

- Source data: authored `demo-dataset.ts` fixtures, six synthetic repositories.
- Persistence: fresh ephemeral in-memory PGlite; no existing database or artifact store.
- Models: offline mock only; paid providers disabled.
- Integrations: connector sync and scheduling disabled; benchmark archive import skipped.
- Browser: temporary isolated headless Chromium profile; 1600 × 1100 viewport.
- Captures: dashboard, Hypothesis Base, finding evidence and disposition review queue.
- Checks: rendered text checked for internal host/research markers and error states;
  screenshots visually inspected. Example keys shown in synthetic source are dummy fixture values.

These images demonstrate interface behavior. Mock verdicts and metrics are not model-accuracy
measurements. Strategy Studio is excluded because its catalog contains internal benchmark
claims and calibration data; those must be sanitized before public release.

To launch the same kind of preview from the repository root:

```bash
bun install --frozen-lockfile
bun --no-env-file run build
bun --no-env-file scripts/demo-preview.ts
```

Keep the visible demo/mock labels when recapturing. Do not substitute screenshots from a live
scanner database. The remaining images in the parent directory have separate provenance.
