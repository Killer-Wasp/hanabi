# Hanabi Web MVP Workspaces Implementation Plan

**Goal** Complete the dashboard views in the MVP specification and the corresponding design prototype using the existing Axum APIs.

1. Complete fleet observation with a bounded history of reported throughput, access to per-agent samples, and navigation between fleet, sources, and topology.
2. Add Alerts, Sigma Rules, and Suppression Policies with live cluster refresh, disposition editing, rule validation and dry runs, and suppression drafts.
3. Add Pipelines & Aliases, Outbound Sinks, and the coverage matrix with their existing server operations and links back into the rule workbench.
4. Register each view in the authenticated TanStack route tree and shell. Preserve same-origin requests and use real server data for loading, success, and error states.
5. Verify the locked pnpm install, frontend tests and build, and browser navigation against an isolated server. Exercise management operations without sending data to external services.

## Verification

- The frozen pnpm install, TypeScript check, seven Vitest cases, production build, and Docker web-build stage passed.
- Chromium loaded every workspace from Axum backed by disposable PostgreSQL. A real agent enrolled, emitted file telemetry, and produced alerts and samples. Browser checks covered alert notes, suppression drafts, rule lint and dry-run, pipeline alias updates, coverage CSV export, rule links, and a webhook connectivity test against a local receiver.
