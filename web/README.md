# Hanabi Web

React and TypeScript dashboard using Vite, TanStack Router, Mantine `10.0.0-alpha.0`, and same-origin session cookies.

## Development

Use Node.js 22.13 or newer and pnpm 11.9.0 through Corepack. Enable the pnpm shim if needed, then run the dashboard:

```sh
cd web
corepack enable pnpm
pnpm install --frozen-lockfile
pnpm run dev
```

The Vite development server proxies `/api` to `http://127.0.0.1:8080`. Set `HANABI_API_PROXY` to point at a different Hanabi server. For HTTP development, set `HANABI_DASHBOARD_SECURE_COOKIE=false` on the server.

The pnpm workspace policy allows the esbuild install script required by Vite.

The administrator is provisioned on server start from `HANABI_ADMIN_EMAIL`, `HANABI_ADMIN_PASSWORD`, and optional `HANABI_ADMIN_DISPLAY_NAME`. The browser supports email and password sign-in, display-name changes, and password changes. Sign-in sessions use an HTTP-only same-origin cookie.

## Checks

```sh
pnpm run typecheck
pnpm test
pnpm run build
```

The dashboard includes fleet and source operations, alert triage, the Sigma rule workbench, suppression policies, pipeline routing, outbound sinks, and coverage. The Sources page includes a visual log schema signature editor and a locally bundled Monaco YAML editor over the same draft, with sample preview, built-in restore, and publish actions. Fleet telemetry refreshes every eight seconds and agent status events trigger an immediate refresh. Agent cards show the last observed throughput readings and open a drawer filtered to that agent's live samples. Enrollment generates a one-time token and CLI, Docker, or Compose configuration with the real server identity.

See [AGENTS.md](./AGENTS.md) for web project conventions.
