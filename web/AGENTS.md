# Hanabi web development guide

These instructions apply throughout `web/`. Use the repository's codebase knowledge graph for discovery. Start with `search_graph` and follow calls with `trace_path` or inspect symbols with `get_code_snippet`.

## Stack and layout

Hanabi's dashboard uses React 19, TypeScript, Vite, TanStack Router, Mantine 10 alpha, and Vitest. Use pnpm from `web/` and keep `pnpm-lock.yaml` in sync with dependency changes.

| Path | Responsibility |
| --- | --- |
| `src/main.tsx` | App entry point, stylesheet imports, and providers |
| `src/App.tsx` and `src/app/` | Browser routes, route loading, and the shared shell |
| `src/auth/` | Session state, protected routes, sign-in, and account settings |
| `src/api/` | Typed dashboard requests and response models |
| `src/features/` | Fleet, enrollment, settings, overview, sources, and topology |
| `src/theme.ts` and `src/styles.css` | Shared theme and dashboard layout styles |

## Local workflow

Use Node.js 22.13 or newer and the pnpm version in `package.json`. Enable pnpm through Corepack if you use its shims.

```sh
pnpm install --frozen-lockfile
pnpm run dev
```

Vite sends `/api` requests to `http://127.0.0.1:8080` by default. Set `HANABI_API_PROXY` in the Vite environment to select another server. For local HTTP, set `HANABI_DASHBOARD_SECURE_COOKIE=false` on the server. [Hanabi web setup](README.md)

## React and TypeScript

- Keep components focused and use PascalCase for component names and their files. Define prop and API boundary types explicitly. Preserve useful JSDoc on exported APIs and use descriptive names for implementation details.
- Keep view state near the component that uses it. Use the existing auth and fleet providers for cross-route state, and preserve cleanup for effects that open streams or schedule refreshes. Depend on the stable callbacks an effect uses.
- Register pages in `src/App.tsx` and follow its code-based route tree, typed search validation, lazy-loading, and protected-route patterns. Verify direct navigation, reloads, and keyboard access when changing the shell or routing.
- Keep dashboard calls in `src/api/client.ts`. Use the same-origin session cookie, existing mutation header, and session-expiry handling. Check request and response fields against the corresponding Rust types. Keep raw enrollment secrets scoped to the modal that creates them.

## Mantine conventions

- Keep `@mantine/core` and `@mantine/hooks` on the same exact prerelease. Check the alpha documentation and the installed TypeScript declarations when using component props or hooks. If Mantine's MCP server is available, use its alpha documentation source for this project. [Mantine agent guide](https://alpha.mantine.dev/guides/llms/) · [Alpha documentation index](https://alpha.mantine.dev/llms.txt)
- Use the root `MantineProvider` and keep the core stylesheet import ahead of the app's styles in `src/main.tsx`. Put shared defaults and theme tokens in `src/theme.ts`. [Mantine styles](https://alpha.mantine.dev/styles/mantine-styles/) · [MantineProvider](https://alpha.mantine.dev/theming/mantine-provider/)
- Prefer Mantine components and style props for standard layout and spacing. Use scoped CSS modules with `className` or Styles API `classNames` for custom component styling. Use documented selectors and theme CSS variables for styling component parts. Keep app-wide rules in `src/styles.css`. [Styles API](https://alpha.mantine.dev/styles/styles-api/) · [Global styles](https://alpha.mantine.dev/styles/global-styles/)
- Use [the Hanabi design reference](../design/index.html) for visual decisions. Use theme breakpoints and check phone and desktop layouts in both color schemes. Keep labels, keyboard focus, and accessible names intact when customizing inputs, dialogs, and icon-only actions.
- Match the repository's commit style when asked to commit. Use the `web` scope for dashboard changes and name the affected component when it clarifies the change. The upstream guide is a reference for Mantine contributions. [Mantine AGENTS.md](https://github.com/mantinedev/mantine/blob/master/AGENTS.md)

## Checks and release build

```sh
pnpm run typecheck
pnpm test
pnpm run build
```

- Place Vitest cases near the feature they exercise. For UI changes, check the relevant loading, empty, error, and success states against the running dashboard.
- The build writes static files to `dist/`. Verify routing and assets through the Axum server when touching packaging or deep links. The server image builds the dashboard from the locked pnpm dependencies.
- If Vite's dependency cache is stale, retry with `pnpm run dev --force`. For type errors, check the installed dependency declarations and `tsconfig.json`, then rerun the typecheck.

This guide adapts the [Modern React Project Template](https://agentsmd.net/agents-md-examples/modern-react-project-template/) for Hanabi's stack and workflows.
