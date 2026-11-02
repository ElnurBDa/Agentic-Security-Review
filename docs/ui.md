# Web UI

The React application uses Vite, TanStack Router/Query, Tailwind, Radix and React Flow.
Routes live in `apps/web/src/routes`, domain-specific components in `src/features`,
and shared UI/API/theme code in `src/shared`.

Dashboard aggregates, finding evidence, validation runs, Strategy Studio, review queues,
connectors and settings use the typed control-plane API. Run the API with `bun run dev`
and Vite with `bun run dev:web` for HMR; the Vite API proxy defaults to port 3000.

Do not put credentials in browser code or Vite environment variables. Connector field definitions
belong on the server; the UI renders those definitions. Keep demo and mock labels visible.
