import type { QueryClient } from "@tanstack/react-query";
import { createRootRouteWithContext, Link, Outlet, redirect, useRouterState } from "@tanstack/react-router";
import { Compass } from "lucide-react";
import { sessionQuery } from "@/features/session/hooks";
import { AppShell } from "@/features/shell/app-shell";
import { LiveEventsProvider } from "@/shared/api/live";
import { Button, EmptyState } from "@/shared/ui";

export const Route = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  beforeLoad: async ({ context, location }) => {
    const session = await context.queryClient.ensureQueryData(sessionQuery);
    if (!session.authenticated && location.pathname !== "/login") {
      throw redirect({ to: "/login", search: { returnTo: location.href } });
    }
    return { session };
  },
  component: Root,
  notFoundComponent: () => (
    <EmptyState
      icon={Compass}
      title="Page not found"
      body="The link may be outdated."
      action={
        <Button asChild variant="primary">
          <Link to="/">Back to the dashboard</Link>
        </Button>
      }
    />
  ),
});

function Root() {
  const path = useRouterState({ select: (s) => s.location.pathname });
  if (path === "/login") return <Outlet />;
  return (
    <LiveEventsProvider enabled>
      <AppShell>
        <Outlet />
      </AppShell>
    </LiveEventsProvider>
  );
}
