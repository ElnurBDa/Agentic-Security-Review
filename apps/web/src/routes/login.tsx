import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, redirect, useNavigate } from "@tanstack/react-router";
import { KeyRound, LogIn } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { sessionQuery } from "@/features/session/hooks";
import { Logo } from "@/features/shell/logo";
import { api, errorMessage, unwrap } from "@/shared/api/client";
import { Button, Callout, Card, FieldHint, Input, Label } from "@/shared/ui";

export const Route = createFileRoute("/login")({
  validateSearch: (s: Record<string, unknown>): { returnTo?: string } => ({
    returnTo: typeof s.returnTo === "string" && s.returnTo.startsWith("/") ? s.returnTo : undefined,
  }),
  beforeLoad: async ({ context, search }) => {
    const s = await context.queryClient.ensureQueryData(sessionQuery);
    if (s.authenticated) throw redirect({ to: search.returnTo ?? "/" });
  },
  component: Login,
});

function Login() {
  const { t } = useTranslation();
  const { returnTo } = Route.useSearch();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { data: s } = useQuery(sessionQuery);
  const [token, setToken] = useState("");
  const login = useMutation({
    mutationFn: () => unwrap(api.auth.token.post({ token })),
    onSuccess: async () => {
      await qc.invalidateQueries();
      void navigate({ to: returnTo ?? "/" });
    },
  });
  return (
    <div className="relative grid min-h-dvh place-items-center overflow-hidden px-4 py-10">
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(60rem_30rem_at_50%_-10%,color-mix(in_oklab,var(--primary)_18%,transparent),transparent)]"
      />
      <Card className="relative w-full max-w-sm p-6">
        <Logo />
        <h1 className="mt-6 text-xl font-semibold tracking-tight">{t("login.title")}</h1>
        <p className="mt-1 text-sm text-muted-foreground">{t("login.subtitle")}</p>
        <div className="mt-6 space-y-4">
          {s?.oidc ? (
            <Button asChild variant="primary" size="lg" className="w-full">
              <a href={`/auth/oidc/login?returnTo=${encodeURIComponent(returnTo ?? "/")}`}>
                <LogIn />
                {t("login.sso")}
              </a>
            </Button>
          ) : null}
          {s?.oidc && s?.tokenLogin ? (
            <div className="flex items-center gap-3 text-xs text-subtle-foreground">
              <span className="h-px flex-1 bg-border" />
              {t("login.or")}
              <span className="h-px flex-1 bg-border" />
            </div>
          ) : null}
          {s?.tokenLogin ? (
            <form
              className="space-y-2"
              onSubmit={(e) => {
                e.preventDefault();
                login.mutate();
              }}
            >
              <Label htmlFor="token">{t("login.token")}</Label>
              <Input
                id="token"
                type="password"
                autoComplete="off"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                aria-invalid={login.isError || undefined}
              />
              <FieldHint>{t("login.tokenHelp")}</FieldHint>
              {login.isError ? <p className="text-sm text-danger">{errorMessage(login.error)}</p> : null}
              <Button
                type="submit"
                variant={s?.oidc ? "outline" : "primary"}
                className="w-full"
                loading={login.isPending}
                disabled={token.length < 8}
              >
                <KeyRound />
                {t("login.submit")}
              </Button>
            </form>
          ) : null}
          {s && !s.oidc && !s.tokenLogin ? <Callout tone="warning">{t("login.noMethods")}</Callout> : null}
        </div>
      </Card>
    </div>
  );
}
