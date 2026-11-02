/** Theme: system | light | dark. Applied as the `dark` class on <html> (public/theme-init.js sets it before paint). */
import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { readPref, writePref } from "@/shared/lib/storage";

export type ThemePref = "system" | "light" | "dark";
interface ThemeCtx {
  pref: ThemePref;
  resolved: "light" | "dark";
  setPref(p: ThemePref): void;
  toggle(): void;
}
const Ctx = createContext<ThemeCtx | null>(null);

const systemDark = () => typeof window !== "undefined" && window.matchMedia("(prefers-color-scheme: dark)").matches;

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [pref, setPrefState] = useState<ThemePref>(() => readPref<ThemePref>("theme", "system"));
  const [sys, setSys] = useState(systemDark);
  useEffect(() => {
    const m = window.matchMedia("(prefers-color-scheme: dark)");
    const on = () => setSys(m.matches);
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);
  const resolved = pref === "system" ? (sys ? "dark" : "light") : pref;
  useEffect(() => {
    document.documentElement.classList.toggle("dark", resolved === "dark");
    document.documentElement.style.colorScheme = resolved;
  }, [resolved]);
  const setPref = useCallback((p: ThemePref) => {
    setPrefState(p);
    writePref("theme", p);
  }, []);
  const toggle = useCallback(() => setPref(resolved === "dark" ? "light" : "dark"), [resolved, setPref]);
  const value = useMemo(() => ({ pref, resolved, setPref, toggle }), [pref, resolved, setPref, toggle]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useTheme(): ThemeCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useTheme outside ThemeProvider");
  return c;
}
